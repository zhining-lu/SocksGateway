"""本地 HTTP 代理网关：接收系统代理流量 → 按规则直连或转交上游 SOCKS5（socks5h）

它只做 TCP 转发，一共三件事：
1. 从客户端第一个请求里取出目标 host:port；
2. 「不代理的地址列表」与「切换规则」决定直连还是走上游；
3. 建一条到目标的 TCP 连接，双向搬字节，搬完就关。

没有连接池、没有连接复用、不做响应体定界、不改写响应头：
一条客户端连接 = 一个目标 = 一条上游连接，转发结束即断开。

HTTP 明文请求与 CONNECT 只剩三处差别：
- 目标从哪取：CONNECT 取 authority（host:port），明文请求取 URL 里的 host:port；
- 明文请求要把请求行从 absolute-form 改写成 origin-form，并置 `Connection: close`
  —— 源站只认 origin-form，而 close 让「一请求一连接」在两端语义一致，
  转发在 FIN 处有确定的结束点；
- 收尾宽限给谁：明文 HTTP 只在上行先结束时留——客户端发完请求就半关闭是
  合法行为，此刻响应可能还在路上，立即 cancel 会把它掐断；CONNECT 任一
  方向先结束都留（隧道的主动关闭方不固定）。响应方向先结束时两条路都
  立即收尾，不等客户端关 socket（见 _relay）。
建立连接之后两条路走同一个 _relay，字节搬运没有任何按协议分支的逻辑。
"""
from __future__ import annotations

import asyncio
import html
import socket
import time
from collections import deque
from urllib.parse import urlsplit

from . import __version__
from . import rules as rulemod
from . import socks5

MAX_HEAD = 64 * 1024
# 「最近连接」页返回给界面的条数上限（deque 本身留 200 条缓冲，够覆盖这个上限）。
LOG_LIMIT = 120

# 自检请求标记：主页「检测网关出网」用它强制走上游，跳过规则判定。
# 只在明文 HTTP 代理路径上生效，且只认本机来源（见 _force_proxy_requested）。
FORCE_PROXY_HEADER = "x-socksgateway-force-proxy"
# 转发块大小。每块要走一次事件循环（读、写、drain），实测块越大往返次数越少、
# 吞吐越高；128 KB 之后收益基本饱和（再大只是多占内存），故定在这里。
CHUNK = 128 * 1024

# 建连超时：直连与走上游用同一个值，超时就给客户端 502。
CONNECT_TIMEOUT = 15.0
# DNS 缓存：Windows 解析器热缓存单次仍要约 1.66 ms（线程池跳转 + API 调用），
# 直连模式下每个请求都要付一次；缓存后同域名 TTL 内为纯内存查表。
# 这不是连接复用，解析结果只是一张 IP 表，不持有任何 socket。
DNS_TTL = 60.0
DNS_MAX = 1024
# 一个方向读完后只发 FIN，给另一个方向留出把剩余数据发完的时间；
# 超过这个宽限还没结束就强制关闭，避免对端不守规矩时连接一直挂着。
RELAY_LINGER = 10.0

# 逐跳头与网关自己用的头，转发给源站前必须剥掉。
_DROP_HEADERS = frozenset({
    "proxy-connection", "proxy-authorization", "connection", "keep-alive",
    FORCE_PROXY_HEADER,
})

_REASON = {400: "Bad Request", 502: "Bad Gateway", 504: "Gateway Timeout"}


def _now() -> float:
    """墙钟时间，只用于展示；算耗时一律用单调时钟，防止系统校时把 ms 算歪。"""
    return time.time()


def _close_quietly(w) -> None:
    try:
        w.close()
    except Exception:
        pass


class _BadRequest(Exception):
    """请求行或目标不合法；消息会原样回给客户端（400）。"""


def _is_numeric_host(host: str) -> bool:
    """字面量 IP 不必查 DNS（asyncio 内部对数字地址本来也有快速路径）。"""
    return host[:1].isdigit() or ":" in host


def _simple_info(err: str, title: str, detail: str,
                 causes: tuple = (), tips: tuple = ()) -> dict:
    return {"err": err, "title": title, "detail": detail, "summary": title,
            "causes": list(causes), "tips": list(tips)}


def _error_info(e: BaseException, entry: dict | None) -> dict:
    """把底层异常整理成结构化错误信息，供错误页与「最近连接」共用。

    参考主流代理/浏览器的错误呈现：Chrome 式错误码（ERR_*）、Surge 式
    路由与命中规则展示、Squid/Privoxy 式「可能的原因 / 建议操作」分栏。
    只改文案，不改状态码与路由行为。summary 是一行纯文本，进日志，
    并以「<!-- Socks Gateway: … -->」注释嵌在错误页顶部供出网自检识别。
    """
    entry = entry or {}
    host, port = entry.get("host", ""), entry.get("port", 0)
    action, why = entry.get("action", ""), entry.get("why", "")
    target = f"{host}:{port}" if host else "目标"
    route = ""
    if action:
        route = "；路由：" + ("直连" if action == "direct" else "走代理") + (f"（{why}）" if why else "")
    direct = action == "direct"
    proxy_tip = "若该站点应经代理访问：在「切换规则」中将其设为「通过代理」。"

    if isinstance(e, _BadRequest):
        return _simple_info("ERR_INVALID_REQUEST", str(e),
                            "网关只处理标准的 HTTP 代理请求。",
                            tips=("本网关仅支持 http:// 明文代理与 CONNECT 隧道。",))

    if isinstance(e, asyncio.TimeoutError):
        tips = (proxy_tip,) if direct else ("确认上游代理程序在运行且网络可达。",)
        return {
            "err": "ERR_CONNECTION_TIMED_OUT", "title": "连接目标超时",
            "detail": f"连接 {target} 超过 {CONNECT_TIMEOUT:.0f} 秒仍未建立。",
            "summary": f"连接 {target} 超时（{CONNECT_TIMEOUT:.0f} 秒{route}）",
            "causes": ["网络不可达或延迟过高", "防火墙静默丢包",
                       "目标服务或上游代理无响应"],
            "tips": list(tips) + ["稍后重试；若持续超时，检查目标服务状态。"],
        }

    if isinstance(e, socks5.SocksError):
        msg = str(e)
        summary = f"经代理访问 {target} 失败：{msg}"
        if "无法连接代理" in msg or "连接代理" in msg:
            return {
                "err": "ERR_PROXY_CONNECTION_FAILED", "title": "无法连接上游代理",
                "detail": msg, "summary": summary,
                "causes": ["上游代理程序未启动", "上游地址或端口配置错误",
                           "本机防火墙拦截了到上游的连接"],
                "tips": ["在「代理服务器」页核对上游地址与端口",
                         "确认上游客户端已开启 SOCKS5 监听",
                         "用概览页「检测上游 SOCKS5」按钮验证"],
            }
        if any(k in msg for k in ("认证", "用户名", "密码")):
            return {
                "err": "ERR_PROXY_AUTH_FAILED", "title": "上游代理认证失败",
                "detail": msg, "summary": summary,
                "causes": ["上游要求认证而未填写账号", "用户名或密码错误"],
                "tips": ["在「代理服务器」页填写正确的用户名和密码"],
            }
        if "域名无法解析" in msg:
            return {
                "err": "ERR_NAME_NOT_RESOLVED", "title": f"代理端无法解析 {host}",
                "detail": msg, "summary": summary,
                "causes": ["代理服务器所在网络也查不到该域名",
                           "内网域名需要代理侧的内部 DNS 或 hosts 记录", "域名拼写错误"],
                "tips": ["核对域名拼写",
                         "确认代理服务器所在网络能解析该域名（内部 DNS / hosts）",
                         "若是公网域名，检查代理服务器的 DNS 设置"],
            }
        if "环路" in msg:
            return {
                "err": "ERR_PROXY_LOOP_DETECTED", "title": "已阻止代理环路",
                "detail": msg, "summary": summary,
                "causes": ["规则把网关或上游代理自身的地址指向了「通过代理」"],
                "tips": ["检查「切换规则」与「不代理列表」，"
                         "避免把网关/上游自身地址设为「通过代理」"],
            }
        return {
            "err": "ERR_SOCKS_CONNECTION_FAILED", "title": "上游代理连接失败",
            "detail": msg, "summary": summary,
            "causes": [f"上游代理返回错误：{msg}"],
            "tips": ["查看上游代理程序的日志", "用「检测上游 SOCKS5」验证上游是否正常"],
        }

    if isinstance(e, socket.gaierror) or (
            isinstance(e, OSError) and str(e).startswith("无法解析")):
        if direct:
            suffix = "*." + host.split(".", 1)[1] if host.count(".") >= 2 else host
            return {
                "err": "ERR_NAME_NOT_RESOLVED", "title": f"无法解析域名 {host}",
                "detail": "网关按规则对该域名走了直连，但本机 DNS 查询不到它的 IP 地址。",
                "summary": (f"无法解析域名 {host}（本地 DNS 查询失败{route}）。"
                            f"建议在「切换规则」中将其设为「通过代理」，或检查本机 DNS"),
                "causes": ["该域名是内网/私有域名，公网 DNS 没有记录"
                           "（常见于公司自建 GitLab、ERP 等）",
                           "本机 DNS 服务器不可用或配置有误", "域名拼写错误"],
                "tips": [f"若该站点应经代理访问：在「切换规则」中把 {suffix}（或 {host}）"
                         f"设为「通过代理」，域名将交给代理端远程解析（socks5h）",
                         f"若该站点应直连：检查本机 DNS 设置，可用 nslookup {host} 验证",
                         "核对网址拼写后重试"],
            }
        return {
            "err": "ERR_NAME_NOT_RESOLVED", "title": f"域名解析失败（{host}）",
            "detail": "走代理时目标域名本应由代理端解析；出现本地解析失败，"
                      "通常是上游代理地址本身无法解析。",
            "summary": f"域名解析失败（{host}{route}）。请检查上游代理地址与本机 DNS",
            "causes": ["上游代理地址填写的是域名且本机无法解析", "本机 DNS 不可用"],
            "tips": ["在「代理服务器」页把上游地址改为 IP 或可解析的域名",
                     "检查本机 DNS 设置"],
        }

    if isinstance(e, ConnectionRefusedError):
        tips = ([proxy_tip, "确认目标服务正在运行且端口正确"] if direct
                else ["确认上游代理与目标服务都在运行", "核对目标端口是否正确"])
        return {
            "err": "ERR_CONNECTION_REFUSED", "title": "目标拒绝连接",
            "detail": f"已尝试连接 {target}，但对方主动拒绝了连接。",
            "summary": (f"目标 {target} 拒绝连接{route}。"
                        f"服务可能未启动、端口不正确或被防火墙拦截"),
            "causes": ["目标服务未启动或已崩溃", "端口不正确（服务可能监听其他端口）",
                       "防火墙或安全软件拦截"],
            "tips": tips,
        }

    raw = getattr(e, "strerror", None) or str(e) or e.__class__.__name__
    if raw == "请求头过大":
        return _simple_info(
            "ERR_HEADER_TOO_LARGE", "请求头过大",
            f"请求头超过 {MAX_HEAD // 1024} KB 上限，已拒绝该请求。",
            causes=("客户端发送了异常大的请求头",),
            tips=("检查客户端是否携带了过大的 Cookie 或自定义头。",))
    return {
        "err": "ERR_CONNECTION_FAILED", "title": f"连接 {target} 失败",
        "detail": f"系统错误：{raw}",
        "summary": f"连接 {target} 失败{route}：{raw}",
        "causes": [f"操作系统报告：{raw}"],
        "tips": ["检查本机网络与防火墙设置",
                 "稍后重试；若持续失败，查看「最近连接」与 app.log 了解详情"],
    }


def _render_error(info: dict, entry: dict | None, code: int) -> str:
    """渲染自包含的 HTML 错误页（无外部依赖，明暗主题自适应）。

    版式参考：Chrome 的「标题 + 错误码」、Surge 的路由/规则展示、
    Squid/Privoxy 的「可能的原因 / 建议操作 / 版本时间戳页脚」。
    """
    entry = entry or {}
    host, port = entry.get("host", ""), entry.get("port", 0)
    action, why = entry.get("action", ""), entry.get("why", "")
    method = entry.get("method", "")
    target = f"{host}:{port}" if host else "—"
    esc = html.escape
    tags = [f'<span class="tag code">{esc(info["err"])}</span>']
    if action:
        tags.append(f'<span class="tag">路由：{"直连" if action == "direct" else "走代理"}</span>')
        if why:
            tags.append(f'<span class="tag">命中：{esc(why)}</span>')
    causes = "".join(f"<li>{esc(c)}</li>" for c in info["causes"])
    tips = "".join(f"<li>{esc(t)}</li>" for t in info["tips"])
    sections = ""
    if causes:
        sections += f"<h2>可能的原因</h2><ul>{causes}</ul>"
    if tips:
        sections += f"<h2>建议操作</h2><ul>{tips}</ul>"
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(info["title"])} - Socks Gateway</title>
<style>
:root {{ color-scheme: light dark; }}
body {{ margin:0; padding:48px 20px; font:15px/1.7 system-ui,-apple-system,"Segoe UI","Microsoft YaHei",sans-serif; background:#f6f7f9; color:#1f2329; }}
.card {{ max-width:640px; margin:0 auto; background:#fff; border:1px solid #e5e7eb; border-radius:12px; padding:32px 36px; }}
h1 {{ font-size:20px; margin:0 0 8px; }}
.target {{ font-family:ui-monospace,Consolas,monospace; color:#57606a; word-break:break-all; margin:0 0 16px; }}
.reason {{ margin:0 0 16px; }}
.meta {{ display:flex; flex-wrap:wrap; gap:8px; margin-bottom:4px; }}
.tag {{ font-size:12px; padding:2px 10px; border-radius:999px; background:#f0f2f5; color:#57606a; border:1px solid #e5e7eb; }}
.tag.code {{ font-family:ui-monospace,Consolas,monospace; color:#b42318; background:#fef3f2; border-color:#fecdca; }}
h2 {{ font-size:14px; margin:20px 0 6px; color:#57606a; }}
ul {{ margin:0; padding-left:20px; }}
li {{ margin:4px 0; }}
footer {{ margin-top:24px; padding-top:14px; border-top:1px solid #e5e7eb; font-size:12px; color:#8a919f; }}
@media (prefers-color-scheme: dark) {{
  body {{ background:#15181d; color:#e6e8eb; }}
  .card {{ background:#1f2329; border-color:#333a45; }}
  .target, h2 {{ color:#9aa3af; }}
  .tag {{ background:#2a3038; color:#9aa3af; border-color:#333a45; }}
  .tag.code {{ color:#f97066; background:#3a2323; border-color:#5c3030; }}
  footer {{ border-color:#333a45; color:#6b7280; }}
}}
</style>
</head>
<body>
<div class="card">
<h1>{esc(info["title"])}</h1>
<p class="target">{esc(method + " " if method else "")}{esc(target)}</p>
<p class="reason">{esc(info["detail"])}</p>
<div class="meta">{"".join(tags)}</div>
{sections}
<footer>Socks Gateway v{__version__} · {stamp} · 本页由本地网关生成（HTTP {code}）</footer>
</div>
</body>
</html>
"""


class _DNS:
    """带 TTL 的解析缓存。

    只缓存成功的解析结果，保存完整 addrinfo 列表（IPv4/IPv6 都留），
    连接时按顺序逐个尝试，等价于 asyncio 原来的行为。
    并发打同一域名时用「单飞」锁，避免抖动期把解析器打爆。

    键必须是 (host, port)：getaddrinfo 返回的 sockaddr 里带着端口，只按 host
    缓存的话，先解析过 80 再访问 443 会拿到 80 的地址，握手必然失败。
    """

    __slots__ = ("ttl", "max", "_c", "_locks")

    def __init__(self, ttl: float = DNS_TTL, maxsize: int = DNS_MAX):
        self.ttl = ttl
        self.max = maxsize
        self._c: dict[tuple[str, int], tuple[float, list]] = {}
        self._locks: dict[tuple[str, int], asyncio.Lock] = {}

    def get(self, host: str, port: int) -> list | None:
        key = (host, port)
        hit = self._c.get(key)
        if hit is None:
            return None
        if hit[0] < time.monotonic():
            self._c.pop(key, None)
            return None
        return hit[1]

    def put(self, host: str, port: int, infos: list) -> None:
        key = (host, port)
        if len(self._c) >= self.max and key not in self._c:
            self._c.pop(next(iter(self._c)), None)
        self._c[key] = (time.monotonic() + self.ttl, infos)

    def drop(self, host: str, port: int) -> None:
        self._c.pop((host, port), None)

    async def resolve(self, host: str, port: int) -> list:
        infos = self.get(host, port)
        if infos is not None:
            return infos
        key = (host, port)
        lock = self._locks.get(key)
        if lock is None:
            # 单线程事件循环里 setdefault 与后续 await 之间不会被抢占，够用
            lock = self._locks[key] = asyncio.Lock()
        async with lock:
            infos = self.get(host, port)
            if infos is not None:
                return infos
            loop = asyncio.get_running_loop()
            raw = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            infos = [(f, t, p, sa) for f, t, p, _cn, sa in raw
                     if f in (socket.AF_INET, socket.AF_INET6)]
            if not infos:
                raise OSError(f"无法解析 {host}")
            self.put(host, port, infos)
            if len(self._locks) > self.max:
                self._locks.clear()
            return infos


class Gateway:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.server: asyncio.AbstractServer | None = None
        self.running = False
        self.started_at: float | None = None
        self.listen = f"127.0.0.1:{cfg['listen']['port']}"
        # 请求头读取超时：客户端连上后只发半截头就停住（slowloris / 异常中断），
        # 没有超时的话 _read_head 会永久挂在 read()，对应 task 与 writer 一直被持有。
        # 做成可配置仅为测试方便，生产默认 15s，覆盖正常客户端的建连+发头时间。
        self.head_timeout = float(cfg.get("head_timeout", 15.0))
        self.stats = {"up": 0, "down": 0, "active": 0, "total": 0, "failed": 0}
        self.log: deque = deque(maxlen=200)
        self._tasks: set[asyncio.Task] = set()
        self._writers: set[asyncio.StreamWriter] = set()
        self._dns = _DNS()

    # ---------- 生命周期 ----------
    async def start(self) -> None:
        if self.running:
            return
        host = self.cfg["listen"].get("host") or "127.0.0.1"
        port = int(self.cfg["listen"]["port"])
        self.server = await asyncio.start_server(self._handle, host, port, backlog=256)
        self.running = True
        self.started_at = _now()
        self.listen = f"{host}:{port}"

    async def stop(self) -> None:
        self.running = False
        server, self.server = self.server, None

        # 1) 先停止接受新连接
        if server is not None:
            server.close()

        # 2) 再断开已建立的连接。顺序不能反：Python 3.12+ 的 wait_closed()
        #    会等所有连接处理完才返回，而连接恰恰要靠这一步关闭才会结束。
        writers = list(self._writers)
        self._writers.clear()
        for w in writers:
            _close_quietly(w)

        # 3) 取消在途请求
        tasks = [t for t in self._tasks if not t.done()]
        self._tasks.clear()
        for t in tasks:
            t.cancel()

        # 4) 兜底等待：对端不响应 / 半关闭时不至于无限拖住
        if server is not None:
            try:
                await asyncio.wait_for(server.wait_closed(), 3.0)
            except Exception:
                pass
        if tasks:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*tasks, return_exceptions=True), 3.0)
            except Exception:
                pass

        self.stats["active"] = 0

    # ---------- 路由判定 ----------
    def _route(self, host: str, force_proxy: bool = False) -> tuple[str, str]:
        if force_proxy:
            return "proxy", "网关自检"
        cfg = self.cfg
        if rulemod.match_bypass(host, cfg.get("bypass") or []):
            return "direct", "不代理列表"
        action, rule = rulemod.match_rule(host, cfg.get("rules") or [])
        if action:
            return action, f"规则 {rule.get('value')}"
        # 规则列表（gfwlist 等）命中的域名走代理，其余按默认动作
        rl = cfg.get("rule_list") or {}
        if rl.get("enabled") and rl.get("rules"):
            action2, rule2 = rulemod.match_rule(host, rl.get("rules") or [])
            if action2:
                return action2, "规则列表"
        return cfg.get("default_action", "proxy"), "默认"

    # ---------- 自检请求：强制走上游 ----------
    @staticmethod
    def _is_local_client(writer) -> bool:
        try:
            peer = writer.get_extra_info("peername") or ("", 0)
            return peer[0] in ("127.0.0.1", "::1", "::ffff:127.0.0.1")
        except Exception:
            return False

    def _force_proxy_requested(self, writer, header_blob: bytes) -> bool:
        """本机发来的自检请求：强制走上游，不再参与规则判定。

        只认环回对端。网关默认监听 127.0.0.1，但仍校验一次——万一端口被
        转发出去，外部请求不能靠这个头绕过规则。
        """
        if FORCE_PROXY_HEADER.encode() not in header_blob.lower():
            return False
        return self._is_local_client(writer)

    # ---------- 连接建立 ----------
    async def _dial(self, host: str, port: int, action: str):
        up = self.cfg["upstream"]
        listen_port = int(self.cfg["listen"]["port"])
        loopback = host in ("127.0.0.1", "localhost", "::1", "0.0.0.0")
        if loopback and port == listen_port:
            raise socks5.SocksError("目标指向网关自身，已阻止环路")
        if action == "proxy":
            if loopback and port == int(up["port"]):
                raise socks5.SocksError("目标指向代理自身，已阻止环路")
            return await socks5.connect(
                host, port,
                up["host"], int(up["port"]),
                username=up.get("username", ""),
                password=up.get("password", ""),
                remote_dns=self.cfg.get("dns_via_proxy", True) or up.get("scheme") == "socks5h",
                timeout=CONNECT_TIMEOUT,
            )
        return await self._direct_connect(host, port)

    async def _direct_connect(self, host: str, port: int):
        """直连。域名走 DNS 缓存，避免每请求一次 1.66ms 的解析开销。"""
        if _is_numeric_host(host):
            return await asyncio.wait_for(
                asyncio.open_connection(host, port), CONNECT_TIMEOUT)
        infos = self._dns.get(host, port)
        if infos is None:
            infos = await asyncio.wait_for(self._dns.resolve(host, port), CONNECT_TIMEOUT)
        loop = asyncio.get_running_loop()
        last: OSError | None = None
        for family, sock_type, proto, sockaddr in infos:
            sock = socket.socket(family, sock_type, proto)
            sock.setblocking(False)
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            try:
                await asyncio.wait_for(loop.sock_connect(sock, sockaddr), CONNECT_TIMEOUT)
                return await asyncio.open_connection(sock=sock)
            except (OSError, asyncio.TimeoutError) as e:
                last = e if isinstance(e, OSError) else None
                try:
                    sock.close()
                except OSError:
                    pass
        # 缓存里的地址全部失败：丢掉缓存，退回一次完整解析（可能是 CDN 换 IP）
        self._dns.drop(host, port)
        try:
            return await asyncio.wait_for(
                asyncio.open_connection(host, port), CONNECT_TIMEOUT)
        except OSError as e:
            raise (last or e) from e

    # ---------- 主处理 ----------
    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        task = asyncio.current_task()
        if task:
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        self._writers.add(writer)
        entry = None
        try:
            try:
                head, rest = await self._read_head(
                    reader, self.head_timeout, self.head_timeout)
            except asyncio.TimeoutError:
                await self._bad(writer, None, 502, _simple_info(
                    "ERR_HEADER_TIMEOUT", "请求头接收超时",
                    "客户端连接后未在规定时间内发送完整请求头。",
                    causes=("客户端异常中断或网络过慢",),
                    tips=("重试；若频繁出现，检查客户端或网络。",)))
                return
            if head is None:
                return                                  # 客户端还没发东西就断了
            first, _, header_blob = head.partition(b"\r\n")
            parts = first.decode("latin-1").split(" ", 2)
            if len(parts) != 3:
                raise _BadRequest("请求行格式错误")
            method, target, version = parts

            host, port, path, is_connect = self._target_of(method, target)
            force = (not is_connect) and self._force_proxy_requested(writer, header_blob)
            action, why = self._route(host, force_proxy=force)
            entry = self._log(method, host, port, action, why)

            await self._forward(entry, method, version, header_blob, rest, path,
                                is_connect, host, port, action, reader, writer)
        except _BadRequest as e:
            await self._bad(writer, entry, 400, _error_info(e, entry))
        except asyncio.TimeoutError as e:
            await self._bad(writer, entry, 502, _error_info(e, entry))
        except (socks5.SocksError, OSError) as e:
            await self._bad(writer, entry, 502, _error_info(e, entry))
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            await self._bad(writer, entry, 502, f"{e.__class__.__name__}: {e}")
        finally:
            if entry is not None:
                # 一条客户端连接只对应一个 entry，减一必须和 _log 严格配对
                self.stats["active"] = max(0, self.stats["active"] - 1)
            self._writers.discard(writer)
            _close_quietly(writer)

    @staticmethod
    def _target_of(method: str, target: str) -> tuple[str, int, str, bool]:
        """从请求行取出 (host, port, path, 是否 CONNECT)。

        这里是网关唯一读 HTTP 语义的地方：不解析请求头、不判断请求体、
        不看后续字节。取到目标之后一律按字节流转发。
        """
        if method.upper() == "CONNECT":
            raw_host, _, port_s = target.rpartition(":")
            if not raw_host:
                raw_host, port_s = target, "443"
            host = raw_host.strip("[]")
            if not host:
                raise _BadRequest("CONNECT 缺少目标主机")
            port = int(port_s) if port_s.isdigit() else 443
            return host, port, "", True

        parts = urlsplit(target)
        if parts.scheme.lower() != "http" or not parts.hostname:
            raise _BadRequest("只支持代理 http:// 与 CONNECT 请求")
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        return parts.hostname, parts.port or 80, path, False

    async def _forward(self, entry, method, version, header_blob, rest, path,
                       is_connect, host, port, action, reader, writer):
        """建立上游连接，把请求送出去，然后原样双向搬运直到结束。"""
        up_r, up_w = await self._dial(host, port, action)
        try:
            entry["status"] = "已连接"
            if is_connect:
                writer.write(b"HTTP/1.1 200 Connection Established\r\n"
                             b"Proxy-Agent: SocksGateway\r\n\r\n")
                await writer.drain()
                # 200 一发出，客户端就进入隧道模式，后面只能断开、不能再回 HTTP 错误
                entry["connected"] = True
                payload = rest                     # 隧道里客户端可能已经发了首包
            else:
                payload = self._origin_request(method, path, version, header_blob) + rest
            try:
                if payload:
                    up_w.write(payload)
                    self._count(entry, "up", len(payload))
                    await up_w.drain()
                # 真正开始搬运之后，源站的响应字节会直接透给客户端，出错只能断开
                entry["connected"] = True
                # 两条路都用 RELAY_LINGER，差别只在宽限的适用方向：
                # 明文 HTTP 仅在上行先结束时等（客户端发完请求就半关闭时，
                # 响应还得留时间把尾巴发完）；CONNECT 任一方向先结束都等。
                await self._relay(reader, writer, up_r, up_w, entry,
                                  linger=RELAY_LINGER,
                                  up_first_only=not is_connect)
            finally:
                _close_quietly(up_w)
        except BaseException as e:
            if entry["status"] != "完成":
                entry["status"] = "失败"
                entry["error"] = getattr(e, "strerror", None) or str(e) or e.__class__.__name__
            _close_quietly(up_w)
            raise

    @staticmethod
    def _origin_request(method: str, path: str, version: str,
                        header_blob: bytes) -> bytes:
        """把客户端的绝对地址请求改写成源站能认的 origin-form。

        只做两件事：请求行去掉 scheme://host；剥掉逐跳头并声明 `Connection: close`。
        其余头原样透传（字节级），不重新排序、不改大小写。
        """
        lines = []
        for raw in header_blob.split(b"\r\n"):
            if not raw.strip():
                continue
            name = raw.split(b":", 1)[0].strip().decode("latin-1").lower()
            if name in _DROP_HEADERS:
                continue
            lines.append(raw)
        lines.append(b"Connection: close")
        return (f"{method} {path} {version}\r\n".encode("latin-1", "replace")
                + b"\r\n".join(lines) + b"\r\n\r\n")

    # ---------- 双向转发 ----------
    async def _relay(self, cr, cw, ur, uw, entry: dict, linger: float = 0.0,
                     up_first_only: bool = False):
        """两个方向各一个 pipe，读到 EOF 就只发 FIN。

        linger 是一个方向结束后给另一方向的宽限；up_first_only 决定何时给：
        - False（CONNECT）：任一方向先结束都给——隧道的主动关闭方不固定；
        - True（明文 HTTP）：仅上行（请求方向）先结束时给。客户端发完请求
          就半关闭是合法行为，此刻响应可能还在路上，立即 cancel 会把它掐断；
          响应方向先结束则这次转发已经完成，照旧立即收尾，不等客户端关
          socket（日志耗时和 task 寿命都不该被宽限撑大）。
        """
        async def pipe(src, dst, key, finish_on_end=False):
            try:
                while True:
                    data = await src.read(CHUNK)
                    if not data:
                        break
                    dst.write(data)
                    await dst.drain()
                    self._count(entry, key, len(data))
            except (OSError, asyncio.IncompleteReadError):
                pass
            finally:
                try:
                    if dst.can_write_eof():
                        dst.write_eof()
                except Exception:
                    pass
                if finish_on_end and entry["status"] != "完成":
                    self._finish(entry)      # 响应方向结束即为本次转发的耗时

        up_pipe = asyncio.create_task(pipe(cr, uw, "up"))
        down_pipe = asyncio.create_task(pipe(ur, cw, "down", finish_on_end=True))
        tasks = [up_pipe, down_pipe]
        try:
            _done, pending = await asyncio.wait(
                tasks, return_when=asyncio.FIRST_COMPLETED)
            # 上行先结束而响应方向还没完：留宽限等响应把尾巴发完；
            # 响应方向先结束则转发已完成，立即收尾，不等客户端关 socket。
            if pending and linger > 0 and (not up_first_only or up_pipe in _done):
                await asyncio.wait(pending, timeout=linger)
        finally:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        if entry["status"] != "完成":
            self._finish(entry)

    # ---------- 工具 ----------
    def _count(self, entry: dict, key: str, n: int) -> None:
        self.stats[key] += n
        entry[key] += n

    @staticmethod
    def _finish(entry: dict) -> None:
        entry["status"] = "完成"
        entry["ms"] = int((time.monotonic() - entry["t0"]) * 1000)

    def _log(self, method, host, port, action, why) -> dict:
        entry = {
            "t0": time.monotonic(),
            "time": time.strftime("%H:%M:%S"),
            "method": method,
            "host": host,
            "port": port,
            "action": action,
            "why": why,
            "status": "连接中",
            "connected": False,
            "up": 0,
            "down": 0,
            "ms": 0,
            "error": "",
        }
        self.stats["total"] += 1
        self.stats["active"] += 1
        self.log.appendleft(entry)
        return entry

    async def _bad(self, writer, entry, code: int, info: dict) -> None:
        """记失败并尽量回一个 HTML 错误页；已经在转发中的连接只能断开。"""
        self.stats["failed"] += 1
        if entry is not None:
            entry["status"] = "失败"
            entry["error"] = info["summary"]
            entry["ms"] = int((time.monotonic() - entry["t0"]) * 1000)
        if entry is not None and entry.get("connected"):
            _close_quietly(writer)
            return
        try:
            await self._fail(writer, code, info, entry)
        except Exception:
            _close_quietly(writer)

    @staticmethod
    async def _read_head(reader, first_byte_timeout: float, head_timeout: float):
        """读到 `\\r\\n\\r\\n` 为止。

        第一个字节到达之前按 first_byte_timeout 计，到达之后换成 head_timeout
        （整头时限），这样一个慢但在正常发送的客户端不会被误判为半开连接。
        """
        loop = asyncio.get_running_loop()
        buf = b""
        deadline = loop.time() + first_byte_timeout
        while b"\r\n\r\n" not in buf:
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise asyncio.TimeoutError
            chunk = await asyncio.wait_for(reader.read(8192), remaining)
            if not chunk:
                return None, b""
            if not buf:
                deadline = loop.time() + head_timeout   # 首字节到达，切计时器
            buf += chunk
            if len(buf) > MAX_HEAD:
                raise OSError("请求头过大")
        head, _, rest = buf.partition(b"\r\n\r\n")
        return head, rest

    @staticmethod
    async def _fail(writer, code: int, info: dict, entry: dict | None = None):
        # 顶部注释是机器可读摘要：app.py 的出网自检靠「Socks Gateway:」标记
        # 识别网关自产 502 并提取原因；curl 调试时也能一眼看到结论。
        body = (f"<!-- Socks Gateway: {info['summary']} -->\n"
                + _render_error(info, entry, code)).encode("utf-8")
        reason = _REASON.get(code, "Error")
        writer.write(
            f"HTTP/1.1 {code} {reason}\r\n"
            f"Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n"
            f"X-SocksGateway-Error: {info['err']}\r\n"
            f"Proxy-Agent: SocksGateway\r\n\r\n".encode("latin-1") + body
        )
        await writer.drain()
        writer.close()

    def snapshot(self) -> dict:
        return {
            "running": self.running,
            "listen": self.listen,
            "uptime": int(_now() - self.started_at) if self.started_at and self.running else 0,
            "stats": dict(self.stats),
            "log": list(self.log)[:LOG_LIMIT],
        }
