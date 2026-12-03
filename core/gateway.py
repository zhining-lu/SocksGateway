"""本地 HTTP 代理网关：接收系统代理流量 → 按规则直连或转交上游 SOCKS5（socks5h）

它负责三件事：
1. HTTP / HTTPS(CONNECT) 请求的接管与转发；
2. 「不代理的地址列表」与「切换规则」的路由判定（可直连、可走代理）；
3. 流量统计与最近请求日志（给界面展示）。
"""
from __future__ import annotations

import asyncio
import socket
import time
from collections import deque
from urllib.parse import urlsplit

from . import rules as rulemod
from . import socks5

MAX_HEAD = 64 * 1024
# 「最近请求」页返回给界面的条数上限（deque 本身留 200 条缓冲，够覆盖这个上限）。
LOG_LIMIT = 120

# 自检请求标记：主页「检测网关出网」用它强制走上游，跳过规则判定。
# 只在明文 HTTP 代理路径上生效，且只认本机来源（见 _force_proxy_requested）。
FORCE_PROXY_HEADER = "x-socksgateway-force-proxy"
# 转发块大小。每块要走一次事件循环（读、写、drain），实测块越大往返次数越少、
# 吞吐越高；128 KB 之后收益基本饱和（再大只是多占内存），故定在这里。
CHUNK = 128 * 1024

# ---- 时延相关参数（数值来自本机实测，见 README/提交说明） ----
# 明文 HTTP 的上游连接复用：GET/HEAD 且响应能定界时才回收连接。
# 单次 TCP 建连在本机是 0.34 ms 的阻塞系统调用，60 并发下等于每请求多付一次。
POOL_TTL = 20.0            # 空闲连接最长保留时间，超过即丢弃（源站通常 5~60s 回收）
POOL_MAX_IDLE = 96         # 全部空闲连接上限
POOL_MAX_PER_KEY = 24      # 单 (路由, 主机, 端口) 空闲连接上限
# DNS 缓存：Windows 解析器热缓存单次仍要约 1.66 ms（线程池跳转 + API 调用），
# 直连模式下每个请求都要付一次；缓存后同域名 TTL 内为纯内存查表。
DNS_TTL = 60.0
DNS_MAX = 1024
# 源站响应头超时：只约束「发出请求到收到响应头」，响应体按需慢慢传。
RESP_HEAD_TIMEOUT = 60.0
# 客户端连接上「下一个请求」的等待时间。HTTP/1.1 允许服务端主动关空闲连接，
# 但太短会让浏览器白丢连接，太长会占住 socket，30s 是常见取值。
IDLE_TIMEOUT = 30.0
# 请求体上传的空闲超时：客户端声明了长度却不再发数据，不能无限等。
UP_BODY_TIMEOUT = 120.0


def _now() -> float:
    return time.time()


def _close_quietly(w) -> None:
    try:
        w.close()
    except Exception:
        pass


class _BadRequest(Exception):
    """请求行不是「方法 目标 版本」三段式。"""


def _is_numeric_host(host: str) -> bool:
    """字面量 IP 不必查 DNS（asyncio 内部对数字地址本来也有快速路径）。"""
    return host[:1].isdigit() or ":" in host


class _DNS:
    """带 TTL 的解析缓存。

    只缓存成功的解析结果，保存完整 addrinfo 列表（IPv4/IPv6 都留），
    连接时按顺序逐个尝试，等价于 asyncio 原来的行为。
    并发打同一域名时用「单飞」锁，避免抖动期把解析器打爆。
    """

    __slots__ = ("ttl", "max", "_c", "_locks")

    def __init__(self, ttl: float = DNS_TTL, maxsize: int = DNS_MAX):
        self.ttl = ttl
        self.max = maxsize
        self._c: dict[str, tuple[float, list]] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    def get(self, host: str) -> list | None:
        hit = self._c.get(host)
        if hit is None:
            return None
        if hit[0] < time.monotonic():
            self._c.pop(host, None)
            return None
        return hit[1]

    def put(self, host: str, infos: list) -> None:
        if len(self._c) >= self.max and host not in self._c:
            self._c.pop(next(iter(self._c)), None)
        self._c[host] = (time.monotonic() + self.ttl, infos)

    def drop(self, host: str) -> None:
        self._c.pop(host, None)

    async def resolve(self, host: str, port: int) -> list:
        infos = self.get(host)
        if infos is not None:
            return infos
        lock = self._locks.get(host)
        if lock is None:
            # 单线程事件循环里 setdefault 与后续 await 之间不会被抢占，够用
            lock = self._locks[host] = asyncio.Lock()
        async with lock:
            infos = self.get(host)
            if infos is not None:
                return infos
            loop = asyncio.get_running_loop()
            raw = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            infos = [(f, t, p, sa) for f, t, p, _cn, sa in raw
                     if f in (socket.AF_INET, socket.AF_INET6)]
            if not infos:
                raise OSError(f"无法解析 {host}")
            self.put(host, infos)
            if len(self._locks) > self.max:
                self._locks.clear()
            return infos


def _header_map(head: bytes) -> dict[str, str]:
    """响应头 → {小写名: 值}，重复头用逗号拼接（Connection 可能多次出现）。"""
    out: dict[str, str] = {}
    for line in head.split(b"\r\n")[1:]:
        if not line or b":" not in line:
            continue
        name, _, value = line.partition(b":")
        key = name.strip().decode("latin-1").lower()
        val = value.strip().decode("latin-1")
        out[key] = f"{out[key]},{val}" if key in out else val
    return out


def _status_of(head: bytes) -> int:
    try:
        return int(head.split(b" ", 2)[1])
    except (IndexError, ValueError):
        return 0


def _client_head(head: bytes, keep_alive: bool) -> bytes:
    """改写响应头给客户端：连接管理只由「客户端这一跳」决定。

    源站回的是它自己那一跳的意愿（通常是 keep-alive），不能直接透传给客户端；
    这里去掉逐跳头，按网关对客户端连接的判定写入 keep-alive 或 close。
    """
    lines = head.split(b"\r\n")
    out = [lines[0]]
    for line in lines[1:]:
        if not line:
            continue
        name = line.split(b":", 1)[0].strip().lower()
        if name in (b"connection", b"keep-alive", b"proxy-connection"):
            continue
        out.append(line)
    out.append(b"Connection: keep-alive" if keep_alive else b"Connection: close")
    return b"\r\n".join(out) + b"\r\n\r\n"


# 幂等方法：池里拿到死连接时重发一次没有副作用
IDEMPOTENT = {"GET", "HEAD", "OPTIONS", "DELETE", "PUT"}


def _request_plan(head_txt: str, rest: bytes):
    """请求体能否定界。返回 ("none",) 或 ("len", n)；None 表示这条请求不可复用。

    chunked 请求体要跟踪分块边界才能知道下一个请求从哪开始，收益小、风险大，
    这类请求回退到「一请求一连接」的旧路径。
    """
    low = head_txt.lower()
    if "transfer-encoding:" in low:
        return None
    cl = None
    for line in head_txt.split("\r\n"):
        if line.lower().startswith("content-length:"):
            try:
                cl = int(line.split(":", 1)[1].strip())
            except ValueError:
                return None
    if cl is None:
        # 没有长度声明：只有头后确实没有字节才算「无请求体」
        return ("none",) if not rest else None
    if cl < 0 or len(rest) > cl:
        return None          # 长度非法，或头后跟了超出请求体的字节（流水线）
    return ("len", cl)


def _wants_keepalive(version: str, header_blob: bytes) -> bool:
    """客户端这一跳是否希望保持连接。Connection 是逐跳头，只看客户端自己的声明。"""
    tokens = set()
    for line in header_blob.decode("latin-1", "replace").split("\r\n"):
        name, _, value = line.partition(":")
        if name.strip().lower() in ("connection", "proxy-connection"):
            tokens.update(t.strip().lower() for t in value.split(",") if t.strip())
    if "close" in tokens:
        return False
    if version.upper().startswith("HTTP/1.0"):
        return "keep-alive" in tokens
    return True


def _liveness_ok(reader, w) -> bool:
    """池里的空闲连接可能已被源站悄悄关掉，取用前先判活。

    Proactor 上 transport 始终挂着一个重叠读，对端 FIN 到达会立刻变成 EOF，
    因此 reader.at_eof() 就是可靠的「已经断了」信号，不需要再对 socket 做
    MSG_PEEK（TransportSocket 也不暴露 recv）。
    """
    if w.is_closing() or reader.at_eof():
        return False
    return True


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
        # 同一客户端连接上，等待下一个请求的空闲上限（含半截头）
        self.idle_timeout = float(cfg.get("idle_timeout", IDLE_TIMEOUT))
        self.stats = {"up": 0, "down": 0, "active": 0, "total": 0, "failed": 0}
        self.log: deque = deque(maxlen=200)
        self._tasks: set[asyncio.Task] = set()
        self._writers: set[asyncio.StreamWriter] = set()
        # 明文 HTTP 的上游空闲连接池：key = (路由, 主机, 端口)
        self._pool: dict[tuple, list] = {}
        self._pool_size = 0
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
        #    会等所有连接处理完才返回，而连接恰恰要靠这一步关闭才会结束，
        #    先 await 就会一直挂到调用方超时（有 keep-alive 连接时必现）。
        writers = list(self._writers)
        self._writers.clear()
        for w in writers:
            try:
                w.close()
            except Exception:
                pass

        # 2.5) 池里的空闲上游连接不在 _writers 中，单独关掉，否则端口关了它还挂着
        self._pool_clear()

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
        loopback = host in ("127.0.0.1", "localhost", "::1", "[::1]", "0.0.0.0")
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
                timeout=15.0,
            )
        return await self._direct_connect(host, port)

    async def _direct_connect(self, host: str, port: int):
        """直连。域名走 DNS 缓存，避免每请求一次 1.66ms 的解析开销。"""
        if _is_numeric_host(host):
            return await asyncio.wait_for(asyncio.open_connection(host, port), 15.0)
        infos = self._dns.get(host)
        if infos is None:
            infos = await asyncio.wait_for(self._dns.resolve(host, port), 15.0)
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
                await asyncio.wait_for(loop.sock_connect(sock, sockaddr), 15.0)
                return await asyncio.open_connection(sock=sock)
            except (OSError, asyncio.TimeoutError) as e:
                last = e if isinstance(e, OSError) else None
                try:
                    sock.close()
                except OSError:
                    pass
        # 缓存里的地址全部失败：丢掉缓存，退回一次完整解析（可能是 CDN 换 IP）
        self._dns.drop(host)
        try:
            return await asyncio.wait_for(asyncio.open_connection(host, port), 15.0)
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
                req = await self._next_request(reader, self.head_timeout)
            except asyncio.TimeoutError:
                # 半开连接（只发部分请求头就停住）不能永久占用 task/writer
                raise socks5.SocksError("请求头接收超时") from None
            except _BadRequest:
                await self._fail(writer, 400, "请求格式错误")
                return
            if req is None:
                return
            method, target, version, header_blob, rest = req

            if method.upper() == "CONNECT":
                entry = None
                try:
                    entry = await self._handle_connect(target, reader, writer, rest)
                finally:
                    self.stats["active"] = max(0, self.stats["active"] - 1)
            else:
                # 明文请求可能继续在这条连接上服务后续请求，active 由每个请求自己结算
                await self._serve_plain(reader, writer, method, target, version,
                                        header_blob, rest)
        except (socks5.SocksError, OSError, asyncio.TimeoutError) as e:
            msg = getattr(e, "strerror", None) or str(e) or e.__class__.__name__
            self.stats["failed"] += 1
            if entry is not None:
                entry["status"] = "失败"
                entry["error"] = msg
            try:
                await self._fail(writer, 502, msg)
            except Exception:
                pass
        except (asyncio.IncompleteReadError, ConnectionResetError):
            pass
        except Exception as e:  # noqa: BLE001
            self.stats["failed"] += 1
            if entry is not None:
                entry["status"] = "失败"
                entry["error"] = f"{e.__class__.__name__}: {e}"
        finally:
            self._writers.discard(writer)
            try:
                writer.close()
            except Exception:
                pass

    async def _next_request(self, reader, timeout: float):
        """读一个请求头。返回 (method, target, version, header_blob, rest)；
        EOF 返回 None；格式错误抛 _BadRequest；超时抛 asyncio.TimeoutError。"""
        head, rest = await asyncio.wait_for(self._read_head(reader), timeout)
        if head is None:
            return None
        first, _, header_blob = head.partition(b"\r\n")
        parts = first.decode("latin-1").split(" ", 2)
        if len(parts) != 3:
            raise _BadRequest
        return parts[0], parts[1], parts[2], header_blob, rest

    async def _serve_plain(self, reader, writer, method, target, version,
                           header_blob, rest):
        """在同一条客户端连接上串行服务多个请求，直到客户端不再要求复用。"""
        while True:
            keep = await self._one_plain(method, target, version, header_blob,
                                         reader, writer, rest)
            if not keep:
                return
            try:
                req = await self._next_request(reader, self.idle_timeout)
            except asyncio.TimeoutError:
                return                     # 空闲超时：正常关掉，不算失败
            except _BadRequest:
                try:
                    await self._fail(writer, 400, "请求格式错误")
                except Exception:
                    pass
                return
            if req is None:
                return                     # 客户端关闭了连接
            method, target, version, header_blob, rest = req
            if method.upper() == "CONNECT":
                await self._fail(writer, 400, "不支持在同一条连接上再次 CONNECT")
                return

    async def _handle_connect(self, target: str, reader, writer, rest: bytes):
        host, _, port_s = target.rpartition(":")
        if not host:
            host, port_s = target, "443"
        port = int(port_s) if port_s.isdigit() else 443
        action, why = self._route(host)
        entry = self._log(method="CONNECT", host=host, port=port, action=action, why=why)
        up_r, up_w = await self._dial(host, port, action)
        writer.write(b"HTTP/1.1 200 Connection Established\r\n"
                     b"Proxy-Agent: SocksGateway\r\n\r\n")
        await writer.drain()
        entry["status"] = "已连接"
        entry["connected"] = True
        if rest:
            up_w.write(rest)
            await up_w.drain()
        await self._relay(reader, writer, up_r, up_w, entry)
        return entry

    async def _one_plain(self, method, target, version, header_blob, reader, writer,
                         rest) -> bool:
        """服务一个明文请求，返回这条客户端连接是否还能继续用。"""
        if not target.lower().startswith("http://"):
            await self._fail(writer, 400, "只支持代理 http:// 与 CONNECT 请求")
            return False
        parts = urlsplit(target)
        host = parts.hostname or ""
        port = parts.port or 80
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        action, why = self._route(host, force_proxy=self._force_proxy_requested(writer, header_blob))
        entry = self._log(method=method, host=host, port=port, action=action, why=why)
        try:
            return await self._forward_plain(entry, method, host, port, path, version,
                                             header_blob, reader, writer, rest, action)
        except BaseException as e:
            # 让「最近请求」里的条目能反映失败原因，而不是停在「转发中」
            entry["status"] = "失败"
            entry["error"] = getattr(e, "strerror", None) or str(e) or e.__class__.__name__
            raise
        finally:
            self.stats["active"] = max(0, self.stats["active"] - 1)

    async def _forward_plain(self, entry, method, host, port, path, version,
                             header_blob, reader, writer, rest, action) -> bool:
        up_method = method.upper()
        head_txt = header_blob.decode("latin-1", "replace")
        rplan = _request_plan(head_txt, rest)

        if rplan is None:
            # 请求体不可定界（chunked / 流水线）：这条连接只能一请求一用，
            # 上游也只能用 close，靠读到 EOF 判断响应结束。
            up_r, up_w = await self._dial(host, port, action)
            try:
                headers = self._rewrite_headers(header_blob, host, port, False)
                req = f"{method} {path} {version}\r\n{headers}\r\n\r\n"
                up_w.write(req.encode("latin-1", "replace") + rest)
                await up_w.drain()
                entry["status"] = "转发中"
                await self._relay(reader, writer, up_r, up_w, entry)
            finally:
                _close_quietly(up_w)
            return False

        # ---- 上游这一跳：能定界就保持 keep-alive，与客户端的意愿无关 ----
        key = (action, host.lower(), port)
        wants_expect = "100-continue" in head_txt.lower()
        headers = self._rewrite_headers(header_blob, host, port, True,
                                        strip_expect=wants_expect)
        req_b = f"{method} {path} {version}\r\n{headers}\r\n\r\n".encode("latin-1", "replace")

        body_len = rplan[1] if rplan[0] == "len" else 0
        body_rest = rest[:body_len]
        body_left = body_len - len(body_rest)
        if wants_expect and not rest:
            # 客户端在等 100 Continue 才发 body，直接由网关应答（上游那头已去掉该头）
            writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            await writer.drain()

        up_r = up_w = None
        head = b""
        for attempt in (0, 1):
            conn = self._pool_take(key) if attempt == 0 else None
            reused = conn is not None
            if conn is None:
                conn = await self._dial(host, port, action)
            up_r, up_w = conn
            consumed = False
            try:
                up_w.write(req_b)
                if body_rest:
                    up_w.write(body_rest)
                    self._count_up(entry, len(body_rest))
                await up_w.drain()
                if body_left:
                    # 从这里开始要从客户端搬数据，一旦出错就没法重发了
                    consumed = True
                    await self._pump_upstream_body(reader, up_w, body_left, entry)
                head = await asyncio.wait_for(up_r.readuntil(b"\r\n\r\n"),
                                              RESP_HEAD_TIMEOUT)
                break
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError,
                    ConnectionError, OSError, asyncio.TimeoutError):
                _close_quietly(up_w)
                up_r = up_w = None
                # 只有「拿的是池里的连接、还没读客户端数据、且方法幂等」才值得重发
                if not reused or consumed or up_method not in IDEMPOTENT:
                    raise
                # 复用的连接大概率已被源站按空闲超时回收，换一条新连接重来一次
        if up_r is None:
            raise socks5.SocksError("上游连接已失效")

        status = _status_of(head)
        # 100 Continue / 103 Early Hints 之类是临时响应，先原样转给客户端，继续等最终响应
        while 100 <= status < 200 and status != 101:
            writer.write(head)
            await writer.drain()
            head = await asyncio.wait_for(up_r.readuntil(b"\r\n\r\n"), RESP_HEAD_TIMEOUT)
            status = _status_of(head)
        hdrs = _header_map(head)
        if status == 101:
            # 协议升级（明文 WebSocket 等）：原样转发头，之后按裸隧道处理，不能复用
            writer.write(head)
            await writer.drain()
            entry["status"] = "转发中"
            await self._relay(reader, writer, up_r, up_w, entry)
            return False

        # 先定好响应体的定界方式再去写客户端：定界方式非法时还能干净地回 502
        plan = self._body_plan(up_method, status, hdrs)
        # 客户端连接能否继续用：客户端要复用 + 响应可定界（否则只能靠断开传递结束）
        client_keep = _wants_keepalive(version, header_blob) and plan[0] != "eof"
        writer.write(_client_head(head, client_keep))
        entry["status"] = "转发中"
        try:
            body_complete = await self._pump_body(plan, up_r, writer, entry)
        except (ConnectionError, OSError, asyncio.IncompleteReadError,
                socks5.SocksError, asyncio.TimeoutError):
            # 响应头已经发出去了，这里不能再补一个 502：直接标记失败并断开，
            # 客户端会看到被截断的响应体（上游已坏，没有更好的选择）。
            _close_quietly(up_w)
            self.stats["failed"] += 1
            entry["status"] = "失败"
            entry["error"] = "响应体传输中断"
            return False

        if body_complete and "close" not in (hdrs.get("connection") or "").lower():
            # HTTP/1.0 源站默认不回 keep-alive，只有显式声明才能复用
            keep = "keep-alive" in (hdrs.get("connection") or "").lower()
            if keep or not head.startswith(b"HTTP/1.0"):
                self._pool_put(key, up_r, up_w)
            else:
                _close_quietly(up_w)
        else:
            _close_quietly(up_w)
        entry["status"] = "完成"
        entry["ms"] = int((_now() - entry["t0"]) * 1000)
        return client_keep and body_complete

    # ---------- 上游连接池（仅明文 GET/HEAD） ----------
    def _pool_take(self, key: tuple):
        stack = self._pool.get(key)
        now = time.monotonic()
        while stack:
            reader, w, ts = stack.pop()
            self._pool_size -= 1
            if now - ts <= POOL_TTL and _liveness_ok(reader, w):
                if not stack:
                    self._pool.pop(key, None)
                return reader, w
            _close_quietly(w)   # 空闲太久、已被关掉、或对端已断开，丢弃
        if stack is not None:
            self._pool.pop(key, None)
        return None

    def _pool_put(self, key: tuple, reader, w) -> None:
        if self._pool_size >= POOL_MAX_IDLE:
            _close_quietly(w)
            return
        stack = self._pool.setdefault(key, [])
        if len(stack) >= POOL_MAX_PER_KEY:
            _close_quietly(w)
            return
        stack.append((reader, w, time.monotonic()))
        self._pool_size += 1

    def _pool_clear(self) -> None:
        for stack in self._pool.values():
            for _r, w, _ts in stack:
                _close_quietly(w)
        self._pool.clear()
        self._pool_size = 0

    # ---------- 响应体定界转发 ----------
    def _count_down(self, entry: dict, n: int) -> None:
        self.stats["down"] += n
        entry["down"] += n

    def _count_up(self, entry: dict, n: int) -> None:
        self.stats["up"] += n
        entry["up"] += n

    async def _pump_upstream_body(self, src, dst, n: int, entry: dict) -> None:
        """把客户端请求体按精确长度搬到上游（不缓存，边读边转）。"""
        while n > 0:
            try:
                data = await asyncio.wait_for(src.read(min(CHUNK, n)), UP_BODY_TIMEOUT)
            except asyncio.TimeoutError:
                raise socks5.SocksError("请求体上传超时") from None
            if not data:
                raise asyncio.IncompleteReadError(b"", n)
            dst.write(data)
            n -= len(data)
            self._count_up(entry, len(data))
            await dst.drain()

    async def _pump_exact(self, src, dst, n: int, entry: dict, drain: bool = True) -> None:
        while n > 0:
            data = await src.read(min(CHUNK, n))
            if not data:
                raise asyncio.IncompleteReadError(b"", n)
            dst.write(data)
            n -= len(data)
            self._count_down(entry, len(data))
            if drain:
                # 每块都 drain，避免大响应把整个响应体堆在写缓冲里
                await dst.drain()
        if not drain:
            await dst.drain()

    async def _pump_chunked(self, src, dst, entry: dict) -> bool:
        while True:
            line = await src.readuntil(b"\r\n")
            dst.write(line)
            try:
                size = int(line.split(b";", 1)[0].strip(), 16)
            except ValueError:
                raise socks5.SocksError("分块响应格式错误") from None
            if size == 0:
                while True:                     # trailer 段，以空行结束
                    tail = await src.readuntil(b"\r\n")
                    dst.write(tail)
                    if tail == b"\r\n":
                        break
                await dst.drain()
                return True
            await self._pump_exact(src, dst, size, entry, drain=False)
            dst.write(await src.readexactly(2))  # 每个 chunk 末尾的 CRLF
            await dst.drain()

    async def _pump_eof(self, src, dst, entry: dict) -> None:
        while True:
            # 无定界的响应只能读到 EOF。若源站不守规矩（既不给长度也不关连接），
            # 这里会一直挂着；给个足够宽松的空闲超时兜底，避免永久占用连接。
            try:
                data = await asyncio.wait_for(src.read(CHUNK), 120.0)
            except asyncio.TimeoutError:
                raise socks5.SocksError("响应体长时间无数据") from None
            if not data:
                break
            dst.write(data)
            await dst.drain()
            self._count_down(entry, len(data))

    @staticmethod
    def _body_plan(method: str, status: int, hdrs: dict) -> tuple:
        """决定响应体的定界方式：none / len / chunked / eof。"""
        te = (hdrs.get("transfer-encoding") or "").lower()
        if method == "HEAD" or status in (204, 304) or 100 <= status < 200:
            return ("none",)
        if "chunked" in te:
            return ("chunked",)
        cl = hdrs.get("content-length")
        if cl is not None:
            try:
                # 重复的同值 Content-Length 是合法的，取第一个
                return ("len", int(cl.split(",", 1)[0].strip()))
            except ValueError:
                raise socks5.SocksError("Content-Length 非法") from None
        # 没有 Content-Length 也没有 chunked：只能读到 EOF，连接无法复用
        return ("eof",)

    async def _pump_body(self, plan: tuple, src, dst, entry) -> bool:
        """按定界方式转发响应体，返回该连接能否复用。"""
        kind = plan[0]
        if kind == "none":
            await dst.drain()
            return True
        if kind == "chunked":
            return await self._pump_chunked(src, dst, entry)
        if kind == "len":
            await self._pump_exact(src, dst, plan[1], entry)
            return True
        await self._pump_eof(src, dst, entry)
        return False

    @staticmethod
    def _rewrite_headers(header_blob: bytes, host: str, port: int,
                         keep_alive: bool = False, strip_expect: bool = False) -> str:
        drop = {"proxy-connection", "proxy-authorization", "connection", "keep-alive",
                FORCE_PROXY_HEADER}
        if strip_expect:
            # 100-continue 由网关自己应答客户端，上游不必再协商一轮
            drop.add("expect")
        lines = []
        have_host = False
        for raw in header_blob.split(b"\r\n"):
            if not raw.strip():
                continue
            line = raw.decode("latin-1")
            name = line.split(":", 1)[0].strip().lower()
            if name in drop:
                continue
            if name == "host":
                have_host = True
            lines.append(line)
        if not have_host:
            lines.insert(0, f"Host: {host}" + ("" if port == 80 else f":{port}"))
        lines.append("Connection: keep-alive" if keep_alive else "Connection: close")
        return "\r\n".join(lines)

    # ---------- 双向转发 ----------
    async def _relay(self, cr, cw, ur, uw, entry: dict):
        def pipe(src, dst, key):
            async def run():
                try:
                    while True:
                        data = await src.read(CHUNK)
                        if not data:
                            break
                        dst.write(data)
                        await dst.drain()
                        self.stats[key] += len(data)
                        entry[key] += len(data)
                except Exception:
                    pass
                finally:
                    try:
                        dst.close()
                    except Exception:
                        pass
            return run()

        await asyncio.gather(
            pipe(cr, uw, "up"),
            pipe(ur, cw, "down"),
            return_exceptions=True,
        )
        entry["status"] = "完成"
        entry["ms"] = int((_now() - entry["t0"]) * 1000)
        for w in (uw, cw):
            try:
                w.close()
            except Exception:
                pass

    # ---------- 工具 ----------
    def _log(self, method, host, port, action, why) -> dict:
        entry = {
            "t0": _now(),
            "time": time.strftime("%H:%M:%S"),
            "method": method,
            "host": host,
            "port": port,
            "action": action,
            "why": why,
            "status": "连接中",
            "up": 0,
            "down": 0,
            "ms": 0,
            "error": "",
        }
        self.stats["total"] += 1
        self.stats["active"] += 1
        self.log.appendleft(entry)
        return entry

    @staticmethod
    async def _read_head(reader):
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = await reader.read(8192)
            if not chunk:
                return None, b""
            buf += chunk
            if len(buf) > MAX_HEAD:
                raise OSError("请求头过大")
        head, _, rest = buf.partition(b"\r\n\r\n")
        return head, rest

    @staticmethod
    async def _fail(writer, code: int, msg: str):
        body = f"Socks Gateway: {msg}".encode()
        writer.write(
            f"HTTP/1.1 {code} Bad Gateway\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n"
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
