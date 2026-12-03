"""连接复用对延迟的影响基准：60 并发下「每请求新建 CONNECT 隧道」vs「复用隧道 keep-alive」。

python tests/latency_keepalive_test.py [both|proxy|direct]   默认 both

方法：60 worker × 各 50 个小请求 = 3000 请求/组合。
  - 新建：每个请求都走 客户端→网关→(SOCKS5)→源站 全套建连
  - 复用：每 worker 只建一条 CONNECT 隧道，隧道内串行发 50 个
          HTTP/1.1 keep-alive 请求（按 Content-Length 分帧）
源站支持 keep-alive。这也是真实浏览器使用系统代理时的行为方式。
"""
from __future__ import annotations

import asyncio
import math
import os
import socket
import statistics
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from core import config as cfgmod  # noqa: E402
from core import gateway as gwmod  # noqa: E402

WORKERS = 60
PER_WORKER = 50
REQ_TIMEOUT = 20.0
# (mode, reuse) → (socks, gw, origin)
PORTS = {
    ("proxy", False): (28680, 28681, 28699),
    ("proxy", True): (28780, 28781, 28799),
    ("direct", False): (28880, 28881, 28899),
    ("direct", True): (28980, 28981, 28999),
}


def make_body(path: str) -> bytes:
    return b"small:" + path.rsplit("/", 1)[1].encode()


# ---------------------------------------------------------------- 源站（keep-alive）
async def handle_origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        buf = b""
        while True:
            while b"\r\n\r\n" not in buf:
                chunk = await reader.read(8192)
                if not chunk:
                    return
                buf += chunk
                if len(buf) > 65536:
                    return
            head, _, buf = buf.partition(b"\r\n\r\n")
            line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
            parts = line.split(" ")
            path = parts[1] if len(parts) >= 2 else "/"
            close = b"connection: close" in head.lower()
            body = make_body(path)
            conn = "close" if close else "keep-alive"
            writer.write((f"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                          f"Content-Length: {len(body)}\r\nConnection: {conn}\r\n\r\n").encode()
                         + body)
            await writer.drain()
            if close:
                return
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


# ---------------------------------------------------------------- 假 SOCKS5
sock_hits = 0


async def handle_socks(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    global sock_hits
    try:
        ver, n = await reader.readexactly(2)
        sock_hits += 1
        await reader.readexactly(n)
        writer.write(b"\x05\x00")
        await writer.drain()
        ver, cmd, rsv, atyp = await reader.readexactly(4)
        if atyp == 1:
            host = socket.inet_ntoa(await reader.readexactly(4))
        elif atyp == 3:
            ln = (await reader.readexactly(1))[0]
            host = (await reader.readexactly(ln)).decode()
        else:
            host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
        port = struct.unpack(">H", await reader.readexactly(2))[0]
        try:
            r2, w2 = await asyncio.open_connection(host, port)
        except OSError:
            writer.write(b"\x05\x04\x00\x01" + b"\x00" * 6)
            await writer.drain()
            writer.close()
            return
        writer.write(b"\x05\x00\x00\x01" + b"\x00" * 6)
        await writer.drain()

        async def pipe(r, w):
            try:
                while True:
                    d = await r.read(262144)
                    if not d:
                        break
                    w.write(d)
                    await w.drain()
            except Exception:
                pass
            finally:
                try:
                    w.close()
                except Exception:
                    pass
        await asyncio.gather(pipe(reader, w2), pipe(r2, writer),
                             return_exceptions=True)
    except Exception:
        try:
            writer.close()
        except Exception:
            pass


# ---------------------------------------------------------------- 客户端
async def read_response(r: asyncio.StreamReader, buf: bytes) -> tuple[bytes, bytes]:
    """按 Content-Length 读出一个完整响应，返回 (body, 剩余缓冲)。"""
    while b"\r\n\r\n" not in buf:
        chunk = await asyncio.wait_for(r.read(8192), REQ_TIMEOUT)
        if not chunk:
            raise RuntimeError("连接提前关闭")
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    if b" 200 " not in head.split(b"\r\n", 1)[0]:
        raise RuntimeError(f"状态非200: {head[:60].decode('latin-1', 'replace')}")
    clen = 0
    for line in head.split(b"\r\n")[1:]:
        k, _, v = line.partition(b":")
        if k.strip().lower() == b"content-length":
            clen = int(v.strip())
    body = rest
    if len(body) < clen:
        body += await asyncio.wait_for(r.readexactly(clen - len(body)), REQ_TIMEOUT)
        rest = b""
    else:
        rest = body[clen:]
        body = body[:clen]
    return body, rest


async def _new_tunnel_request(gw_port: int, origin_port: int, path: str) -> bytes:
    """新建一条 CONNECT 隧道并完成单个请求，用完即关。"""
    r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", gw_port), REQ_TIMEOUT)
    try:
        w.write(f"CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{origin_port}\r\n\r\n".encode())
        head = await read_head(r)
        if b" 200 " not in head:
            raise RuntimeError("CONNECT 失败")
        w.write((f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                 f"Connection: close\r\n\r\n").encode())
        await w.drain()
        body, _ = await read_response(r, b"")
        return body
    finally:
        try:
            w.close()
        except Exception:
            pass


async def read_head(r: asyncio.StreamReader) -> bytes:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = await asyncio.wait_for(r.read(4096), REQ_TIMEOUT)
        if not chunk:
            raise RuntimeError("无 CONNECT 响应")
        buf += chunk
    head, _, _rest = buf.partition(b"\r\n\r\n")
    return head


async def tunnel_requests(gw_port: int, origin_port: int, wid: int,
                          n: int, reuse: bool) -> tuple[list[float], list[str]]:
    """reuse=True：一条隧道串行发 n 个 keep-alive 请求；False：每请求新建隧道。"""
    lats: list[float] = []
    errs: list[str] = []

    if reuse:
        # 只建一条隧道，隧道内 keep-alive 串行请求
        r, w = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", gw_port), REQ_TIMEOUT)
        buf = b""
        try:
            w.write(f"CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{origin_port}\r\n\r\n".encode())
            while b"\r\n\r\n" not in buf:
                chunk = await asyncio.wait_for(r.read(4096), REQ_TIMEOUT)
                if not chunk:
                    raise RuntimeError("无 CONNECT 响应")
                buf += chunk
            head, _, buf = buf.partition(b"\r\n\r\n")
            if b" 200 " not in head:
                raise RuntimeError("CONNECT 失败")
            for i in range(n):
                path = f"/small/{wid}-{i}"
                expect = make_body(path)
                t0 = time.perf_counter()
                w.write((f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                         f"Connection: keep-alive\r\n\r\n").encode())
                await w.drain()
                body, buf = await read_response(r, buf)
                if body != expect:
                    errs.append(f"w{wid}#{i} 数据损坏")
                lats.append(time.perf_counter() - t0)
        except Exception as e:  # noqa: BLE001
            errs.append(f"w{wid} 隧道中断 {e.__class__.__name__}: {e} "
                        f"（已完成 {len(lats)}/{n}）")
        finally:
            try:
                w.close()
            except Exception:
                pass
        return lats, errs

    for i in range(n):
        path = f"/small/{wid}-{i}"
        expect = make_body(path)
        t0 = time.perf_counter()
        try:
            body = await _new_tunnel_request(gw_port, origin_port, path)
            if body != expect:
                errs.append(f"w{wid}#{i} 数据损坏")
            lats.append(time.perf_counter() - t0)
        except Exception as e:  # noqa: BLE001
            errs.append(f"w{wid}#{i} {e.__class__.__name__}: {e}")
    return lats, errs


# ---------------------------------------------------------------- 分位数
def pct(lat: list[float], p: float) -> float:
    if not lat:
        return 0.0
    s = sorted(lat)
    k = max(0, min(len(s) - 1, math.ceil(p / 100 * len(s)) - 1))
    return s[k] * 1000


# ---------------------------------------------------------------- 单组合
async def run_combo(mode: str, reuse: bool) -> dict:
    global sock_hits
    sock_hits = 0
    socks_port, gw_port, origin_port = PORTS[(mode, reuse)]
    origin_srv = await asyncio.start_server(handle_origin, "127.0.0.1", origin_port)
    socks_srv = await asyncio.start_server(handle_socks, "127.0.0.1", socks_port)
    cfg = cfgmod._deep_merge(cfgmod.DEFAULT_CONFIG, {
        "listen": {"host": "127.0.0.1", "port": gw_port},
        "upstream": {"host": "127.0.0.1", "port": socks_port, "scheme": "socks5h"},
        "bypass": [],
        "rules": ([] if mode == "proxy" else
                  [{"type": "domain", "value": "127.0.0.1",
                    "action": "direct", "enabled": True}]),
        "default_action": "proxy",
    })
    gw = gwmod.Gateway(cfg)
    await gw.start()

    total = WORKERS * PER_WORKER
    t0 = time.perf_counter()
    gathered = await asyncio.gather(
        *[tunnel_requests(gw_port, origin_port, i, PER_WORKER, reuse)
          for i in range(WORKERS)], return_exceptions=True)
    wall = time.perf_counter() - t0
    await asyncio.sleep(0.5)
    st = gw.snapshot()["stats"]

    lats: list[float] = []
    errs: list[str] = []
    for item in gathered:
        if isinstance(item, Exception):
            errs.append(repr(item))
        else:
            ls, es = item
            lats.extend(ls)
            errs.extend(es)

    ok = (st["failed"] == 0 and st["active"] == 0 and not errs)
    if mode == "direct":
        ok = ok and sock_hits == 0
    else:
        tunnels = WORKERS if reuse else total
        ok = ok and sock_hits == tunnels

    res = {"mode": mode, "reuse": reuse, "ok": ok, "total": total,
           "errors": len(errs), "lats": lats, "rps": len(lats) / wall,
           "wall": wall, "handshakes": sock_hits, "samples": errs[:3],
           "gw_total": st["total"], "failed": st["failed"], "active": st["active"]}

    await gw.stop()
    origin_srv.close()
    socks_srv.close()
    try:
        await asyncio.wait_for(
            asyncio.gather(origin_srv.wait_closed(), socks_srv.wait_closed(),
                           return_exceptions=True), 8.0)
    except asyncio.TimeoutError:
        pass
    return res


async def main() -> int:
    loop = asyncio.get_running_loop()

    def _watchdog():
        print("\n!!! 看门狗触发：150s 未结束 !!!", flush=True)
        for t in asyncio.all_tasks(loop):
            if t is not asyncio.current_task(loop):
                t.print_stack(limit=6)
        sys.stdout.flush()
        os._exit(2)

    watchdog = loop.call_later(150, _watchdog)
    modes = sys.argv[1:] or ["both"]
    if modes == ["both"]:
        modes = ["proxy", "direct"]

    combos = [(m, re_) for m in modes for re_ in (False, True)]
    results = []
    for mode, reuse in combos:
        label = f"{'代理' if mode == 'proxy' else '直连'} × {'复用隧道' if reuse else '新建隧道'}"
        print(f"== {label} ==", flush=True)
        r = await run_combo(mode, reuse)
        results.append(r)
        for e in r["samples"]:
            print(f"    错误样例: {e}")
        print(f"    请求 {r['total']}，成功 {len(r['lats'])}，错误 {r['errors']} | "
              f"{r['rps']:.0f} req/s | 上游握手 {r['handshakes']} 次 | "
              f"p50 {pct(r['lats'], 50):.1f} p90 {pct(r['lats'], 90):.1f} "
              f"p99 {pct(r['lats'], 99):.1f} max {pct(r['lats'], 100):.1f} ms"
              f" {'✓' if r['ok'] else '✗校验失败'}")
        print()

    print("========== 连接复用收益对比（60 并发稳态）==========")
    print(f"{'组合':<16}{'req/s':>8}{'p50(ms)':>10}{'p90(ms)':>10}{'p99(ms)':>10}")
    for r in results:
        label = f"{'代理' if r['mode'] == 'proxy' else '直连'}·{'复用' if r['reuse'] else '新建'}"
        print(f"{label:<16}{r['rps']:>8.0f}{pct(r['lats'], 50):>10.1f}"
              f"{pct(r['lats'], 90):>10.1f}{pct(r['lats'], 99):>10.1f}")
    by = {(r["mode"], r["reuse"]): r for r in results}
    for m in modes:
        new, re_ = by.get((m, False)), by.get((m, True))
        if new and re_ and new["lats"] and re_["lats"]:
            n50, r50 = pct(new["lats"], 50), pct(re_["lats"], 50)
            print(f"    {'代理' if m == 'proxy' else '直连'}：复用后 p50 "
                  f"{n50:.1f} → {r50:.1f} ms（{(r50 / n50 - 1) * 100:+.0f}%），"
                  f"吞吐 {new['rps']:.0f} → {re_['rps']:.0f} req/s"
                  f"（{(re_['rps'] / new['rps'] - 1) * 100:+.0f}%）")

    all_ok = all(r["ok"] for r in results)
    watchdog.cancel()
    if all_ok:
        print("\n连接复用基准通过 ✓")
        return 0
    print("\n基准存在问题 ✗（有组合校验失败）")
    return 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
