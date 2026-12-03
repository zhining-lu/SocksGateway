"""60 并发延迟专项测试：固定 60 个在途请求持续打满，测量单请求延迟分布。

python tests/latency_test.py [both|proxy|direct]   默认 both：同一轮跑两种路由模式并对比

方法：60 个 worker 各串行发 50 个请求（明文/CONNECT 交替），全程稳定 60 在途，
共 3000 请求/模式。逐请求记录耗时，输出分位数、直方图，并按路径拆分；
最后校验网关统计一致性与路由正确性（代理模式上游握手数=请求数，直连模式=0）。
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

PATTERN = bytes(range(64))
WORKERS = 60
PER_WORKER = 50                      # 每个 worker 串行请求数 → 每模式 3000 个
REQ_TIMEOUT = 20.0
PORTS = {"proxy": (28280, 28281, 28299), "direct": (28380, 28381, 28399)}


def make_body(path: str) -> bytes:
    return b"small:" + path.rsplit("/", 1)[1].encode()


# ---------------------------------------------------------------- 假源站 / 假上游
async def handle_origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = await reader.read(8192)
            if not chunk:
                return
            buf += chunk
        line = buf.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        path = line.split(" ")[1] if len(line.split(" ")) >= 2 else "/"
        body = b"small:" + path.rsplit("/", 1)[1].encode()
        writer.write((f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n"
                      f"Connection: close\r\n\r\n").encode() + body)
        await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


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
def _parse(data: bytes) -> bytes:
    head, _, body = data.partition(b"\r\n\r\n")
    if b" 200 " not in head.split(b"\r\n", 1)[0]:
        raise RuntimeError(f"状态非200: {head[:60].decode('latin-1', 'replace')}")
    return body


async def http_get(port: int, oport: int, path: str) -> bytes:
    r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), REQ_TIMEOUT)
    try:
        w.write((f"GET http://127.0.0.1:{oport}{path} HTTP/1.1\r\n"
                 f"Host: 127.0.0.1:{oport}\r\nConnection: close\r\n\r\n").encode())
        await w.drain()
        return _parse(await asyncio.wait_for(r.read(-1), REQ_TIMEOUT))
    finally:
        try:
            w.close()
        except Exception:
            pass


async def connect_get(port: int, oport: int, path: str) -> bytes:
    r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), REQ_TIMEOUT)
    try:
        w.write(f"CONNECT 127.0.0.1:{oport} HTTP/1.1\r\nHost: 127.0.0.1:{oport}\r\n\r\n".encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = await asyncio.wait_for(r.read(4096), REQ_TIMEOUT)
            if not chunk:
                raise RuntimeError("无 CONNECT 响应")
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        if b" 200 " not in head:
            raise RuntimeError(f"CONNECT 失败: {head[:60].decode('latin-1', 'replace')}")
        w.write(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode())
        await w.drain()
        data = rest
        while True:
            chunk = await asyncio.wait_for(r.read(262144), REQ_TIMEOUT)
            if not chunk:
                break
            data += chunk
        return _parse(data)
    finally:
        try:
            w.close()
        except Exception:
            pass


# ---------------------------------------------------------------- 统计
def pct(lat: list[float], p: float) -> float:
    if not lat:
        return 0.0
    s = sorted(lat)
    k = max(0, min(len(s) - 1, math.ceil(p / 100 * len(s)) - 1))
    return s[k] * 1000


def show_stats(name: str, lats: list[float]) -> None:
    s = sorted(lats)
    n = len(s)
    print(f"    {name:<10} n={n:<5} avg {statistics.mean(s)*1000:7.1f}"
          f"  p50 {pct(s,50):7.1f}  p75 {pct(s,75):7.1f}  p90 {pct(s,90):7.1f}"
          f"  p95 {pct(s,95):7.1f}  p99 {pct(s,99):7.1f}  max {s[-1]*1000:7.1f} ms")


def show_hist(lats: list[float]) -> None:
    edges = [5, 10, 25, 50, 100, 200, 500, 1000]
    buckets = [0] * (len(edges) + 1)
    for v in lats:
        ms = v * 1000
        idx = len(edges)
        for i, e in enumerate(edges):
            if ms < e:
                idx = i
                break
        buckets[idx] += 1
    labels = [f"<{edges[0]}"] + [f"{edges[i]}-{edges[i+1]}" for i in range(len(edges)-1)] + [">=1000"]
    peak = max(buckets) or 1
    for lab, c in zip(labels, buckets):
        bar = "█" * max(1, round(c / peak * 36)) if c else ""
        print(f"      {lab:>9} ms {c:>6}  {bar}")


# ---------------------------------------------------------------- 单模式负载
async def run_mode(mode: str) -> dict | None:
    global sock_hits
    socks_port, gw_port, origin_port = PORTS[mode]
    sock_hits = 0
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

    lat_plain: list[float] = []
    lat_conn: list[float] = []
    errors: list[str] = []
    t_wall = time.perf_counter()

    async def worker(wid: int):
        for i in range(PER_WORKER):
            path = f"/small/{wid}-{i}"
            expect = make_body(path)
            is_plain = i % 2 == 0
            fn = http_get if is_plain else connect_get
            t0 = time.perf_counter()
            try:
                body = await fn(gw_port, origin_port, path)
                dt = time.perf_counter() - t0
                if body != expect:
                    errors.append(f"w{wid}#{i} 数据损坏")
                elif is_plain:
                    lat_plain.append(dt)
                else:
                    lat_conn.append(dt)
            except Exception as e:  # noqa: BLE001
                errors.append(f"w{wid}#{i} {e.__class__.__name__}: {e}")

    await asyncio.gather(*[worker(i) for i in range(WORKERS)])
    wall = time.perf_counter() - t_wall
    await asyncio.sleep(0.5)
    snap = gw.snapshot()
    st = snap["stats"]
    total = WORKERS * PER_WORKER

    ok = True
    def chk(name, cond, detail):
        nonlocal ok
        ok &= bool(cond)
        print(f"    [{'PASS' if cond else 'FAIL'}] {name} — {detail}")

    chk("网关 total == 请求数", st["total"] == total, f"{st['total']} vs {total}")
    chk("failed == 0", st["failed"] == 0, f"failed={st['failed']}")
    chk("active 归零", st["active"] == 0, f"active={st['active']}")
    if mode == "direct":
        chk("直连未触碰上游", sock_hits == 0, f"上游握手 {sock_hits}")
    else:
        chk("代理每请求经上游", sock_hits == total, f"握手 {sock_hits} vs {total}")

    all_lat = lat_plain + lat_conn
    result = {
        "mode": mode, "ok": ok,
        "total": total, "errors": len(errors),
        "rps": total / wall, "wall": wall,
        "plain": lat_plain, "conn": lat_conn, "all": all_lat,
        "gw_up": st["up"], "gw_down": st["down"],
        "samples": errors[:5],
    }

    await gw.stop()
    origin_srv.close()
    socks_srv.close()
    try:
        await asyncio.wait_for(
            asyncio.gather(origin_srv.wait_closed(), socks_srv.wait_closed(),
                           return_exceptions=True), 8.0)
    except asyncio.TimeoutError:
        print("    （清理超时，跳过等待）")
    return result


# ---------------------------------------------------------------- 主流程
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

    print(f"Python {sys.version.split()[0]} / 60 并发 × {PER_WORKER} 串行 = "
          f"{WORKERS * PER_WORKER} 请求/模式，明文与 CONNECT 各半\n")

    results = []
    for mode in modes:
        label = "代理模式（默认动作 proxy，经上游 SOCKS5）" if mode == "proxy" \
            else "直连模式（规则 direct，不经上游）"
        print(f"== {label} ==")
        r = await run_mode(mode)
        if r is None:
            continue
        results.append(r)
        for e in r["samples"]:
            print(f"      错误样例: {e}")
        print(f"    完成 {r['total'] - r['errors']}/{r['total']}，"
              f"错误 {r['errors']}，耗时 {r['wall']:.1f}s，折合 {r['rps']:.0f} req/s\n")
        show_stats("总体", r["all"])
        show_stats("明文", r["plain"])
        show_stats("CONNECT", r["conn"])
        show_hist(r["all"])
        print()

    if len(results) == 2:
        p, d = results
        print("== 两种路由对比（60 并发稳态）==")
        rows = [("总体", p["all"], d["all"]), ("明文", p["plain"], d["plain"]),
                ("CONNECT", p["conn"], d["conn"])]
        print(f"    {'路径':<10}{'指标':<6}{'代理':>10}{'直连':>10}{'变化':>12}")
        for name, lp, ld in rows:
            for stat, f in (("p50", 50), ("p90", 90), ("p99", 99)):
                a, b = pct(lp, f), pct(ld, f)
                delta = (b - a) / a * 100 if a else 0
                print(f"    {name:<10}{stat:<6}{a:>8.1f}ms{b:>8.1f}ms{delta:>+11.0f}%")
        rp, rd = p["rps"], d["rps"]
        print(f"    {'吞吐':<10}req/s {rp:>7.0f} {rd:>7.0f} {(rd-rp)/rp*100:>+11.0f}%")

    all_err = sum(r["errors"] for r in results)
    all_ok = all(r["ok"] for r in results)
    watchdog.cancel()
    if all_ok and all_err == 0:
        print("\n60 并发延迟测试通过 ✓")
        return 0
    print(f"\n60 并发延迟测试存在问题 ✗（错误 {all_err}，校验 {'通过' if all_ok else '失败'}）")
    return 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
