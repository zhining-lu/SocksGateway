"""网关压力测试：本地起假 SOCKS5 + asyncio 源站，对核心网关做并发/吞吐/持续负载压测。

全部组件跑在同一个 asyncio 事件循环里，只压「网关本身」的处理能力，
不依赖真实网络。运行： python tests/stress_test.py [direct]

  不带参数  → 代理模式：默认动作 proxy，每个请求都经上游 SOCKS5（socks5h）
  direct    → 直连模式：规则把目标判为 direct，网关直接连源站、不经上游；
              结束时校验上游握手数为 0，证明确实没走代理

阶段：
  A 基线正确性   50 个串行小请求，逐条校验响应体
  B 明文 HTTP 突发  并发 100/200/400 三档
  C CONNECT 突发   并发 100/300 两档
  D 大流量吞吐     4MB×24 并发（CONNECT）+ 4MB×16 并发（明文）
  E 持续负载       60 并发 × 12 秒混合流量
  F 统计一致性     客户端计数 vs 网关统计，active 归零校验

判定：全程 0 错误、0 数据损坏、网关 failed=0、结束后 active=0。
"""
from __future__ import annotations

import asyncio
import math
import os
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Windows 控制台默认 GBK：强制 UTF-8 输出，避免 ✓/✗ 与中文乱码
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from core import config as cfgmod  # noqa: E402
from core import gateway as gwmod  # noqa: E402

SOCKS_PORT = 28180
GW_PORT = 28181
ORIGIN_PORT = 28199

PATTERN = bytes(range(64))          # 64 字节重复模式，用于完整性校验
REQ_TIMEOUT = 30.0                  # 单请求超时（吞吐阶段另用更大值）
THROUGHPUT_TIMEOUT = 120.0

# ---------------------------------------------------------------- 结果收集
results: list[dict] = []
client_total = 0                    # 客户端成功+失败发出的请求总数


def _pct(sorted_lat: list[float], p: int) -> float:
    if not sorted_lat:
        return 0.0
    k = max(0, min(len(sorted_lat) - 1, math.ceil(p / 100 * len(sorted_lat)) - 1))
    return sorted_lat[k]


def report(name: str, lat: list[float], errors: list[str],
           integ: list[int], elapsed: float) -> dict:
    n_ok = len(lat)
    s = sorted(lat)
    row = {
        "name": name,
        "total": n_ok + len(errors) + len(integ),
        "ok": n_ok,
        "errors": len(errors),
        "integrity": len(integ),
        "rps": n_ok / elapsed if elapsed > 0 else 0.0,
        "avg": (sum(s) / len(s) * 1000) if s else 0.0,
        "p50": _pct(s, 50) * 1000,
        "p90": _pct(s, 90) * 1000,
        "p99": _pct(s, 99) * 1000,
        "max": (s[-1] * 1000) if s else 0.0,
        "samples": errors[:5],
    }
    results.append(row)
    print(f"  [{name}] 请求 {row['total']}，成功 {row['ok']}，错误 {row['errors']}，"
          f"损坏 {row['integrity']} | {row['rps']:.0f} req/s | "
          f"平均 {row['avg']:.1f} p50 {row['p50']:.1f} p90 {row['p90']:.1f} "
          f"p99 {row['p99']:.1f} max {row['max']:.1f} ms")
    for e in row["samples"]:
        print(f"      错误样例: {e}")
    return row


# ---------------------------------------------------------------- 假源站
def make_body(path: str) -> bytes:
    if path.startswith("/bytes/"):
        n = int(path.rsplit("/", 1)[1])
        return (PATTERN * (n // len(PATTERN) + 1))[:n]
    if path.startswith("/small/"):
        return b"small:" + path.rsplit("/", 1)[1].encode()
    return b"ok"


async def handle_origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = await reader.read(8192)
            if not chunk:
                return
            buf += chunk
            if len(buf) > 64 * 1024:
                return
        line = buf.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        parts = line.split(" ")
        path = parts[1] if len(parts) >= 2 else "/"
        body = make_body(path)
        head = (f"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
        writer.write(head)
        await writer.drain()
        writer.write(body)
        await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


# ---------------------------------------------------------------- 假 SOCKS5
SOCK_HITS = 0                       # 上游收到的 SOCKS5 握手数（直连模式应为 0）


async def _socks_relay(r1, w1, r2, w2):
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
    await asyncio.gather(pipe(r1, w2), pipe(r2, w1), return_exceptions=True)


async def handle_socks(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    global SOCK_HITS
    try:
        ver, n = await reader.readexactly(2)
        SOCK_HITS += 1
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
        await _socks_relay(reader, writer, r2, w2)
    except Exception:
        try:
            writer.close()
        except Exception:
            pass


# ---------------------------------------------------------------- 客户端
def _parse_response(data: bytes) -> tuple[int, bytes]:
    head, _, body = data.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0]
    if b" 200 " not in status_line:
        raise RuntimeError(f"状态非200: {status_line[:80].decode('latin-1', 'replace')}")
    clen = None
    for line in head.split(b"\r\n")[1:]:
        k, _, v = line.partition(b":")
        if k.strip().lower() == b"content-length":
            clen = int(v.strip())
    if clen is not None and len(body) != clen:
        raise RuntimeError(f"响应体长度不符: {len(body)} != {clen}")
    return clen if clen is not None else len(body), body


async def http_get(path: str, timeout: float) -> bytes:
    """明文 HTTP 代理请求（绝对 URI）→ 期望源站响应体。"""
    r, w = await asyncio.wait_for(
        asyncio.open_connection("127.0.0.1", GW_PORT), timeout)
    try:
        req = (f"GET http://127.0.0.1:{ORIGIN_PORT}{path} HTTP/1.1\r\n"
               f"Host: 127.0.0.1:{ORIGIN_PORT}\r\nConnection: close\r\n\r\n")
        w.write(req.encode())
        await w.drain()
        data = await asyncio.wait_for(r.read(-1), timeout)
        if not data:
            raise RuntimeError("网关未返回数据")
        _, body = _parse_response(data)
        return body
    finally:
        try:
            w.close()
        except Exception:
            pass


async def connect_get(path: str, timeout: float) -> bytes:
    """CONNECT 隧道请求 → 期望源站响应体。"""
    r, w = await asyncio.wait_for(
        asyncio.open_connection("127.0.0.1", GW_PORT), timeout)
    try:
        w.write(f"CONNECT 127.0.0.1:{ORIGIN_PORT} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{ORIGIN_PORT}\r\n\r\n".encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = await asyncio.wait_for(r.read(4096), timeout)
            if not chunk:
                raise RuntimeError("网关未返回 CONNECT 响应")
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        if b" 200 " not in head:
            raise RuntimeError(f"CONNECT 失败: {head[:80].decode('latin-1', 'replace')}")
        w.write(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode())
        await w.drain()
        data = rest
        while True:
            chunk = await asyncio.wait_for(r.read(262144), timeout)
            if not chunk:
                break
            data += chunk
        _, body = _parse_response(data)
        return body
    finally:
        try:
            w.close()
        except Exception:
            pass


# ---------------------------------------------------------------- 负载阶段
async def run_burst(name: str, fn, total: int, concurrency: int,
                    timeout: float = REQ_TIMEOUT) -> dict:
    global client_total
    sem = asyncio.Semaphore(concurrency)
    lat: list[float] = []
    errors: list[str] = []
    integ: list[int] = []

    async def one(i: int):
        path = f"/small/{i}"
        expect = make_body(path)
        async with sem:
            t0 = time.perf_counter()
            try:
                body = await fn(path, timeout)
                if body != expect:
                    integ.append(i)
            except Exception as e:  # noqa: BLE001
                errors.append(f"#{i} {e.__class__.__name__}: {e}")
            lat.append(time.perf_counter() - t0)

    t0 = time.perf_counter()
    await asyncio.gather(*[one(i) for i in range(total)])
    elapsed = time.perf_counter() - t0
    client_total += total
    return report(name, lat, errors, integ, elapsed)


async def run_throughput(name: str, fn, workers: int, size: int) -> dict:
    """并发下载 size 字节 × workers，统计总吞吐与完整性。"""
    global client_total
    lat: list[float] = []
    errors: list[str] = []
    integ: list[int] = []
    path = f"/bytes/{size}"
    expect_head = PATTERN
    expect_tail = PATTERN

    async def one(i: int):
        t0 = time.perf_counter()
        try:
            body = await fn(path, THROUGHPUT_TIMEOUT)
            if len(body) != size or body[:64] != expect_head or body[-64:] != expect_tail:
                integ.append(i)
        except Exception as e:  # noqa: BLE001
            errors.append(f"#{i} {e.__class__.__name__}: {e}")
        lat.append(time.perf_counter() - t0)

    t0 = time.perf_counter()
    await asyncio.gather(*[one(i) for i in range(workers)])
    elapsed = time.perf_counter() - t0
    total_mb = workers * size / (1024 * 1024)
    ok = len(lat) - len(errors) - len(integ)
    row = report(name, lat, errors, integ, elapsed)
    print(f"      吞吐: {total_mb / elapsed:.1f} MB/s（{total_mb:.0f} MB / {elapsed:.2f}s，"
          f"成功 {ok}/{workers}）")
    client_total += workers
    row["mbps"] = total_mb / elapsed
    return row


async def run_sustained(name: str, workers: int, seconds: float) -> dict:
    """持续负载：workers 个循环工，交替明文/CONNECT，统计总吞吐与错误。"""
    global client_total
    errors: list[str] = []
    lat: list[float] = []
    ops = 0
    deadline = time.perf_counter() + seconds

    async def worker(wid: int):
        nonlocal ops
        i = 0
        while time.perf_counter() < deadline:
            i += 1
            path = f"/small/{wid}-{i}"
            expect = make_body(path)
            fn = http_get if i % 2 else connect_get
            t0 = time.perf_counter()
            try:
                body = await fn(path, REQ_TIMEOUT)
                if body != expect:
                    errors.append(f"w{wid}#{i} 数据损坏")
                else:
                    ops += 1
                    lat.append(time.perf_counter() - t0)
            except Exception as e:  # noqa: BLE001
                errors.append(f"w{wid}#{i} {e.__class__.__name__}: {e}")

    t0 = time.perf_counter()
    await asyncio.gather(*[worker(i) for i in range(workers)])
    elapsed = time.perf_counter() - t0
    client_total += ops + len(errors)
    row = report(name, lat, errors, [], elapsed)
    row["ops"] = ops
    row["wall"] = elapsed
    return row


# ---------------------------------------------------------------- 主流程
async def main() -> int:
    loop = asyncio.get_running_loop()

    def _watchdog():
        """全局看门狗：180s 仍未结束就打印所有任务栈，便于定位卡点。"""
        print("\n!!! 看门狗触发：180s 未结束，打印未完成任务栈 !!!", flush=True)
        for t in asyncio.all_tasks(loop):
            if t is not asyncio.current_task(loop):
                t.print_stack(limit=8)
        sys.stdout.flush()
        os._exit(2)

    watchdog = loop.call_later(180, _watchdog)

    mode = "direct" if any(str(a).lower() == "direct" for a in sys.argv[1:]) else "proxy"
    print(f"Python {sys.version.split()[0]} / {sys.platform} / "
          f"事件循环 {asyncio.get_event_loop_policy().__class__.__name__}")
    print(f"路由模式：{mode}（{'规则 direct → 网关直连源站，不经上游' if mode == 'direct' else '默认动作 proxy → 全部经上游 SOCKS5'}）")
    print(f"端口：网关 {GW_PORT} ← SOCKS5 {SOCKS_PORT} ← 源站 {ORIGIN_PORT}\n")

    origin_srv = await asyncio.start_server(handle_origin, "127.0.0.1", ORIGIN_PORT)
    socks_srv = await asyncio.start_server(handle_socks, "127.0.0.1", SOCKS_PORT)

    cfg = cfgmod._deep_merge(cfgmod.DEFAULT_CONFIG, {
        "listen": {"host": "127.0.0.1", "port": GW_PORT},
        "upstream": {"host": "127.0.0.1", "port": SOCKS_PORT, "scheme": "socks5h"},
        "bypass": [],
        "rules": ([] if mode == "proxy" else
                  [{"type": "domain", "value": "127.0.0.1",
                    "action": "direct", "enabled": True}]),
        "default_action": "proxy",
    })
    gw = gwmod.Gateway(cfg)
    await gw.start()

    async def phase(coro, budget: float):
        """阶段硬超时：任何阶段超过 budget 秒即中止并标记失败，绝不无限等待。"""
        title = coro.__qualname__
        try:
            return await asyncio.wait_for(coro, budget)
        except asyncio.TimeoutError:
            results.append({"name": f"{title} [阶段超时 {budget:.0f}s]", "total": 0,
                            "ok": 0, "errors": 1, "integrity": 0, "rps": 0,
                            "avg": 0, "p50": 0, "p90": 0, "p99": 0, "max": 0,
                            "samples": [f"阶段超过 {budget:.0f}s 被强制中止"]})
            print(f"  [阶段超时] {title} 超过 {budget:.0f}s 被中止")

    exit_code = 0
    try:
        print("[A] 基线正确性（50 串行）")
        await phase(run_burst("A1 明文串行×50", http_get, 50, 1), 60)
        await phase(run_burst("A2 CONNECT串行×50", connect_get, 50, 1), 60)

        print("\n[B] 明文 HTTP 突发")
        await phase(run_burst("B1 并发100×600", http_get, 600, 100), 90)
        await phase(run_burst("B2 并发200×600", http_get, 600, 200), 90)
        await phase(run_burst("B3 并发400×600", http_get, 600, 400), 120)

        print("\n[C] CONNECT 隧道突发")
        await phase(run_burst("C1 并发100×400", connect_get, 400, 100), 90)
        await phase(run_burst("C2 并发300×600", connect_get, 600, 300), 120)

        print("\n[D] 大流量吞吐（4 MB×并发）")
        await phase(run_throughput("D1 CONNECT 4MB×24", connect_get, 24, 4 * 1024 * 1024), 150)
        await phase(run_throughput("D2 明文 4MB×16", http_get, 16, 4 * 1024 * 1024), 150)

        print("\n[E] 持续负载（60 并发 × 12s 混合）")
        sus = await phase(run_sustained("E1 持续混合", 60, 12.0), 60) or {"ops": 0, "wall": 1}
        print(f"      折合 {sus['ops'] / sus['wall']:.0f} req/s")

        print("\n[F] 统计一致性")
        await asyncio.sleep(0.8)          # 等最后一批连接收尾
        snap = gw.snapshot()
        st = snap["stats"]
        ok = True
        def chk(name, cond, detail):
            nonlocal ok
            ok &= bool(cond)
            print(f"  [{'PASS' if cond else 'FAIL'}] {name} — {detail}")
        chk("网关 total == 客户端请求数", st["total"] == client_total,
            f"网关 {st['total']} vs 客户端 {client_total}")
        chk("网关 failed == 0", st["failed"] == 0, f"failed={st['failed']}")
        chk("active 归零", st["active"] == 0, f"active={st['active']}")
        chk("有日志条目", len(snap["log"]) > 0, f"日志 {len(snap['log'])} 条")
        if mode == "direct":
            chk("直连模式未触碰上游 SOCKS5（上游握手=0）", SOCK_HITS == 0,
                f"上游握手 {SOCK_HITS} 次")
            act = [e for e in snap["log"] if e["action"] == "direct"]
            chk("请求日志 action 均为 direct", len(act) == len(snap["log"]),
                f"日志采样 {len(act)}/{len(snap['log'])} 条 direct"
                f"（日志仅保留最近 {gwmod.LOG_LIMIT} 条，总数见 total）")
        else:
            chk("代理模式每请求都经上游（上游握手=请求数）", SOCK_HITS == client_total,
                f"上游握手 {SOCK_HITS} vs 客户端 {client_total}")
        print(f"  流量统计：上行 {st['up'] / 1048576:.1f} MB，下行 {st['down'] / 1048576:.1f} MB")

        all_err = sum(r["errors"] for r in results)
        all_integ = sum(r["integrity"] for r in results)
        print("\n========== 压测汇总 ==========")
        print(f"{'阶段':<22}{'请求':>7}{'错误':>6}{'损坏':>6}{'req/s':>9}"
              f"{'p50(ms)':>10}{'p90(ms)':>10}{'p99(ms)':>10}")
        for r in results:
            print(f"{r['name']:<22}{r['total']:>7}{r['errors']:>6}{r['integrity']:>6}"
                  f"{r['rps']:>9.0f}{r['p50']:>10.1f}{r['p90']:>10.1f}{r['p99']:>10.1f}")
        d1 = next(r for r in results if r["name"].startswith("D1"))
        d2 = next(r for r in results if r["name"].startswith("D2"))
        print(f"\n吞吐：CONNECT {d1.get('mbps', 0):.1f} MB/s，明文 {d2.get('mbps', 0):.1f} MB/s")

        if ok and all_err == 0 and all_integ == 0:
            print("\n压力测试通过 ✓（0 错误、0 数据损坏、统计一致）")
        else:
            exit_code = 1
            print(f"\n压力测试存在问题 ✗（阶段错误 {all_err}，损坏 {all_integ}，"
                  f"统计校验 {'通过' if ok else '失败'}）")
    finally:
        watchdog.cancel()
        await gw.stop()
        origin_srv.close()
        socks_srv.close()
        try:
            await asyncio.wait_for(
                asyncio.gather(origin_srv.wait_closed(), socks_srv.wait_closed(),
                               return_exceptions=True), 8.0)
        except asyncio.TimeoutError:
            print("（清理：仍有连接处理任务未在 8s 内退出，跳过等待）")
    return exit_code


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
