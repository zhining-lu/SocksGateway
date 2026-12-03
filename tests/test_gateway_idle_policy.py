"""空闲连接的关闭策略：什么时候该留、什么时候该关、关的时候怎么关。

三处「对端想继续、我们却关掉」的地方各有不同的成因：
- 客户端这一跳：静默超时掐掉了一条浏览器还想复用的连接（可能吞掉正在路上的请求）
- 上游这一跳：TTL 猜错源站的 keep-alive 上限，丢掉仍然健康的连接
- 容量满时：淘汰了刚归还的新连接，留下最旧的（和 LRU 正好相反）
"""
import asyncio
import time

import core.gateway as gwmod
from core.gateway import Gateway

BODY = b"payload"


def _cfg(port: int = 0, **extra) -> dict:
    cfg = {
        "listen": {"host": "127.0.0.1", "port": port},
        "upstream": {"scheme": "socks5h", "host": "127.0.0.1", "port": 18080,
                     "username": "", "password": ""},
        "dns_via_proxy": True,
        "bypass": [],
        "rules": [{"type": "domain", "value": "127.0.0.1",
                   "action": "direct", "enabled": True}],
        "rule_list": {"enabled": False, "rules": []},
        "default_action": "direct",
    }
    cfg.update(extra)
    return cfg


class _W:
    """只被 _pool_put/_liveness_ok 用到的假 writer。"""

    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True

    def is_closing(self):
        return self.closed


class _R:
    def at_eof(self):
        return False


async def _start_origin(*, keep_alive_hdr: str = "", unsolicited: bytes = b"",
                        close_after: int = 0):
    accepts = 0

    async def handle(reader, writer):
        nonlocal accepts
        accepts += 1
        served = 0
        try:
            while True:
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = await reader.read(4096)
                    if not chunk:
                        return
                    buf += chunk
                head, _, rest = buf.partition(b"\r\n\r\n")
                clen = 0
                for line in head.split(b"\r\n")[1:]:
                    if line.lower().startswith(b"content-length:"):
                        clen = int(line.split(b":", 1)[1])
                while len(rest) < clen:
                    rest += await reader.readexactly(clen - len(rest))
                served += 1
                extra = f"Keep-Alive: {keep_alive_hdr}\r\n".encode() if keep_alive_hdr else b""
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n" % len(BODY)
                             + extra + b"\r\n" + BODY)
                if unsolicited:
                    writer.write(unsolicited)
                await writer.drain()
                if b"connection: close" in head.lower():
                    return
                if close_after and served >= close_after:
                    return
        except (ConnectionResetError, asyncio.IncompleteReadError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port, lambda: accepts


async def _start_gw(**extra):
    gw = Gateway(_cfg(0, **extra))
    await gw.start()
    return gw, gw.server.sockets[0].getsockname()[1]


def _req(oport, path, *, method="GET", close=False, body=b"") -> bytes:
    head = (f"{method} http://127.0.0.1:{oport}{path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{oport}\r\n")
    if body:
        head += f"Content-Length: {len(body)}\r\n"
    if close:
        head += "Connection: close\r\n"
    return head.encode() + b"\r\n" + body


async def _read_resp(reader, timeout=10):
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout)
    clen = 0
    for line in head.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            clen = int(line.split(b":", 1)[1])
    body = await asyncio.wait_for(reader.readexactly(clen), timeout) if clen else b""
    return head, body


def test_pooled_connection_with_unsolicited_bytes_is_not_reused():
    """池里的连接上出现不该有的字节（源站的 408 之类）时不能继续用。

    那些字节会被当成下一个请求的响应，造成响应错配——比丢一次握手严重得多。
    """
    async def scenario():
        server, oport, accepts = await _start_origin(
            unsolicited=b"HTTP/1.1 408 Request Timeout\r\n\r\n")
        gw, port = await _start_gw()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(_req(oport, "/a"))
            await w.drain()
            _, body = await _read_resp(r)
            assert body == BODY
            w.close()
            assert gw._pool_size == 1
            await asyncio.sleep(0.2)        # 让那句 408 落进网关的读缓冲

            r2, w2 = await asyncio.open_connection("127.0.0.1", port)
            w2.write(_req(oport, "/b", close=True))
            await w2.drain()
            _, body2 = await _read_resp(r2)
            assert body2 == BODY
            assert accepts() == 2, "有残留数据的连接必须丢弃，换一条新的"
            w2.close()
        finally:
            await gw.stop()
            server.close()
    asyncio.run(scenario())


def test_keep_alive_header_decides_pool_ttl():
    """源站声明 `Keep-Alive: timeout=5` 时用它的时限，而不是我们自己猜。"""
    async def scenario():
        server, oport, accepts = await _start_origin(keep_alive_hdr="timeout=5, max=100")
        gw, port = await _start_gw()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(_req(oport, "/a"))
            await w.drain()
            await _read_resp(r)
            w.close()
            stack = gw._pool[("direct", "127.0.0.1", oport)]
            assert stack[0][3] == 4.0, f"应留 5s-1s 余量，实际 {stack[0][3]}"
        finally:
            await gw.stop()
            server.close()
    asyncio.run(scenario())


def test_pool_evicts_oldest_and_keeps_the_fresh_one():
    """容量满时该淘汰最旧的，原来会把刚归还的新连接扔掉。"""
    async def scenario():
        gw = Gateway(_cfg(0))
        saved = gwmod.POOL_MAX_PER_KEY, gwmod.POOL_MAX_IDLE
        gwmod.POOL_MAX_PER_KEY, gwmod.POOL_MAX_IDLE = 2, 2
        try:
            w1, w2, w3 = _W(), _W(), _W()
            gw._pool_put(("d", "h", 80), _R(), w1)
            await asyncio.sleep(0.01)
            gw._pool_put(("d", "h", 80), _R(), w2)
            await asyncio.sleep(0.01)
            gw._pool_put(("d", "h", 80), _R(), w3)
            assert w1.closed, "最旧的该被淘汰"
            assert not w2.closed and not w3.closed, "新归还的连接必须留下"
            assert gw._pool_size == 2
        finally:
            gwmod.POOL_MAX_PER_KEY, gwmod.POOL_MAX_IDLE = saved
    asyncio.run(scenario())


def test_pool_evicts_across_keys_when_global_limit_hit():
    async def scenario():
        gw = Gateway(_cfg(0))
        saved = gwmod.POOL_MAX_PER_KEY, gwmod.POOL_MAX_IDLE
        gwmod.POOL_MAX_PER_KEY, gwmod.POOL_MAX_IDLE = 24, 2
        try:
            wa, wb, wc = _W(), _W(), _W()
            gw._pool_put(("d", "a", 80), _R(), wa)
            await asyncio.sleep(0.01)
            gw._pool_put(("d", "b", 80), _R(), wb)
            await asyncio.sleep(0.01)
            gw._pool_put(("d", "c", 80), _R(), wc)
            assert wa.closed and not wb.closed and not wc.closed
            assert ("d", "a", 80) not in gw._pool
        finally:
            gwmod.POOL_MAX_PER_KEY, gwmod.POOL_MAX_IDLE = saved
    asyncio.run(scenario())


def test_idle_deadline_switches_to_head_timer_once_bytes_arrive():
    """静默到点时如果客户端刚开始发请求，不能再按「空闲」处理。

    原来一个 wait_for 罩住整次读头，半截请求会在 30s 处被连人带包扔掉。
    现在首字节一到就换成「整头时限」，慢但在发的请求能被正常服务完。
    """
    async def scenario():
        server, oport, accepts = await _start_origin()
        gw, port = await _start_gw(idle_timeout=0.2, head_timeout=2.0)
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(_req(oport, "/a"))
            await w.drain()
            _, body = await _read_resp(r)
            assert body == BODY

            # 只发半截头，然后沉默超过 idle_timeout
            w.write(f"GET http://127.0.0.1:{oport}/b HTTP/1.1\r\nHost: h\r\n".encode())
            await w.drain()
            await asyncio.sleep(0.5)        # > idle_timeout(0.2)
            w.write(b"\r\n")                # 补齐结尾
            await w.drain()
            _, body2 = await _read_resp(r)
            assert body2 == BODY, "半截请求不该在半路被当成空闲连接掐掉"
            w.close()
        finally:
            await gw.stop()
            server.close()
    asyncio.run(scenario())


def test_idle_close_is_clean_eof():
    """空闲超时的关闭应该是干净的 EOF，而不是带未读数据的 RST。"""
    async def scenario():
        server, oport, accepts = await _start_origin()
        gw, port = await _start_gw(idle_timeout=0.1, head_timeout=1.0)
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(_req(oport, "/a"))
            await w.drain()
            await _read_resp(r)
            data = await asyncio.wait_for(r.read(-1), 3)
            assert data == b"", f"应是 EOF，实际收到 {data!r}"
            w.close()
        finally:
            await gw.stop()
            server.close()
    asyncio.run(scenario())


def test_post_skips_stale_pooled_connection():
    """POST 不可重试，只能拿「很年轻」的连接；老的留给后面的幂等请求。"""
    async def scenario():
        server, oport, accepts = await _start_origin()
        gw, port = await _start_gw()
        try:
            key = ("direct", "127.0.0.1", oport)
            stale = _W()
            gw._pool[key] = [(_R(), stale, time.monotonic() - 10.0, gwmod.POOL_TTL)]
            gw._pool_size = 1

            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(_req(oport, "/p", method="POST", close=True, body=b"abc"))
            await w.drain()
            _, body = await _read_resp(r)
            assert body == BODY
            assert accepts() == 1, "应新建连接，而不是用那条 10s 前的"
            assert not stale.closed, "老连接要留给幂等请求，不能因为 POST 就关掉"
            w.close()
        finally:
            await gw.stop()
            server.close()
    asyncio.run(scenario())


def test_sweep_closes_expired_connections():
    async def scenario():
        gw = Gateway(_cfg(0))
        w = _W()
        gw._pool_put(("d", "h", 80), _R(), w, ttl=0.05)
        await asyncio.sleep(0.12)
        gw._pool_sweep()
        assert w.closed
        assert gw._pool_size == 0 and not gw._pool
    asyncio.run(scenario())


def test_sweeper_task_runs_with_gateway():
    async def scenario():
        gw, port = await _start_gw()
        try:
            assert gw._sweeper is not None and not gw._sweeper.done()
        finally:
            await gw.stop()
        assert gw._sweeper is None
    asyncio.run(scenario())


def test_liveness_rejects_reader_with_pending_bytes():
    async def scenario():
        reader = asyncio.StreamReader()
        reader.feed_data(b"HTTP/1.1 408 Request Timeout")
        assert gwmod._has_buffered(reader)
        assert not gwmod._liveness_ok(reader, _W())
    asyncio.run(scenario())
