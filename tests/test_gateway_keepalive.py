"""客户端这一跳的连接管理：keep-alive 循环、逐跳语义、请求体定界、空闲回收。

设计原则：Connection 是逐跳头。客户端说关只影响客户端这一跳，源站说关只影响
上游这一跳；代理不能把一跳的意愿透传给另一跳，也不该替对端宣布关闭。
"""
import asyncio
import sys

from core.gateway import Gateway

BODY = b"payload"


def _cfg(port: int) -> dict:
    return {
        "listen": {"host": "127.0.0.1", "port": port},
        "upstream": {"scheme": "socks5h", "host": "127.0.0.1", "port": 18080,
                     "username": "", "password": ""},
        "dns_via_proxy": True,
        "bypass": [],
        "rules": [],
        "rule_list": {"enabled": False, "rules": []},
        "default_action": "direct",
    }


class Origin:
    """可复用源站：记录收到的请求头，按路径返回定界响应。"""

    def __init__(self):
        self.heads: list[bytes] = []
        self.accepts = 0
        self.port = 0
        self.server = None

    async def start(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def _handle(self, reader, writer):
        self.accepts += 1
        try:
            while True:
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = await reader.read(4096)
                    if not chunk:
                        return
                    buf += chunk
                head, _, rest = buf.partition(b"\r\n\r\n")
                self.heads.append(head)
                clen = 0
                for line in head.split(b"\r\n")[1:]:
                    if line.lower().startswith(b"content-length:"):
                        clen = int(line.split(b":", 1)[1])
                while len(rest) < clen:
                    rest += await reader.readexactly(clen - len(rest))
                if b"connection: close" in head.lower():
                    payload = BODY
                    writer.write(f"HTTP/1.1 200 OK\r\nContent-Length: {len(payload)}\r\n"
                                 f"Connection: close\r\n\r\n".encode() + payload)
                    await writer.drain()
                    return
                payload = BODY if clen == 0 else f"echo:{clen}".encode()
                writer.write(f"HTTP/1.1 200 OK\r\nContent-Length: {len(payload)}\r\n\r\n"
                             .encode() + payload)
                await writer.drain()
        except (ConnectionResetError, asyncio.IncompleteReadError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def close(self):
        if self.server:
            self.server.close()


async def _start(origin: Origin):
    gw = Gateway(_cfg(0))
    gw.cfg["rules"] = [{"type": "domain", "value": "127.0.0.1",
                        "action": "direct", "enabled": True}]
    await gw.start()
    return gw, gw.server.sockets[0].getsockname()[1]


async def _read_response(reader):
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
    clen = 0
    for line in head.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            clen = int(line.split(b":", 1)[1])
    body = await asyncio.wait_for(reader.readexactly(clen), 10) if clen else b""
    return head, body


def _req(port, path, *, method="GET", body=b"", extra=""):
    line = f"{method} http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
    if body:
        line += f"Content-Length: {len(body)}\r\n"
    return (line + extra + "\r\n").encode() + body


def test_client_keepalive_serves_many_requests_on_one_connection():
    async def scenario():
        origin = await Origin().start()
        gw, gw_port = await _start(origin)
        r, w = await asyncio.open_connection("127.0.0.1", gw_port)
        try:
            for i in range(3):
                w.write(_req(origin.port, f"/a{i}"))
                await w.drain()
                head, body = await _read_response(r)
                assert body == BODY, (i, body)
                assert b"Connection: keep-alive" in head, head
            assert origin.accepts == 1, f"源站建连 {origin.accepts} 次"
        finally:
            w.close()
            await gw.stop()
            await origin.close()
    asyncio.run(scenario())


def test_client_close_only_affects_client_hop():
    """客户端要 close：响应完就关客户端连接，但不因此让上游也断开/重建。"""
    async def scenario():
        origin = await Origin().start()
        gw, gw_port = await _start(origin)
        r, w = await asyncio.open_connection("127.0.0.1", gw_port)
        try:
            w.write(_req(origin.port, "/x", extra="Connection: close\r\n"))
            await w.drain()
            head, body = await _read_response(r)
            assert body == BODY
            assert b"Connection: close" in head
            assert await asyncio.wait_for(r.read(), 5) == b"", "连接应被关闭"
            assert gw._pool_size == 1, "上游这一跳不该跟着断开"
        finally:
            w.close()
            await gw.stop()
            await origin.close()
    asyncio.run(scenario())


def test_http10_without_keepalive_is_closed():
    async def scenario():
        origin = await Origin().start()
        gw, gw_port = await _start(origin)
        r, w = await asyncio.open_connection("127.0.0.1", gw_port)
        try:
            w.write(b"GET http://127.0.0.1:%d/h HTTP/1.0\r\nHost: h\r\n\r\n" % origin.port)
            await w.drain()
            head, body = await _read_response(r)
            assert body == BODY
            assert b"Connection: close" in head
            assert await asyncio.wait_for(r.read(), 5) == b""
        finally:
            w.close()
            await gw.stop()
            await origin.close()
    asyncio.run(scenario())


def test_expect_100_continue_is_answered_by_gateway():
    """Expect: 100-continue 由网关应答，上游不该再看到这个头。"""
    async def scenario():
        origin = await Origin().start()
        gw, gw_port = await _start(origin)
        r, w = await asyncio.open_connection("127.0.0.1", gw_port)
        try:
            # 真实客户端行为：只发头，等 100 再发 body
            w.write(f"POST http://127.0.0.1:{origin.port}/up HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{origin.port}\r\nContent-Length: 5\r\n"
                    f"Expect: 100-continue\r\n\r\n".encode())
            await w.drain()
            interim = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)
            assert interim.startswith(b"HTTP/1.1 100"), interim
            w.write(b"abcde")
            await w.drain()
            head, body = await _read_response(r)
            assert body == b"echo:5", body
            assert head.startswith(b"HTTP/1.1 200")
            assert all(b"xpect" not in h for h in origin.heads), origin.heads
        finally:
            w.close()
            await gw.stop()
            await origin.close()
    asyncio.run(scenario())


def test_chunked_request_body_falls_back_to_single_use():
    """chunked 请求体无法定界：仍能转发，但这条客户端连接只能用一个请求。"""
    async def scenario():
        origin = await Origin().start()
        gw, gw_port = await _start(origin)
        r, w = await asyncio.open_connection("127.0.0.1", gw_port)
        try:
            w.write(_req(origin.port, "/chunk", method="POST",
                         extra="Transfer-Encoding: chunked\r\n",
                         body=b"3\r\nabc\r\n0\r\n\r\n"))
            await w.drain()
            head, _ = await _read_response(r)
            assert head.startswith(b"HTTP/1.1 200"), head
            assert b"Connection: close" in head
            assert await asyncio.wait_for(r.read(), 5) == b""
            assert gw._pool_size == 0, "不可定界的请求不该把上游放进池"
        finally:
            w.close()
            await gw.stop()
            await origin.close()
    asyncio.run(scenario())


def test_idle_connection_is_closed_after_timeout():
    async def scenario():
        origin = await Origin().start()
        gw, gw_port = await _start(origin)
        gw.idle_timeout = 0.15
        r, w = await asyncio.open_connection("127.0.0.1", gw_port)
        try:
            w.write(_req(origin.port, "/idle"))
            await w.drain()
            await _read_response(r)
            assert await asyncio.wait_for(r.read(), 5) == b"", "空闲超时应关闭连接"
        finally:
            w.close()
            await gw.stop()
            await origin.close()
    asyncio.run(scenario())


def test_pipelined_second_request_bytes_fall_back_to_single_use():
    """头后跟了下一个请求的字节（流水线）：不猜测边界，直接一请求一连接。"""
    async def scenario():
        origin = await Origin().start()
        gw, gw_port = await _start(origin)
        r, w = await asyncio.open_connection("127.0.0.1", gw_port)
        try:
            w.write(_req(origin.port, "/p1") + _req(origin.port, "/p2"))
            await w.drain()
            head, body = await _read_response(r)
            assert body == BODY
            assert b"Connection: close" in head
            assert await asyncio.wait_for(r.read(), 5) == b""
        finally:
            w.close()
            await gw.stop()
            await origin.close()
    asyncio.run(scenario())


if __name__ == "__main__":
    sys.exit(asyncio.run(asyncio.sleep(0)))
