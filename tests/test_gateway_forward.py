"""纯 TCP 转发语义：一条客户端连接 = 一个目标，转发完即关。

覆盖三件事：
1. 明文请求只做最小改写（absolute-form → origin-form、Connection: close），
   其余头字节级透传；
2. CONNECT 回 200 之后按裸隧道双向搬字节；
3. 没有连接池 / 复用——连不上就是 502，且「最近请求」里的条目要能反映失败。
"""
import asyncio

from core.gateway import Gateway


def _cfg(port: int) -> dict:
    return {
        "listen": {"host": "127.0.0.1", "port": port},
        "upstream": {"scheme": "socks5h", "host": "127.0.0.1", "port": 18080,
                     "username": "", "password": ""},
        "dns_via_proxy": True,
        "bypass": ["127.0.0.1"],
        "rules": [],
        "rule_list": {"enabled": False, "rules": []},
        "default_action": "proxy",
        "head_timeout": 3.0,
    }


async def _origin(handler):
    """起一个本地源站，返回 (port, 收到的原始请求列表)；handler 决定怎么回。"""
    seen: list[bytes] = []

    async def serve(reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            body = b""
            for line in head.split(b"\r\n"):
                if line.lower().startswith(b"content-length:"):
                    n = int(line.split(b":", 1)[1])
                    body = await reader.readexactly(n)
            seen.append(head + body)
            await handler(writer, head + body)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port, seen


async def _gw(port=0):
    gw = Gateway(_cfg(port))
    await gw.start()
    return gw, gw.server.sockets[0].getsockname()[1]


def test_plain_request_is_rewritten_and_forwarded():
    async def scenario():
        async def handler(writer, raw):
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            await writer.drain()

        server, oport, seen = await _origin(handler)
        gw, port = await _gw()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(f"GET http://127.0.0.1:{oport}/a/b?q=1 HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{oport}\r\n"
                    f"Proxy-Connection: keep-alive\r\n"
                    f"User-Agent: t\r\n\r\n".encode())
            await w.drain()
            data = await asyncio.wait_for(r.read(), 3)
            w.close()

            raw = seen[0]
            assert raw.startswith(b"GET /a/b?q=1 HTTP/1.1\r\n"), raw[:80]
            assert b"Proxy-Connection" not in raw
            assert b"Connection: close\r\n" in raw
            assert b"User-Agent: t\r\n" in raw          # 其余头原样透传
            assert data.endswith(b"ok"), data
        finally:
            server.close()
            await gw.stop()
    asyncio.run(scenario())


def test_connect_is_a_raw_tunnel():
    async def scenario():
        async def echo(reader, writer):
            try:
                while True:
                    chunk = await reader.read(65536)
                    if not chunk:
                        return
                    writer.write(chunk)
                    await writer.drain()
            finally:
                # 源站收到 EOF 后必须显式关连接：CPython 的 start_server 不会
                # 在 handler 正常返回时自动关 transport（streams.py 只在 handler
                # 被取消或抛异常时才 close），不关的话 FIN 传不回网关。
                writer.close()

        eserver = await asyncio.start_server(echo, "127.0.0.1", 0)
        eport = eserver.sockets[0].getsockname()[1]
        gw, port = await _gw()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(f"CONNECT 127.0.0.1:{eport} HTTP/1.1\r\n\r\n".encode())
            await w.drain()
            head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 3)
            assert b"200" in head

            w.write(b"\x16\x03\x01hello")               # 隧道里随意字节
            await w.drain()
            assert await asyncio.wait_for(r.readexactly(8), 3) == b"\x16\x03\x01hello"

            # 客户端半关闭：网关只发 FIN，源站还能把尾巴发回来
            w.write_eof()
            assert await asyncio.wait_for(r.read(1), 3) == b""
            w.close()
        finally:
            eserver.close()
            await gw.stop()
    asyncio.run(scenario())


def test_post_body_is_forwarded():
    async def scenario():
        async def handler(writer, raw):
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()

        server, oport, seen = await _origin(handler)
        gw, port = await _gw()
        try:
            body = b"x" * 5000
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(f"POST http://127.0.0.1:{oport}/submit HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{oport}\r\n"
                    f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await w.drain()
            await asyncio.wait_for(r.read(), 3)
            w.close()
            raw = seen[0]
            assert raw.startswith(b"POST /submit HTTP/1.1\r\n"), raw[:80]
            assert raw.endswith(body)
        finally:
            server.close()
            await gw.stop()
    asyncio.run(scenario())


def test_dial_failure_returns_502_and_marks_log_entry():
    async def scenario():
        gw, port = await _gw()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"CONNECT 127.0.0.1:1 HTTP/1.1\r\n\r\n")
            await w.drain()
            data = await asyncio.wait_for(r.read(), 3)
            w.close()
            assert data.startswith(b"HTTP/1.1 502"), data[:80]
            assert gw.stats["failed"] == 1
            entry = gw.snapshot()["log"][0]
            assert entry["status"] == "失败", entry
            assert entry["error"], entry             # 失败原因要落到「最近请求」里
        finally:
            await gw.stop()
    asyncio.run(scenario())


def test_only_one_request_per_client_connection():
    async def scenario():
        async def handler(writer, raw):
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na")
            await writer.drain()

        server, oport, seen = await _origin(handler)
        gw, port = await _gw()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(f"GET http://127.0.0.1:{oport}/1 HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{oport}\r\n\r\n".encode())
            await w.drain()
            await asyncio.wait_for(r.read(), 3)
            w.write(f"GET http://127.0.0.1:{oport}/2 HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{oport}\r\n\r\n".encode())   # 同一条连接上的第二个请求
            await w.drain()
            assert await asyncio.wait_for(r.read(1), 3) == b""   # 网关已关闭
            w.close()
            assert len(seen) == 1
            assert gw.stats["total"] == 1
        finally:
            server.close()
            await gw.stop()
    asyncio.run(scenario())


def test_https_absolute_form_is_rejected():
    async def scenario():
        gw, port = await _gw()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
            await w.drain()
            data = await asyncio.wait_for(r.read(), 3)
            w.close()
            assert data.startswith(b"HTTP/1.1 400"), data[:80]
        finally:
            await gw.stop()
    asyncio.run(scenario())


def test_entry_finishes_without_waiting_for_client_close():
    """源站回完就关时，日志条目立刻算完成；不能等客户端把 socket 关了才算。"""
    async def scenario():
        async def handler(writer, raw):
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            await writer.drain()

        server, oport, _seen = await _origin(handler)
        gw, port = await _gw()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(f"GET http://127.0.0.1:{oport}/ HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{oport}\r\n\r\n".encode())
            await w.drain()
            await asyncio.wait_for(r.read(), 3)
            await asyncio.sleep(0.3)                 # 客户端故意不关 socket
            entry = gw.snapshot()["log"][0]
            assert entry["status"] == "完成", entry
            assert entry["ms"] < 1000, entry
            w.close()
        finally:
            server.close()
            await gw.stop()
    asyncio.run(scenario())


def test_plain_request_survives_client_half_close():
    """客户端发完请求就立刻半关闭：上行先 EOF，响应不能被掐断。

    回归：明文 HTTP 原来不带宽限，上行一结束就 cancel 下行，此刻响应还在
    源站手里没发出来，客户端只能收到一个空 FIN。现在与 CONNECT 一致——
    上行先结束时留宽限，等响应到齐后照常转发、转发完再关。
    """
    async def scenario():
        async def handler(writer, raw):
            await asyncio.sleep(0.2)             # 确保响应晚于客户端的 FIN 才写
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            await writer.drain()

        server, oport, _seen = await _origin(handler)
        gw, port = await _gw()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(f"GET http://127.0.0.1:{oport}/ HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{oport}\r\n\r\n".encode())
            await w.drain()
            w.write_eof()                        # 发完请求立刻半关闭
            data = await asyncio.wait_for(r.read(), 3)
            assert data.endswith(b"ok"), data
            entry = gw.snapshot()["log"][0]
            assert entry["status"] == "完成", entry
            w.close()
        finally:
            server.close()
            await gw.stop()
    asyncio.run(scenario())


def test_dns_cache_is_keyed_by_port():
    """addrinfo 里带着端口：只按 host 缓存会让 80 的地址被拿去连 443。"""
    from core.gateway import _DNS

    dns = _DNS()
    infos = [(2, 1, 6, ("127.0.0.1", 80))]
    dns.put("example.com", 80, infos)
    assert dns.get("example.com", 80) is infos
    assert dns.get("example.com", 443) is None


def test_same_host_two_ports_in_one_gateway():
    """先访问 http 再 CONNECT 同主机的另一个端口，不能复用 80 的解析结果。"""
    async def scenario():
        async def echo(reader, writer):
            try:
                while True:
                    chunk = await reader.read(65536)
                    if not chunk:
                        return
                    writer.write(chunk)
                    await writer.drain()
            finally:
                writer.close()   # 同上：handler 返回不会自动关 transport

        async def handler(writer, raw):
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            await writer.drain()

        site, sport, _seen = await _origin(handler)
        eserver = await asyncio.start_server(echo, "127.0.0.1", 0)
        eport = eserver.sockets[0].getsockname()[1]

        gw = Gateway({**_cfg(0), "bypass": [], "default_action": "direct"})
        await gw.start()
        port = gw.server.sockets[0].getsockname()[1]
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(f"GET http://localhost:{sport}/ HTTP/1.1\r\n"
                    f"Host: localhost:{sport}\r\n\r\n".encode())
            await w.drain()
            assert b"ok" in await asyncio.wait_for(r.read(), 3)
            w.close()

            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(f"CONNECT localhost:{eport} HTTP/1.1\r\n\r\n".encode())
            await w.drain()
            assert b"200" in await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 3)
            w.write(b"ping")
            await w.drain()
            assert await asyncio.wait_for(r.readexactly(4), 3) == b"ping"
            w.close()
        finally:
            site.close()
            eserver.close()
            await gw.stop()
    asyncio.run(scenario())


def test_no_connection_pool_state():
    gw = Gateway(_cfg(0))
    assert not hasattr(gw, "_pool")
    assert not hasattr(gw, "_pool_size")
    assert not hasattr(gw, "idle_timeout")
