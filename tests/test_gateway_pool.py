"""明文 HTTP 上游连接复用：复用、失效重试、定界转发、DNS 缓存。

背景：60 并发下每请求两次 TCP 建连是本机最贵的固定开销（ConnectEx 单次
约 0.34 ms，且阻塞事件循环），直连域名还要额外付一次约 1.66 ms 的解析。
因此 GET/HEAD 在响应可定界时复用上游连接，并对解析结果做 TTL 缓存。
"""
import asyncio
import socket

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


async def _origin(reader, writer, *, keep_alive=True, close_after=0, counter=None):
    """极简源站：按路径返回定界响应；close_after 指定第几个请求后主动断开。"""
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
            path = head.split(b" ")[1].decode()
            clen = 0
            for line in head.split(b"\r\n")[1:]:
                if line.lower().startswith(b"content-length:"):
                    clen = int(line.split(b":", 1)[1])
            while len(rest) < clen:
                rest += await reader.readexactly(clen - len(rest))
            served += 1
            if counter is not None:
                counter.append(path)
            if path == "/chunked":
                writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                             b"3\r\nabc\r\n0\r\n\r\n")
            elif path == "/empty":
                writer.write(b"HTTP/1.1 204 No Content\r\n\r\n")
            elif path == "/echo":
                payload = f"echo:{len(rest)}".encode()
                writer.write(f"HTTP/1.1 200 OK\r\nContent-Length: {len(payload)}\r\n\r\n"
                             .encode() + payload)
            else:
                writer.write(f"HTTP/1.1 200 OK\r\nContent-Length: {len(BODY)}\r\n\r\n"
                             .encode() + BODY)
            await writer.drain()
            if b"connection: close" in head.lower():   # 遵守请求方的关闭语义
                break
            if close_after and served >= close_after:
                break
            if not keep_alive:
                break
    except (ConnectionResetError, asyncio.IncompleteReadError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def _get(port, path, method="GET", body=b""):
    r, w = await asyncio.open_connection("127.0.0.1", port)
    try:
        req = (f"{method} http://127.0.0.1:{_origin_port}{path} HTTP/1.1\r\n"
               f"Host: 127.0.0.1:{_origin_port}\r\n")
        if body:
            req += f"Content-Length: {len(body)}\r\n"
        w.write(req.encode() + b"Connection: close\r\n\r\n" + body)
        await w.drain()
        return await asyncio.wait_for(r.read(-1), 10)
    finally:
        w.close()


_origin_port = 0


def _body(resp: bytes) -> bytes:
    return resp.partition(b"\r\n\r\n")[2]


async def _start():
    global _origin_port
    counter: list[str] = []
    accepts = 0

    async def handler(r, w):
        nonlocal accepts
        accepts += 1
        await _origin(r, w, counter=counter)

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    _origin_port = server.sockets[0].getsockname()[1]
    gw = Gateway(_cfg(0))
    gw.cfg["rules"] = [{"type": "domain", "value": "127.0.0.1",
                        "action": "direct", "enabled": True}]
    await gw.start()
    port = gw.server.sockets[0].getsockname()[1]
    return gw, server, port, counter, lambda: accepts


def test_sequential_requests_reuse_one_upstream_connection():
    async def scenario():
        gw, server, port, paths, accepts = await _start()
        try:
            for _ in range(3):
                resp = await _get(port, "/a")
                assert _body(resp) == BODY
            assert accepts() == 1, f"源站建连 {accepts()} 次（应复用为 1 次）"
            assert len(paths) == 3
            assert gw._pool_size == 1
        finally:
            await gw.stop()
            server.close()
    asyncio.run(scenario())


def test_stale_pooled_connection_is_retried():
    """源站回完就关（空闲连接被回收）：池里的死连接必须换新的重试，而不是报错。"""
    async def scenario():
        global _origin_port

        async def handler(r, w):
            await _origin(r, w, close_after=1)   # 只服务一个请求就断开
        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        _origin_port = server.sockets[0].getsockname()[1]
        gw = Gateway(_cfg(0))
        gw.cfg["rules"] = [{"type": "domain", "value": "127.0.0.1",
                            "action": "direct", "enabled": True}]
        await gw.start()
        port = gw.server.sockets[0].getsockname()[1]
        try:
            assert _body(await _get(port, "/one")) == BODY
            assert gw._pool_size == 1        # 源站已关，池里留下死连接
            assert _body(await _get(port, "/two")) == BODY
        finally:
            await gw.stop()
            server.close()

    asyncio.run(scenario())


def test_chunked_and_empty_responses_are_framed():
    async def scenario():
        gw, server, port, paths, _ = await _start()
        try:
            resp = await _get(port, "/chunked")
            assert _body(resp) == b"3\r\nabc\r\n0\r\n\r\n"
            assert b"Connection: close" in resp.split(b"\r\n\r\n")[0]

            resp = await _get(port, "/empty")
            assert resp.startswith(b"HTTP/1.1 204")
            assert _body(resp) == b""
        finally:
            await gw.stop()
            server.close()
    asyncio.run(scenario())


def test_request_with_content_length_is_pooled():
    """带 Content-Length 的请求体可定界，因此请求也能复用上游连接。"""
    async def scenario():
        gw, server, port, paths, accepts = await _start()
        try:
            for _ in range(3):
                resp = await _get(port, "/echo", method="POST", body=b"12345")
                assert _body(resp) == b"echo:5"
            assert accepts() == 1, f"源站建连 {accepts()} 次（应复用为 1 次）"
            assert gw._pool_size == 1
        finally:
            await gw.stop()
            server.close()
    asyncio.run(scenario())


def test_dns_cache_hits_and_numeric_host_skips_resolver(monkeypatch):
    calls = []
    real = socket.getaddrinfo

    def fake(host, port, *a, **kw):
        calls.append(host)
        return real("127.0.0.1", port, *a, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", fake)

    async def scenario():
        gw = Gateway(_cfg(0))
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            for _ in range(3):
                _, w = await gw._direct_connect("cache-test.local", port)
                w.close()
            assert calls.count("cache-test.local") == 1, calls
            before = len(calls)
            _, w = await gw._direct_connect("127.0.0.1", port)
            w.close()
            assert len(calls) == before, "字面量 IP 不应查 DNS"
        finally:
            server.close()
    asyncio.run(scenario())


def test_dns_cache_expires(monkeypatch):
    calls = []
    real = socket.getaddrinfo

    def fake(host, port, *a, **kw):
        calls.append(host)
        return real("127.0.0.1", port, *a, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", fake)

    async def scenario():
        gw = Gateway(_cfg(0))
        gw._dns.ttl = 0.0
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            for _ in range(2):
                _, w = await gw._direct_connect("expire-test.local", port)
                w.close()
            assert calls.count("expire-test.local") == 2
        finally:
            server.close()
    asyncio.run(scenario())
