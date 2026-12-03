"""SOCKS5 握手：乐观发送（问候 + CONNECT 一次发出）与用户名密码认证。

之前的实现把认证问候写成 `\\x05\\x01\\x00\\x02`（NMETHODS=1 却给了两个方法），
多出的 0x02 会被上游当成 CONNECT 请求的第一个字节，配了账号密码就必然连不上。
这里用严格按 RFC 1928/1929 解析的假上游守住这条路径。
"""
import asyncio
import socket
import struct

import pytest

from core import socks5


class MockSocks:
    """严格解析的假上游，记录每次握手看到的报文。"""

    def __init__(self, *, need_auth: bool, user: str = "u", pwd: str = "p"):
        self.need_auth = need_auth
        self.user = user
        self.pwd = pwd
        self.greetings = []
        self.server = None
        self.port = 0

    async def start(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def _handle(self, reader, writer):
        try:
            _ver, n = await reader.readexactly(2)
            methods = await reader.readexactly(n)
            self.greetings.append(bytes(methods))
            if self.need_auth:
                if 0x02 not in methods:
                    writer.write(b"\x05\xff")
                    await writer.drain()
                    return
                writer.write(b"\x05\x02")
                await writer.drain()
                await reader.readexactly(1)                 # SUBVER
                ulen = (await reader.readexactly(1))[0]
                user = (await reader.readexactly(ulen)).decode()
                plen = (await reader.readexactly(1))[0]
                pwd = (await reader.readexactly(plen)).decode()
                if (user, pwd) != (self.user, self.pwd):
                    writer.write(b"\x01\x01")
                    await writer.drain()
                    return
                writer.write(b"\x01\x00")
                await writer.drain()
            else:
                writer.write(b"\x05\x00")
                await writer.drain()

            _ver, _cmd, _rsv, atyp = await reader.readexactly(4)
            if atyp == 1:
                await reader.readexactly(4)
            elif atyp == 3:
                ln = (await reader.readexactly(1))[0]
                await reader.readexactly(ln)
            else:
                await reader.readexactly(16)
            await reader.readexactly(2)
            writer.write(b"\x05\x00\x00\x01" + b"\x00" * 6)
            await writer.drain()
            writer.write(b"OK")
            await writer.drain()
            await asyncio.sleep(0.05)
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def close(self):
        if self.server:
            self.server.close()


async def _connect(port, user="", pwd=""):
    r, w = await socks5.connect("example.com", 80, "127.0.0.1", port,
                                username=user, password=pwd, timeout=2.0)
    try:
        return await asyncio.wait_for(r.read(2), 2)
    finally:
        w.close()


def test_no_auth_pipelines_greeting_and_connect():
    """无认证时问候与 CONNECT 一次发出，上游仍按顺序正确解析。"""
    async def scenario():
        m = await MockSocks(need_auth=False).start()
        try:
            assert await _connect(m.port) == b"OK"
            assert m.greetings == [b"\x00"]
        finally:
            await m.close()
    asyncio.run(scenario())


def test_username_password_auth_succeeds():
    async def scenario():
        m = await MockSocks(need_auth=True).start()
        try:
            assert await _connect(m.port, "u", "p") == b"OK"
            # 必须同时声明 no-auth 与 0x02，且 NMETHODS 与实际个数一致
            assert m.greetings == [b"\x00\x02"]
        finally:
            await m.close()
    asyncio.run(scenario())


def test_wrong_password_reports_auth_error():
    async def scenario():
        m = await MockSocks(need_auth=True).start()
        try:
            with pytest.raises(socks5.SocksError, match="用户名或密码"):
                await _connect(m.port, "u", "wrong")
        finally:
            await m.close()
    asyncio.run(scenario())


def test_upstream_requires_auth_but_none_configured():
    async def scenario():
        m = await MockSocks(need_auth=True).start()
        try:
            with pytest.raises(socks5.SocksError, match="要求认证"):
                await _connect(m.port, "", "")
        finally:
            await m.close()
    asyncio.run(scenario())


def test_auth_configured_but_upstream_allows_anonymous():
    """配了账号密码、上游却允许匿名：不能因为多带的字节把请求流写坏。"""
    async def scenario():
        m = await MockSocks(need_auth=False).start()
        try:
            assert await _connect(m.port, "u", "p") == b"OK"
            assert m.greetings == [b"\x00\x02"]
        finally:
            await m.close()
    asyncio.run(scenario())


def test_strict_upstream_rejects_pipelined_greeting():
    """真实上游按固定长度读取问候、丢掉多余字节，提前发 CONNECT 会被断开。

    本机在用的 SOCKS5 客户端就是这个行为（表现为「代理提前断开连接」），
    这里用「问候之后还有字节就关闭」的假上游把这条兼容性钉住。
    """
    async def scenario():
        async def handle(reader, writer):
            try:
                _ver, n = await reader.readexactly(2)
                await reader.readexactly(n)
                await asyncio.sleep(0.05)      # 留出「被提前发送」的时间
                if reader._buffer:             # 问候之后还有字节 = 客户端把两段合并发了
                    writer.close()
                    return
                writer.write(b"\x05\x00")
                await writer.drain()
                _v, _c, _r, atyp = await reader.readexactly(4)
                if atyp != 3:
                    writer.close()
                    return
                ln = (await reader.readexactly(1))[0]
                await reader.readexactly(ln)
                await reader.readexactly(2)
                writer.write(b"\x05\x00\x00\x01" + b"\x00" * 6)
                await writer.drain()
                writer.write(b"OK")
                await writer.drain()
                await asyncio.sleep(0.05)
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        srv = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        try:
            assert await _connect(port) == b"OK"
        finally:
            srv.close()
    asyncio.run(scenario())
