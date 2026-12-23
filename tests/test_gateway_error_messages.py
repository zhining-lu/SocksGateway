"""错误页要结构化、看得懂、能照着做，而不是透传操作系统原始错误。

回归：直连路由下域名解析失败时，浏览器以前只看到
"Socks Gateway: getaddrinfo failed"，用户无从知道是路由/DNS 问题。
现在参考 Chrome/Squid/Privoxy/Surge 的做法返回 HTML 错误页：
标题 + ERR_* 错误码 + 路由/命中规则 + 可能的原因 + 建议操作。
一行摘要以「<!-- Socks Gateway: … -->」注释嵌在页首（出网自检靠它识别），
同时写入「最近连接」的错误列。
"""
import asyncio

from core.gateway import Gateway


def _cfg(port: int = 0, **over) -> dict:
    cfg = {
        "listen": {"host": "127.0.0.1", "port": port},
        "upstream": {"scheme": "socks5h", "host": "127.0.0.1", "port": 18080,
                     "username": "", "password": ""},
        "dns_via_proxy": True,
        "bypass": [],
        "rules": [],
        "rule_list": {"enabled": False, "rules": []},
        "default_action": "proxy",
        "head_timeout": 3.0,
    }
    cfg.update(over)
    return cfg


def _parse(data: bytes) -> tuple[str, str]:
    """返回 (一行摘要, HTML 正文)。"""
    head, _, body = data.partition(b"\r\n\r\n")
    head_s = head.decode("latin-1")
    assert head_s.startswith("HTTP/1.1 502"), head_s[:80]
    assert "text/html" in head_s, head_s
    assert "X-SocksGateway-Error: ERR_" in head_s, head_s
    text = body.decode("utf-8")
    marker = "<!-- Socks Gateway: "
    assert marker in text, text[:120]          # 自检识别标记不能丢
    summary = text.split(marker, 1)[1].split("-->", 1)[0].strip()
    assert "<!DOCTYPE html>" in text and "建议操作" in text, text[:200]
    return summary, text


def test_dns_failure_on_direct_route_gives_actionable_hint():
    """.invalid 是保留顶级域，公网 DNS 必然查不到 → 直连解析失败。"""
    async def scenario():
        gw = Gateway(_cfg(default_action="direct"))
        await gw.start()
        port = gw.server.sockets[0].getsockname()[1]
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"GET http://nonexistent.invalid/ HTTP/1.1\r\n"
                    b"Host: nonexistent.invalid\r\n\r\n")
            await w.drain()
            summary, page = _parse(await asyncio.wait_for(r.read(), 20))
            w.close()
            assert "无法解析域名 nonexistent.invalid" in summary, summary
            assert "直连（默认）" in summary, summary
            assert "切换规则" in summary, summary
            assert "ERR_NAME_NOT_RESOLVED" in page, page[:400]
            assert "通过代理" in page and "socks5h" in page
            assert "可能的原因" in page and "内网/私有域名" in page
            entry = gw.snapshot()["log"][0]
            assert entry["status"] == "失败", entry
            assert entry["error"] == summary, entry   # 最近连接与错误页同源
        finally:
            await gw.stop()
    asyncio.run(scenario())


def test_refused_connection_mentions_target_and_route():
    async def scenario():
        gw = Gateway(_cfg(bypass=["127.0.0.1"], default_action="direct"))
        await gw.start()
        port = gw.server.sockets[0].getsockname()[1]
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"CONNECT 127.0.0.1:1 HTTP/1.1\r\n\r\n")
            await w.drain()
            summary, page = _parse(await asyncio.wait_for(r.read(), 10))
            w.close()
            assert "127.0.0.1:1 拒绝连接" in summary, summary
            assert "直连（不代理列表）" in summary, summary
            assert "ERR_CONNECTION_REFUSED" in page, page[:400]
            assert "命中：不代理列表" in page
        finally:
            await gw.stop()
    asyncio.run(scenario())


def test_upstream_unreachable_keeps_selftest_keyword():
    """上游连不上：提示带目标与原因，且保留「无法连接代理」关键词。"""
    async def scenario():
        cfg = _cfg()
        cfg["upstream"]["port"] = 1          # 必然连不上
        gw = Gateway(cfg)
        await gw.start()
        port = gw.server.sockets[0].getsockname()[1]
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
            await w.drain()
            summary, page = _parse(await asyncio.wait_for(r.read(), 10))
            w.close()
            assert "经代理访问 example.com:80 失败" in summary, summary
            assert "无法连接代理" in summary, summary
            assert "ERR_PROXY_CONNECTION_FAILED" in page, page[:400]
            assert "检测上游 SOCKS5" in page
        finally:
            await gw.stop()
    asyncio.run(scenario())