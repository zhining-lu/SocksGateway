"""「检测网关出网」的结果判定。

网关自己生成的 502（HTML 错误页，顶部带 "<!-- Socks Gateway: … -->" 摘要注释）
说明链路没打通，必须报失败并带出原因；之前一律当成「网关可达」，界面上出现过
绿色的「✓ 成功（HTTP 502）」。
"""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as appmod  # noqa: E402
from core.gateway import Gateway  # noqa: E402


class _Core:
    def __init__(self, cfg, gw):
        self.cfg = cfg
        self.gateway = gw


def _cfg(port: int, upstream_port: int) -> dict:
    return {
        "listen": {"host": "127.0.0.1", "port": port},
        "upstream": {"scheme": "socks5h", "host": "127.0.0.1",
                     "port": upstream_port, "username": "", "password": ""},
        "dns_via_proxy": True,
        "bypass": [],
        "rules": [],
        "rule_list": {"enabled": False, "rules": []},
        "default_action": "proxy",
    }


def test_gateway_generated_502_is_failure_with_reason():
    async def scenario():
        cfg = _cfg(0, 1)          # 上游指向 1 端口：必然连不上，网关自己回 502
        gw = Gateway(cfg)
        await gw.start()
        try:
            cfg["listen"]["port"] = gw.server.sockets[0].getsockname()[1]
            api = appmod.Api(_Core(cfg, gw))
            # test_gateway 是同步阻塞调用，必须放到线程里，否则会卡住事件循环
            r = await asyncio.to_thread(
                api.test_gateway, "http://www.gstatic.com/generate_204")
            assert r["ok"] is False, r
            assert "无法连接代理" in r["message"], r
        finally:
            await gw.stop()

    asyncio.run(scenario())


def test_gateway_unreachable_reports_failure():
    """连网关端口都不通（网关没启动）时，仍然是失败。"""
    async def scenario():
        cfg = _cfg(1, 1)
        api = appmod.Api(_Core(cfg, Gateway(cfg)))
        r = await asyncio.to_thread(
            api.test_gateway, "http://www.gstatic.com/generate_204")
        assert r["ok"] is False, r
        assert "请先启动网关" in r["message"], r

    asyncio.run(scenario())
