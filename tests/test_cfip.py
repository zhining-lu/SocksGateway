"""core/cfip.py 纯函数与本地测速单元测试（采样 / 过滤 / 排序 / 配置归一化与迁移）。"""
import http.server
import socket
import threading
import time

from core import cfip

# ---------------- 配置归一化 ----------------

def test_normalize_conf_defaults():
    c = cfip.normalize_conf(None)
    assert c["port"] == 443
    assert c["count"] == 500
    assert c["test_times"] == 10
    assert c["max_latency"] == 200
    assert "max_loss" not in c
    assert c["max_jitter"] == 100
    assert c["threads"] == 10
    assert c["speed_count"] == 20
    assert c["speed_seconds"] == 6
    assert "speed_conns" not in c
    assert "subnet_top" not in c
    assert "subnet_samples" not in c
    assert "min_speed" not in c
    assert c["speed_test"] is True
    assert c["speed_url"].startswith("https://")


def test_migrate_conf_upgrades_old_defaults_once():
    old = cfip.normalize_conf({
        "count": 500, "test_times": 4, "speed_seconds": 10, "min_speed": 0,
        "max_loss": 1.0, "threads": 100,
    })
    c = cfip.migrate_conf(old)
    assert c["count"] == 500             # 500 → 1000 → 500
    assert c["test_times"] == 10         # 4 → 5 → 20 → 10
    assert c["speed_seconds"] == 6       # 10 → 6
    assert c["speed_count"] == 20
    assert "min_speed" not in c          # 已去掉的配置项被清掉
    assert "max_loss" not in c
    assert c["threads"] == 10            # 100 → 50 → 20 → 10
    assert c["_defaults_v2"] is True
    assert c["_defaults_v4"] is True
    assert c["_defaults_v5"] is True
    assert c["_defaults_v6"] is True
    assert c["_defaults_v7"] is True
    # 只迁一次：之后用户手动改回旧值不会被再次覆盖
    c["count"] = 1000
    c["threads"] = 50
    c["test_times"] = 5
    c["speed_count"] = 10
    c["speed_seconds"] = 6
    c2 = cfip.migrate_conf(c)
    assert c2["count"] == 1000
    assert c2["threads"] == 50
    assert c2["test_times"] == 5
    assert c2["speed_count"] == 10
    assert c2["speed_seconds"] == 6


def test_migrate_conf_v5_download_defaults():
    old = cfip.normalize_conf({})
    old["speed_count"] = 10
    old["speed_seconds"] = 6
    old["_defaults_v5"] = False
    c = cfip.migrate_conf(old)
    assert c["speed_count"] == 20
    assert c["speed_seconds"] == 6      # 当前默认就是 6 秒


def test_migrate_conf_v7_download_seconds():
    """单个 IP 下载时长默认 10 → 6 秒：只升级仍是旧默认值 10 的项。"""
    old = cfip.normalize_conf({"speed_seconds": 10})
    for k in ("_defaults_v2", "_defaults_v3", "_defaults_v4", "_defaults_v5", "_defaults_v6"):
        old[k] = True
    old["_defaults_v7"] = False
    c = cfip.migrate_conf(old)
    assert c["speed_seconds"] == 6
    # 用户手动改过的值保持不变
    old2 = cfip.normalize_conf({"speed_seconds": 8})
    for k in ("_defaults_v2", "_defaults_v3", "_defaults_v4", "_defaults_v5", "_defaults_v6"):
        old2[k] = True
    old2["_defaults_v7"] = False
    assert cfip.migrate_conf(old2)["speed_seconds"] == 8


def test_migrate_conf_v6_latency_defaults():
    old = cfip.normalize_conf({})
    old["threads"] = 20
    old["test_times"] = 20
    old["_defaults_v6"] = False
    c = cfip.migrate_conf(old)
    assert c["threads"] == 10
    assert c["test_times"] == 10
    # 用户手动改过的非旧默认值保持不变
    old2 = cfip.normalize_conf({})
    old2["threads"] = 15
    old2["test_times"] = 7
    old2["_defaults_v6"] = False
    c2 = cfip.migrate_conf(old2)
    assert c2["threads"] == 15
    assert c2["test_times"] == 7


def test_migrate_conf_keeps_customized_values():
    custom = cfip.normalize_conf({"count": 800, "test_times": 3, "max_loss": 0.0})
    c = cfip.migrate_conf(custom)
    assert c["count"] == 800
    assert c["test_times"] == 3
    assert c["speed_seconds"] == 6
    assert c["speed_count"] == 20
    assert "min_speed" not in c
    assert c["threads"] == 10


def test_normalize_conf_clamps():
    c = cfip.normalize_conf({
        "port": 0, "count": 999999, "test_times": 99, "max_latency": -5,
        "max_loss": 5, "threads": -1, "speed_seconds": 1, "speed_conns": 99,
    })
    assert c["port"] == 1
    assert c["count"] == 5000
    assert c["test_times"] == 50
    assert c["max_latency"] == 1
    assert "max_loss" not in c
    assert c["threads"] == 1
    assert c["speed_seconds"] == 3
    assert "speed_conns" not in c


def test_normalize_conf_bad_values_fall_back():
    c = cfip.normalize_conf({"port": "abc", "max_jitter": "xxx"})
    assert c["port"] == 443
    assert c["max_jitter"] == 100


def test_validate_start_conf_requires_test_url():
    """测速前校验：可用性检查网址必填且合法、下载测速网址合法。"""
    c = cfip.normalize_conf({"test_url": "", "speed_test": True})
    assert "请先填写可用性检查网址" in cfip.validate_start_conf(c)
    bad = cfip.normalize_conf({"test_url": "http://", "speed_test": True})
    assert "可用性检查网址不合法" in cfip.validate_start_conf(bad)
    ok = cfip.normalize_conf({"test_url": "www.ehadoop.bond",
                              "speed_url": "speed.cloudflare.com/x"})
    assert cfip.validate_start_conf(ok) == ""
    bad_speed = cfip.normalize_conf({"test_url": "www.ehadoop.bond", "speed_test": True})
    bad_speed["speed_url"] = "ftp://bad"
    assert "下载测速地址不合法" in cfip.validate_start_conf(bad_speed)
    no_speed = cfip.normalize_conf({"test_url": "www.ehadoop.bond", "speed_test": False})
    no_speed["speed_url"] = "ftp://bad"
    assert cfip.validate_start_conf(no_speed) == ""    # 关掉下载测速时不校验测速地址


# ---------------- 网段解析与采样 ----------------

def test_load_ranges_default():
    ranges = cfip.load_ranges("")
    assert len(ranges) == len(cfip.DEFAULT_RANGES)
    assert any(str(r) == "104.16.0.0/13" for r in ranges)


def test_load_ranges_from_file(tmp_path):
    f = tmp_path / "ip.txt"
    f.write_text(
        "# 注释行\n104.16.0.0/13\n\n1.2.3.4\ninvalid-line\n",
        encoding="utf-8")
    ranges = cfip.load_ranges(str(f))
    assert [str(r) for r in ranges] == ["104.16.0.0/13", "1.2.3.4/32"]


def test_load_ranges_fallback_on_missing_file():
    ranges = cfip.load_ranges("Z:/no/such/file.txt")
    assert len(ranges) == len(cfip.DEFAULT_RANGES)


def test_sample_ips_count_and_membership():
    import ipaddress
    ranges = [ipaddress.ip_network("10.0.0.0/8")]
    ips = cfip.sample_ips(ranges, 50)
    assert len(ips) == 50
    assert len(set(ips)) == 50            # 不重复
    for ip in ips:
        assert ipaddress.ip_address(ip) in ranges[0]


def test_sample_ips_skips_network_and_broadcast():
    import ipaddress
    net = ipaddress.ip_network("192.168.1.0/30")     # 可用地址仅 .1 和 .2
    ips = cfip.sample_ips([net], 10)
    assert sorted(ips) == ["192.168.1.1", "192.168.1.2"]
    # /32 单个 IP 仍可被采到
    one = cfip.sample_ips([ipaddress.ip_network("1.2.3.4/32")], 5)
    assert one == ["1.2.3.4"]


def test_sample_second_round_focuses_good_prefix_without_24_restriction():
    """二次采样聚焦首轮得分最高的 /16，不避开 /24，只避开首轮已测 IP 本身。"""
    import ipaddress
    import random
    ranges = [ipaddress.ip_network("104.16.0.0/13")]
    all_rows = [
        {"ip": "104.16.1.5", "avg_latency": 20, "loss_rate": 0.0},
        {"ip": "104.16.1.6", "avg_latency": 25, "loss_rate": 0.0},
        {"ip": "104.17.1.7", "avg_latency": 180, "loss_rate": 0.2},
    ]
    tested = {"104.16.1.5", "104.16.1.6", "104.17.1.7"}
    out = cfip.sample_second_round(all_rows, tested, ranges, budget=8,
                                   max_latency=200, rng=random.Random(7))
    assert len(out) == 8
    assert len(set(out)) == 8
    assert not (set(out) & tested)                 # 只避开已测 IP 本身
    net = ipaddress.ip_network("104.16.0.0/13")
    assert all(ipaddress.ip_address(ip) in net for ip in out)
    # top_buckets=1 时只采首轮表现最好的 /16
    only_best = cfip.sample_second_round(all_rows, tested, ranges, budget=5,
                                         max_latency=200, rng=random.Random(7),
                                         top_buckets=1)
    assert len(only_best) == 5
    assert all(ip.startswith("104.16.") for ip in only_best)
    # 允许网段只有一个 /24 且已被首轮测过：仍能在这个 /24 内采到新 IP
    one24 = [ipaddress.ip_network("104.16.1.0/24")]
    same = cfip.sample_second_round(all_rows, tested, one24, budget=5,
                                    max_latency=200, rng=random.Random(7))
    assert len(same) == 5
    assert len(set(same)) == 5
    assert all(ip.startswith("104.16.1.") for ip in same)
    assert not (set(same) & tested)


def test_sample_ips_weighted_by_range_size():
    """首轮采样按网段大小加权：大网段占绝大多数，小网段只占极小比例。"""
    import ipaddress
    import random
    ranges = [ipaddress.ip_network("104.16.0.0/13"),
              ipaddress.ip_network("131.0.72.0/22")]
    ips = cfip.sample_ips(ranges, 100, rng=random.Random(1))
    assert len(ips) == 100
    assert len(set(ips)) == 100
    small = [ip for ip in ips if ip.startswith("131.0.")]
    assert len(small) < 5                  # 小网段概率极低，不会被均分抬高


def test_sample_ips_custom_small_list_still_reaches_count():
    import ipaddress
    import random
    # 自定义 ip.txt 只给 5 个单 IP 时，最多只能返回这 5 个
    singles = [ipaddress.ip_network(f"104.16.1.{i}/32") for i in range(1, 6)]
    out = cfip.sample_ips(singles, 10, rng=random.Random(1))
    assert sorted(out) == [f"104.16.1.{i}" for i in range(1, 6)]
    # 只给 2 个 /24 时，配额超过 /24 数后在 /24 内补采不同 IP，凑够 100 个
    nets = [ipaddress.ip_network("104.16.1.0/24"), ipaddress.ip_network("104.16.2.0/24")]
    out2 = cfip.sample_ips(nets, 100, rng=random.Random(1))
    assert len(out2) == 100 and len(set(out2)) == 100


def test_ping_timeout_scales_with_latency_limit():
    assert cfip.ping_timeout(100) == 1.0
    assert cfip.ping_timeout(200) == 1.0
    assert cfip.ping_timeout(1000) == 2.0
    assert cfip.ping_timeout(2000) == 3.0


# ---------------- 过滤与排序 ----------------

def _row(ip, latency, loss, speed=0.0, jitter=0.0):
    return {"ip": ip, "sent": 4, "received": 4 - int(loss * 4),
            "loss_rate": loss, "avg_latency": latency, "jitter": jitter,
            "speed": speed}


def test_filter_results():
    rows = [
        _row("1.1.1.1", 50, 0.0),
        _row("2.2.2.2", 300, 0.0),        # 超延迟上限
        _row("3.3.3.3", 80, 0.5),         # 有丢包：不再作为过滤门槛，仍保留
        _row("4.4.4.4", 0, 0.0),          # 全超时（avg=0）
        _row("5.5.5.5", 10, 0.0),         # 低于延迟下限
    ]
    out = cfip.filter_results(rows, max_latency=200, min_latency=20)
    assert [r["ip"] for r in out] == ["1.1.1.1", "3.3.3.3"]


def test_filter_results_jitter():
    rows = [
        _row("a", 50, 0.0, jitter=30),    # 波动合格
        _row("b", 50, 0.0, jitter=200),   # 平均快但抖动大 → 剔除
    ]
    out = cfip.filter_results(rows, 200, 0, max_jitter=100)
    assert [r["ip"] for r in out] == ["a"]
    # max_jitter=0 表示不启用波动过滤
    out2 = cfip.filter_results(rows, 200, 0, max_jitter=0)
    assert len(out2) == 2


def test_rank_results_by_speed():
    rows = [
        _row("a", 40, 0, speed=2.0),
        _row("b", 30, 0, speed=5.0),
        _row("c", 20, 0, speed=0.0),      # 没测速成功的排最后
    ]
    out = cfip.rank_results(rows, 3)
    assert [r["ip"] for r in out] == ["b", "a", "c"]


def test_rank_results_limit_and_no_speed():
    rows = [_row(str(i), 100 - i, 0) for i in range(5)]
    out = cfip.rank_results(rows, 3)
    assert [r["ip"] for r in out] == ["4", "3", "2"]


def test_rank_results_speed_only_then_loss_latency():
    rows = [
        {"ip": "fast", "avg_latency": 150, "loss_rate": 0.0, "jitter": 10, "speed": 5.0},
        {"ip": "slow", "avg_latency": 30, "loss_rate": 0.0, "jitter": 0, "speed": 3.0},
    ]
    # 有下载速度时只看下载速度，延迟再低也不能反超
    assert [r["ip"] for r in cfip.rank_results(rows, 5)] == ["fast", "slow"]
    rows2 = [
        {"ip": "lossy", "avg_latency": 20, "loss_rate": 0.1, "jitter": 0, "speed": 0.0},
        {"ip": "clean", "avg_latency": 80, "loss_rate": 0.0, "jitter": 0, "speed": 0.0},
    ]
    # 未测下载时按丢包率优先
    assert [r["ip"] for r in cfip.rank_results(rows2, 5)] == ["clean", "lossy"]


def test_speed_consistency():
    assert cfip._speed_consistency([]) == 1.0
    assert cfip._speed_consistency([5.0]) == 1.0
    assert cfip._speed_consistency([5.0, 5.0, 5.0]) == 1.0
    # 首个窗口（慢启动）被忽略，后段匀速应视为稳定
    assert cfip._speed_consistency([1.0, 5.0, 5.0, 5.0]) > 0.9
    # 平滑下降（如服务端平稳限速）不算抖动
    assert cfip._speed_consistency([9.0, 7.0, 5.0, 3.0, 1.0]) > 0.9
    bursty = cfip._speed_consistency([5.0, 1.0, 5.0, 1.0])
    assert 0.0 <= bursty < 0.6


def test_normalize_conf_urls():
    c = cfip.normalize_conf({"test_url": "www.ehadoop.bond", "speed_url": "example.com/big.bin"})
    assert c["test_url"] == "http://www.ehadoop.bond"
    assert c["speed_url"] == "http://example.com/big.bin"
    c2 = cfip.normalize_conf({"test_url": "", "speed_url": ""})
    assert c2["test_url"] == ""
    assert c2["speed_url"].startswith("https://speed.cloudflare.com/")
    # 官方地址 bytes>=1e8 会被风控，自动降到 50M
    c3 = cfip.normalize_conf({"speed_url": "https://speed.cloudflare.com/__down?bytes=200000000"})
    assert c3["speed_url"].endswith("bytes=50000000")
    c4 = cfip.normalize_conf({"speed_url": "https://speed.cloudflare.com/__down?bytes=20000000"})
    assert c4["speed_url"].endswith("bytes=20000000")


# ---------------- 本地回环上的测速实现 ----------------

def test_tcp_ping_local_listener_and_closed_port():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    port = srv.getsockname()[1]
    stop = threading.Event()
    try:
        row = cfip._tcp_ping("127.0.0.1", port, 3, 1.0, stop, warmup=True)
        assert row["received"] == 3
        assert row["loss_rate"] == 0.0
        assert 0 < row["avg_latency"] < 1000
    finally:
        srv.close()
    # 已关闭的端口：预热+一次重试都失败后提前放弃，仍按全丢包返回
    t0 = time.monotonic()
    row2 = cfip._tcp_ping("127.0.0.1", port, 4, 1.0, stop, warmup=True)
    assert row2["received"] == 0
    assert row2["loss_rate"] == 1.0
    assert row2["avg_latency"] == 0.0
    assert time.monotonic() - t0 < 3.0      # 预热+1 次重试后放弃，不再跑满 4 次


def test_tcp_ping_early_abort_over_limits(monkeypatch):
    """精测早停：平均延迟/极差必然超限时提前放弃，达标 IP 仍测满全部次数。"""
    stop = threading.Event()
    calls = []

    def slow(ip, port, timeout):
        calls.append(ip)
        return 300.0

    monkeypatch.setattr(cfip, "_connect_once", slow)
    row = cfip._tcp_ping("1.2.3.4", 443, 10, 1.0, stop, warmup=True,
                         max_latency=200, max_jitter=0)
    # 预热 1 次 + 7 个样本（7×300=2100 > 200×10）后触发「必然超上限」早停
    assert row["avg_latency"] > 200
    assert row["sent"] == 7
    assert len(calls) == 8

    # 极差早停：20ms 与 300ms 两个样本极差 280 > 100，第 2 个样本后立即放弃
    seq = [20.0, 300.0, 20.0, 20.0]

    def flaky(ip, port, timeout):
        return seq.pop(0) if seq else 20.0

    monkeypatch.setattr(cfip, "_connect_once", flaky)
    row2 = cfip._tcp_ping("1.2.3.4", 443, 10, 1.0, stop, warmup=True,
                          max_latency=200, max_jitter=100)
    assert row2["sent"] == 2
    assert row2["jitter"] == 280.0

    # 达标的 IP 不受早停影响，仍然测满 10 次
    monkeypatch.setattr(cfip, "_connect_once", lambda ip, port, timeout: 30.0)
    ok = cfip._tcp_ping("1.2.3.4", 443, 10, 1.0, stop, warmup=True,
                        max_latency=200, max_jitter=100)
    assert ok["sent"] == 10
    assert ok["received"] == 10
    assert ok["jitter"] == 0.0


def test_tcp_screen_filters_unreachable_and_slow(monkeypatch):
    """粗筛：只连 1 次判活；首连超过 max_latency×1.5 才淘汰，阈值放宽。"""
    stop = threading.Event()
    lat = {"1.1.1.1": 50.0, "2.2.2.2": None, "3.3.3.3": 320.0}
    monkeypatch.setattr(cfip, "_connect_once",
                        lambda ip, port, timeout: lat.get(ip))
    ok = cfip._tcp_screen("1.1.1.1", 443, 1.0, stop, max_latency=200)
    assert ok["avg_latency"] == 50.0
    assert ok["loss_rate"] == 0.0
    dead = cfip._tcp_screen("2.2.2.2", 443, 1.0, stop, max_latency=200)
    assert dead["avg_latency"] == 0.0
    assert dead["loss_rate"] == 1.0
    # 320ms > 200×1.5=300ms → 淘汰；50ms 在 20×1.5=30ms 之上 → 也淘汰
    assert cfip._tcp_screen("3.3.3.3", 443, 1.0, stop, max_latency=200)["avg_latency"] == 0.0
    assert cfip._tcp_screen("1.1.1.1", 443, 1.0, stop, max_latency=20)["avg_latency"] == 0.0


def test_measure_latency_two_stage_screen_then_precise(monkeypatch):
    """两阶段延迟：只有通过粗筛的 IP 进入精测，未通过的以 avg_latency=0 占位。"""
    ips = [f"10.0.0.{i}" for i in range(1, 11)]
    pinged = []

    def fake_screen(ip, port, timeout, stop, max_latency=0.0):
        alive = int(ip.rsplit(".", 1)[1]) % 2 == 0
        return {"ip": ip, "sent": 1, "received": 1 if alive else 0,
                "loss_rate": 0.0 if alive else 1.0,
                "avg_latency": 30.0 if alive else 0.0,
                "jitter": 0.0, "speed": 0.0}

    def fake_ping(ip, port, times, timeout, stop, **kw):
        pinged.append((ip, kw))
        return {"ip": ip, "sent": times, "received": times, "loss_rate": 0.0,
                "avg_latency": 25.0, "jitter": 2.0, "speed": 0.0}

    monkeypatch.setattr(cfip, "_tcp_screen", fake_screen)
    monkeypatch.setattr(cfip, "_tcp_ping", fake_ping)
    conf = cfip.normalize_conf({"threads": 4, "test_times": 6})
    rows = cfip.CfIpTester()._measure_latency(ips, conf, 1.0, 100, "首轮")
    assert len(rows) == len(ips)
    assert {ip for ip, _ in pinged} == set(ips[1::2])        # 仅偶数结尾的 5 个存活
    assert all(kw == {"max_latency": 200, "max_jitter": 100} for _, kw in pinged)
    alive_rows = [r for r in rows if r["avg_latency"] > 0]
    assert len(alive_rows) == 5
    assert all(r["sent"] == 6 for r in alive_rows)


class _TestHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", "/data")
            self.end_headers()
            return
        if self.path == "/404":
            self.send_response(404)
            self.end_headers()
            return
        if self.path == "/empty":
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"x" * (256 * 1024)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def log_message(self, *args):
        pass


def _start_http():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def test_download_speed_follows_redirect_and_fails_fast_on_404():
    srv, port = _start_http()
    stop = threading.Event()
    try:
        speed, note = cfip._download_speed(
            "127.0.0.1", f"http://127.0.0.1:{port}/redir", 1, stop)
        assert speed > 0
        assert note == ""
        detail = cfip._download_speed_detail(
            "127.0.0.1", f"http://127.0.0.1:{port}/data", 1, stop)
        assert detail["speed"] > 0
        assert 0.0 <= detail["stability"] <= 1.0
        # 多连接并发下载：4 条连接同时拉同一个文件，速度应明显高于单连接
        single = cfip._download_speed_detail(
            "127.0.0.1", f"http://127.0.0.1:{port}/data", 1, stop, conns=1)
        multi = cfip._download_speed_detail(
            "127.0.0.1", f"http://127.0.0.1:{port}/data", 1, stop, conns=4)
        assert multi["speed"] > 0
        assert multi["speed"] >= single["speed"]
        t0 = time.monotonic()
        speed2, note2 = cfip._download_speed(
            "127.0.0.1", f"http://127.0.0.1:{port}/404", 5, stop)
        assert speed2 == 0.0
        assert note2 == "HTTP 404"
        assert time.monotonic() - t0 < 2.0      # 4xx 立即放弃，不空耗 5 秒预算
        t1 = time.monotonic()
        speed3, note3 = cfip._download_speed(
            "127.0.0.1", f"http://127.0.0.1:{port}/empty", 5, stop)
        assert speed3 == 0.0
        assert "响应为空" in note3
        assert time.monotonic() - t1 < 2.0      # 空响应也不空耗时间预算
        assert cfip._check_url("127.0.0.1", f"http://127.0.0.1:{port}/data", 2, stop) == 200
        assert cfip._check_url("127.0.0.1", f"http://127.0.0.1:{port}/404", 2, stop) == 404
    finally:
        srv.shutdown()
        srv.server_close()


def _fake_check_conf(**kw):
    conf = cfip.normalize_conf({
        "count": 100, "speed_test": False, "results": 10, "speed_count": 20,
        "max_latency": 200, "max_jitter": 100, "threads": 8,
        "test_url": "https://example.com",
    })
    conf.update(kw)
    return conf


def test_availability_check_extends_beyond_first_batch(monkeypatch):
    """首轮前 30 个 IP 全被拦截（如 1034），检查应自动往后补批直到凑够候选。"""
    ips = [f"10.0.0.{i + 1}" for i in range(100)]
    index = {ip: i for i, ip in enumerate(ips)}

    def fake_ping(ip, port, times, timeout, stop, **kw):
        return {"ip": ip, "sent": times, "received": times, "loss_rate": 0.0,
                "avg_latency": 10.0 + index[ip] * 0.1, "jitter": 1.0, "speed": 0.0}

    def fake_screen(ip, port, timeout, stop, max_latency=0.0):
        return {"ip": ip, "sent": 1, "received": 1, "loss_rate": 0.0,
                "avg_latency": 10.0 + index[ip] * 0.1, "jitter": 0.0, "speed": 0.0}

    checked = []

    def fake_check(ip, url, timeout, stop):
        checked.append(ip)
        return 403 if index[ip] < 30 else 200

    monkeypatch.setattr(cfip, "load_ranges", lambda path="": [])
    monkeypatch.setattr(cfip, "sample_ips", lambda ranges, count, *a, **k: ips)
    monkeypatch.setattr(cfip, "sample_second_round", lambda *a, **k: [])
    monkeypatch.setattr(cfip, "_tcp_screen", fake_screen)
    monkeypatch.setattr(cfip, "_tcp_ping", fake_ping)
    monkeypatch.setattr(cfip, "_check_url", fake_check)

    rows = cfip.CfIpTester()._test(_fake_check_conf())
    # need=10 → 首批 20 个全失败，自动补查第二批 20 个（前 10 个仍失败，后 10 个通过）
    assert len(checked) == 40
    assert [r["ip"] for r in rows] == ips[30:40]
    assert all(r["available"] and r["check_status"] == 200 for r in rows)


def test_availability_check_reports_status_when_all_fail(monkeypatch):
    """全部检查失败时应汇总 HTTP 状态并报错，且最多检查 max(4×need, 60) 个。"""
    ips = [f"10.0.1.{i + 1}" for i in range(100)]
    index = {ip: i for i, ip in enumerate(ips)}

    def fake_ping(ip, port, times, timeout, stop, **kw):
        return {"ip": ip, "sent": times, "received": times, "loss_rate": 0.0,
                "avg_latency": 10.0 + index[ip] * 0.1, "jitter": 1.0, "speed": 0.0}

    def fake_screen(ip, port, timeout, stop, max_latency=0.0):
        return {"ip": ip, "sent": 1, "received": 1, "loss_rate": 0.0,
                "avg_latency": 10.0 + index[ip] * 0.1, "jitter": 0.0, "speed": 0.0}

    checked = []

    def fake_check(ip, url, timeout, stop):
        checked.append(ip)
        return 403

    monkeypatch.setattr(cfip, "load_ranges", lambda path="": [])
    monkeypatch.setattr(cfip, "sample_ips", lambda ranges, count, *a, **k: ips)
    monkeypatch.setattr(cfip, "sample_second_round", lambda *a, **k: [])
    monkeypatch.setattr(cfip, "_tcp_screen", fake_screen)
    monkeypatch.setattr(cfip, "_tcp_ping", fake_ping)
    monkeypatch.setattr(cfip, "_check_url", fake_check)

    import pytest
    with pytest.raises(RuntimeError) as exc:
        cfip.CfIpTester()._test(_fake_check_conf())
    assert len(checked) == 60                    # 上限 max(4×10, 60)
    assert "没有 IP 能通过可用性检查（检查 60 个" in str(exc.value)
    assert "HTTP 403 ×60" in str(exc.value)


def test_download_all_fail_message_includes_status_counts(monkeypatch):
    """下载测速全部失败时，错误信息汇总失败原因统计并列出每个候选的明细。"""
    ips = [f"10.0.2.{i + 1}" for i in range(5)]
    index = {ip: i for i, ip in enumerate(ips)}

    def fake_screen(ip, port, timeout, stop, max_latency=0.0):
        return {"ip": ip, "sent": 1, "received": 1, "loss_rate": 0.0,
                "avg_latency": 10.0 + index[ip] * 0.1, "jitter": 0.0, "speed": 0.0}

    def fake_ping(ip, port, times, timeout, stop, **kw):
        return {"ip": ip, "sent": times, "received": times, "loss_rate": 0.0,
                "avg_latency": 10.0 + index[ip] * 0.1, "jitter": 1.0, "speed": 0.0}

    def fake_download(ip, url, seconds, stop, conns=1):
        note = "HTTP 429" if index[ip] < 2 else "连接失败"
        return {"speed": 0.0, "note": note, "stability": 1.0}

    monkeypatch.setattr(cfip, "load_ranges", lambda path="": [])
    monkeypatch.setattr(cfip, "sample_ips", lambda ranges, count, *a, **k: ips)
    monkeypatch.setattr(cfip, "sample_second_round", lambda *a, **k: [])
    monkeypatch.setattr(cfip, "_tcp_screen", fake_screen)
    monkeypatch.setattr(cfip, "_tcp_ping", fake_ping)
    monkeypatch.setattr(cfip, "_download_speed_detail", fake_download)

    import pytest
    conf = _fake_check_conf(speed_test=True, test_url="", speed_count=3, results=2)
    with pytest.raises(RuntimeError) as exc:
        cfip.CfIpTester()._test(conf)
    msg = str(exc.value)
    assert "下载测速全部失败（检查 3 个：" in msg
    assert "HTTP 429 ×2" in msg
    assert "连接失败 ×1" in msg


def test_speed_status_summary_counts_success_and_failure():
    """按数量简要汇总：失败时给出原因计数，全部成功只报个数。"""
    rows = [
        {"ip": "104.16.1.5", "speed": 3.2, "speed_note": ""},
        {"ip": "104.16.1.6", "speed": 0.0, "speed_note": "HTTP 429"},
        {"ip": "104.16.1.7", "speed": 0.0, "speed_note": ""},
        {"ip": "104.16.1.8", "speed": 12.0, "speed_note": ""},
    ]
    assert cfip.speed_status_summary(rows) == "成功 2 个、失败 2 个（HTTP 429 ×1、速度过低 ×1）"
    assert cfip.speed_status_summary([{"ip": "1.1.1.1", "speed": 5.0}]) == "成功 1 个"
    assert cfip.speed_status_summary([]) == ""
    assert cfip.speed_status_summary(None) == ""


def test_run_done_message_includes_speed_summary(monkeypatch):
    """下载测速完成时（部分候选失败也算完成），完成提示简要汇总候选情况。"""
    ips = [f"10.0.3.{i + 1}" for i in range(5)]
    index = {ip: i for i, ip in enumerate(ips)}

    def fake_screen(ip, port, timeout, stop, max_latency=0.0):
        return {"ip": ip, "sent": 1, "received": 1, "loss_rate": 0.0,
                "avg_latency": 10.0 + index[ip] * 0.1, "jitter": 0.0, "speed": 0.0}

    def fake_ping(ip, port, times, timeout, stop, **kw):
        return {"ip": ip, "sent": times, "received": times, "loss_rate": 0.0,
                "avg_latency": 10.0 + index[ip] * 0.1, "jitter": 1.0, "speed": 0.0}

    def fake_download(ip, url, seconds, stop, conns=1):
        if index[ip] == 1:                       # 第二个候选失败（HTTP 429）
            return {"speed": 0.0, "note": "HTTP 429", "stability": 1.0}
        return {"speed": 2.5 + index[ip], "note": "", "stability": 0.95}

    monkeypatch.setattr(cfip, "load_ranges", lambda path="": [])
    monkeypatch.setattr(cfip, "sample_ips", lambda ranges, count, *a, **k: ips)
    monkeypatch.setattr(cfip, "sample_second_round", lambda *a, **k: [])
    monkeypatch.setattr(cfip, "_tcp_screen", fake_screen)
    monkeypatch.setattr(cfip, "_tcp_ping", fake_ping)
    monkeypatch.setattr(cfip, "_download_speed_detail", fake_download)

    conf = _fake_check_conf(speed_test=True, test_url="", speed_count=2, results=2)
    tester = cfip.CfIpTester()
    tester._run(conf, None)                      # 直接同步跑完，不开后台线程
    snap = tester.snapshot()
    assert snap["stage"] == "done"
    assert "测速完成，共 1 个 IP 通过筛选" in snap["message"]
    assert "下载测速：成功 1 个、失败 1 个（HTTP 429 ×1）" in snap["message"]
    # 结果表只保留下载成功的候选
    assert [r["ip"] for r in snap["results"]] == ["10.0.3.1"]
    assert snap["speed_summary"] == "成功 1 个、失败 1 个（HTTP 429 ×1）"


# ---------------- 快速测速 ----------------

def test_ips_from_results_keeps_order_and_dedup():
    rows = [{"ip": "104.16.1.5"}, {"ip": "104.16.1.5"}, {"ip": " bad "},
            {"ip": "104.17.2.9"}, {}, {"ip": "not-an-ip"}, {"ip": "104.18.3.1"}]
    assert cfip.ips_from_results(rows) == ["104.16.1.5", "104.17.2.9", "104.18.3.1"]
    assert cfip.ips_from_results([]) == []
    assert cfip.ips_from_results(None) == []


def test_sample_quick_ips_keeps_seeds_neighbors_and_prefix():
    import ipaddress
    import random
    ranges = [ipaddress.ip_network("104.16.0.0/13")]
    seeds = [{"ip": "104.16.1.5"}, {"ip": "104.17.2.9"}]
    out = cfip.sample_quick_ips(seeds, ranges, budget=12,
                                per_seed_neighbors=2, rng=random.Random(5))
    assert len(out) == 12
    assert len(set(out)) == 12
    assert "104.16.1.5" in out and "104.17.2.9" in out       # 种子 IP 必须重测
    n16 = [ip for ip in out if ip.startswith("104.16.1.") and ip != "104.16.1.5"]
    n17 = [ip for ip in out if ip.startswith("104.17.2.") and ip != "104.17.2.9"]
    assert len(n16) == 2 and len(n17) == 2                    # 每个种子 2 个同 /24 邻居
    assert all(ip.startswith("104.16.") or ip.startswith("104.17.") for ip in out)


def test_sample_quick_ips_default_budget_and_ranges():
    import ipaddress
    import random
    ranges = [ipaddress.ip_network("10.0.0.0/16")]
    seeds = [{"ip": "10.0.0.5"}, {"ip": "not-an-ip"}, {"ip": "8.8.8.8"}]
    out = cfip.sample_quick_ips(seeds, ranges, rng=random.Random(1))
    assert len(out) == 60 and len(set(out)) == 60             # 默认预算 max(1×6, 60)
    assert "10.0.0.5" in out
    assert all(ip.startswith("10.0.") for ip in out)
    assert cfip.sample_quick_ips([], ranges) == []
    assert cfip.sample_quick_ips([{"ip": "8.8.8.8"}], ranges) == []
    # 小网段：预算超过可用地址时仍返回不重复的合法地址，不越界
    tiny = [ipaddress.ip_network("10.0.0.0/24")]
    out2 = cfip.sample_quick_ips([{"ip": "10.0.0.5"}], tiny, budget=10,
                                 rng=random.Random(1))
    assert len(out2) == 10 and len(set(out2)) == 10
    assert all(ip.startswith("10.0.0.") for ip in out2)
    # 显式预算不再被上限截断（如 count=500 → 预算 250）
    out3 = cfip.sample_quick_ips([{"ip": "10.0.0.5"}], ranges, budget=250,
                                 rng=random.Random(2))
    assert len(out3) == 250 and len(set(out3)) == 250


def test_quick_test_uses_half_count_budget_and_same_params(monkeypatch):
    """快速测速采样总数 = 随机采样 IP 数量的一半，运行参数与普通测速一致。"""
    ips = [f"10.0.5.{i}" for i in range(1, 6)]
    got = {}

    def fake_quick(seed_rows, ranges, budget=None, **kw):
        got["budget"] = budget
        return ips

    def fake_screen(ip, port, timeout, stop, max_latency=0.0):
        return {"ip": ip, "sent": 1, "received": 1, "loss_rate": 0.0,
                "avg_latency": 20.0, "jitter": 0.0, "speed": 0.0}

    def fake_ping(ip, port, times, timeout, stop, **kw):
        return {"ip": ip, "sent": times, "received": times, "loss_rate": 0.0,
                "avg_latency": 20.0, "jitter": 1.0, "speed": 0.0}

    def fake_download(ip, url, seconds, stop, conns=1):
        got.setdefault("seconds", []).append(seconds)
        return {"speed": 5.0, "note": "", "stability": 1.0}

    monkeypatch.setattr(cfip, "load_ranges", lambda path="": [])
    monkeypatch.setattr(cfip, "sample_quick_ips", fake_quick)
    monkeypatch.setattr(cfip, "_tcp_screen", fake_screen)
    monkeypatch.setattr(cfip, "_tcp_ping", fake_ping)
    monkeypatch.setattr(cfip, "_download_speed_detail", fake_download)
    conf = cfip.normalize_conf({
        "count": 200, "speed_test": True, "test_url": "", "speed_count": 3,
        "speed_seconds": 7, "results": 2,
    })
    conf["seed_results"] = [{"ip": "10.0.5.1"}]
    rows = cfip.CfIpTester()._test(conf, quick=True)
    assert got["budget"] == 100                       # count 200 的一半
    assert len(rows) == 3                             # 下载候选数沿用 speed_count
    assert got["seconds"] == [7, 7, 7]                # 单 IP 下载时长沿用 speed_seconds


def test_quick_test_skips_full_sampling(monkeypatch):
    """快速模式：跳过全量采样/二次采样，只测基于上次结果采样的 IP。"""
    quick_ips = [f"10.0.4.{i}" for i in range(1, 6)]
    called = {}

    def fake_quick(seed_rows, ranges, **kw):
        called["seeds"] = [r["ip"] for r in seed_rows]
        called["budget"] = kw.get("budget")
        return quick_ips

    def fake_screen(ip, port, timeout, stop, max_latency=0.0):
        return {"ip": ip, "sent": 1, "received": 1, "loss_rate": 0.0,
                "avg_latency": 20.0, "jitter": 0.0, "speed": 0.0}

    def fake_ping(ip, port, times, timeout, stop, **kw):
        return {"ip": ip, "sent": times, "received": times, "loss_rate": 0.0,
                "avg_latency": 20.0, "jitter": 1.0, "speed": 0.0}

    def fail_full(*a, **k):
        raise AssertionError("快速测速不应做全量采样/二次采样")

    monkeypatch.setattr(cfip, "load_ranges", lambda path="": [])
    monkeypatch.setattr(cfip, "sample_ips", fail_full)
    monkeypatch.setattr(cfip, "sample_second_round", fail_full)
    monkeypatch.setattr(cfip, "sample_quick_ips", fake_quick)
    monkeypatch.setattr(cfip, "_tcp_screen", fake_screen)
    monkeypatch.setattr(cfip, "_tcp_ping", fake_ping)
    conf = cfip.normalize_conf(
        {"count": 120, "speed_test": False, "test_url": "", "results": 5})
    conf["seed_results"] = [{"ip": "10.0.3.1"}, {"ip": "10.0.3.2"}]
    rows = cfip.CfIpTester()._test(conf, quick=True)
    assert called["seeds"] == ["10.0.3.1", "10.0.3.2"]
    assert called["budget"] == 60
    assert {r["ip"] for r in rows} == set(quick_ips)


def test_quick_test_without_seeds_errors():
    import pytest
    conf = cfip.normalize_conf({"speed_test": False, "test_url": ""})
    conf["seed_results"] = []
    with pytest.raises(RuntimeError) as exc:
        cfip.CfIpTester()._test(conf, quick=True)
    assert "没有可用于快速测速的结果" in str(exc.value)
