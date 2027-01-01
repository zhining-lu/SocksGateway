"""CF 优选 IP 测速（参考 XIU2/CloudflareSpeedTest 的方法）

流程与 cfst 一致：
1. 从 Cloudflare 官方网段（或用户指定的 ip.txt）做首轮采样：按网段大小加权
   随机采样（大网段概率高，近似 cfst），跳过网络/广播地址；
2. TCP 连接测延迟（两阶段）：先按延迟测速并发数对全部 IP 只连 1 次做粗筛（连不上或
   首连明显超过延迟上限的直接淘汰），再对通过粗筛的 IP 以相同并发预热一次并连测 N 次
   （默认 443 端口），统计平均延迟、丢包率与延迟波动；精测中途已确定不可能通过
   过滤的（平均延迟或极差必然超限、连续超时）提前放弃，省掉剩余次数的等待；
3. 按延迟上限 / 下限、波动上限过滤，结果优先按丢包率升序、再按延迟+波动排序；
   二次采样：按首轮表现给各 /16 前缀打分，对表现最好的几个 /16 再随机采样
   一批 IP（总数 = 随机采样 IP 数量，不按 /24 排除或限制，仅避开首轮已测 IP 本身）；
4. 可用性检查（并发，前移到下载候选确定之前）：用可用性检查网址逐个验证延迟
   候选 IP 能否真的打开站点，打不开的直接淘汰；按延迟排序分批检查，通过数
   不够时继续往后补查（上限 max(4×候选数, 60) 个）；
5. 对通过检查的延迟前 N 个 IP 做真实下载测速（TLS SNI 指向测速地址的域名，
   直连候选 IP），统计 MB/s 与持续吞吐稳定性（0.5 秒分段速率的一致性）；
6. 最终结果只按下载速度降序输出（同速再比丢包率/延迟/极差）。下载测速结束时
   无论整体成败，完成提示里都会简要汇总候选情况（成功/失败个数与失败原因计数，
   口径与全部失败时的统计一致），不逐 IP 列出。

另提供「快速测速」：以上次测速结果（seed_results / last_results）为种子，加上每个种子
同 /24 的邻居与同 /16 的随机采样（采样总数 = 随机采样 IP 数量的一半），跳过首轮全量
采样与二次采样，其余运行参数与普通测速完全一致，快速复测出一份结果。

另提供「结果 IP 重测」：只对测速结果表里的全部 IP（去重后的合法 IPv4）再测一轮，
不额外采样任何新 IP，其余流程（过滤、可用性检查、下载测速）与普通测速一致。

纯函数（采样 / 过滤 / 排序 / 配置归一化与迁移）可单测；测速本体跑在后台线程。
"""
from __future__ import annotations

import ipaddress
import random
import re
import socket
import ssl
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed

# Cloudflare 官方 IPv4 网段（与 cfst 自带 ip.txt 相同的来源）
DEFAULT_RANGES = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]

# 当前默认值（与 core/config.py 的 cfip 段保持一致）
DEFAULT_CONF = {
    "port": 443,
    "count": 500,
    "test_times": 10,
    "max_latency": 200,
    "min_latency": 0,
    "threads": 10,
    "max_jitter": 100,
    "speed_count": 20,
    "speed_seconds": 6,
    "results": 10,
}

# 下载测速时每个 IP 同时发起的连接数（固定内置为 1：单连接逐 IP 串行测速）
DOWNLOAD_CONNS = 1

# 粗筛延迟放宽系数：首连耗时 ≤ max_latency × 该系数才进入精测（避免首次连接偏慢误杀好 IP）
# （粗筛并发与精测一致，统一用配置里的 threads）
SCREEN_LATENCY_FACTOR = 1.5

# 快速测速（基于上次测速结果采样，跳过首轮全量采样与二次采样；
# 运行参数与普通测速保持一致，仅采样总数默认为随机采样 IP 数量的一半）
QUICK_PER_SEED_NEIGHBORS = 2   # 每个结果 IP 在同 /24 采样的邻居数
QUICK_MIN_COUNT = 60           # 未指定预算时的采样总数下限（兜底）

# 旧版默认值 → 当前默认值的一次性迁移表：只升级「仍是旧默认值」的项，
# 用户手动改过的值不动。
LEGACY_DEFAULTS = {
    "count": 500,
    "test_times": 4,
    "speed_seconds": 10,
}


# ---------------- 配置归一化 ----------------

def normalize_conf(conf: dict) -> dict:
    """把界面/旧配置里的值夹进合法范围，返回新字典（不修改入参）。"""
    c = dict(conf or {})
    for removed in ("max_loss", "min_speed", "expand_neighbors", "subnet_top",
                    "subnet_samples", "speed_conns"):
        c.pop(removed, None)         # 已去掉的配置项不再透传
    c["ip_file"] = str(c.get("ip_file") or "").strip()
    for key, default, lo, hi, is_int in [
        ("port", 443, 1, 65535, True),
        ("count", DEFAULT_CONF["count"], 10, 5000, True),
        ("test_times", DEFAULT_CONF["test_times"], 1, 50, True),
        ("max_latency", 200, 1, 2000, True),
        ("min_latency", 0, 0, 2000, True),
        ("threads", DEFAULT_CONF["threads"], 1, 500, True),
        ("max_jitter", 100, 0, 1000, True),
        ("speed_count", DEFAULT_CONF["speed_count"], 1, 100, True),
        ("speed_seconds", DEFAULT_CONF["speed_seconds"], 3, 60, True),
        ("results", 10, 1, 100, True),
    ]:
        try:
            v = float(c.get(key, default))
        except (TypeError, ValueError):
            v = float(default)
        v = min(max(v, lo), hi)
        c[key] = int(v) if is_int else round(v, 2)
    c["speed_test"] = bool(c.get("speed_test", True))
    url = str(c.get("speed_url") or "").strip()
    if url and "://" not in url:
        url = "http://" + url       # 允许直接填 www.example.com 这类裸域名
    # speed.cloudflare.com 的 __down 对 bytes>=1e8 直接 403（实测 100M~200M 均被拦，
    # <=90M 正常），旧配置里的大文件地址自动降到安全值 50M
    if "speed.cloudflare.com" in url:
        m = re.search(r"bytes=(\d+)", url)
        if m and int(m.group(1)) >= 100_000_000:
            url = url[:m.start(1)] + "50000000" + url[m.end(1):]
    c["speed_url"] = url or "https://speed.cloudflare.com/__down?bytes=50000000"
    turl = str(c.get("test_url") or "").strip()
    if turl and "://" not in turl:
        turl = "http://" + turl
    c["test_url"] = turl            # 可用性检查链接（测速前必填，空时 _test 直接跳过该阶段）
    return c


def validate_start_conf(conf: dict) -> str:
    """测速前校验配置：可用性检查网址必填且合法、下载测速网址合法。返回错误文案，空串=通过。"""
    turl = str(conf.get("test_url") or "").strip()
    if not turl:
        return "请先填写可用性检查网址（用于验证 IP 能否打开目标站点）"
    tu = urllib.parse.urlsplit(turl)
    if tu.scheme not in ("http", "https") or not tu.hostname:
        return "可用性检查网址不合法（需要 http/https 完整网址）"
    if conf.get("speed_test"):
        su = urllib.parse.urlsplit(str(conf.get("speed_url") or "").strip())
        if su.scheme not in ("http", "https") or not su.hostname:
            return "下载测速地址不合法（需要 http/https 完整网址）"
    return ""


def migrate_conf(conf: dict) -> dict:
    """一次性迁移旧版默认值（不覆盖用户改过的值），返回新字典。

    - 旧默认采样数 / 测速次数 / 下载时长 → 当前更「稳+快」的默认值；
    - 已去掉的配置项（max_loss / min_speed / expand_neighbors）从旧配置里清掉。
    用标记保证只迁一次，之后用户手动改回旧值不会被反复覆盖。
    """
    c = dict(conf or {})
    if not c.get("_defaults_v2"):
        for key, old in LEGACY_DEFAULTS.items():
            if c.get(key) == old:
                c[key] = DEFAULT_CONF[key]
        c["_defaults_v2"] = True
    if not c.get("_defaults_v3"):
        # 延迟测速并发默认值 100 → 50：并发过高会让弱路由器/光猫排队，
        # 反而把延迟和抖动测高，误杀本来的好 IP。
        if c.get("threads") == 100:
            c["threads"] = DEFAULT_CONF["threads"]
        c["_defaults_v3"] = True
    if not c.get("_defaults_v4"):
        # 新默认：采样 1000→500、并发 50→20、每个 IP 测速次数 5→20
        # （更低的并发 + 更多次采样让延迟/丢包/波动统计更准更稳）
        for key, old_val in (("count", 1000), ("threads", 50), ("test_times", 5)):
            if c.get(key) == old_val:
                c[key] = DEFAULT_CONF[key]
        c["_defaults_v4"] = True
    if not c.get("_defaults_v5"):
        # 下载数量 10→20、单个时长 6→10 秒
        if c.get("speed_count") == 10:
            c["speed_count"] = DEFAULT_CONF["speed_count"]
        if c.get("speed_seconds") == 6:
            c["speed_seconds"] = DEFAULT_CONF["speed_seconds"]
        c["_defaults_v5"] = True
    if not c.get("_defaults_v6"):
        # 新默认：延迟并发 20→10、每个 IP 测速次数 20→10（测速更快、对路由器压力更小）
        if c.get("threads") == 20:
            c["threads"] = DEFAULT_CONF["threads"]
        if c.get("test_times") == 20:
            c["test_times"] = DEFAULT_CONF["test_times"]
        c["_defaults_v6"] = True
    if not c.get("_defaults_v7"):
        # 单个 IP 下载时长默认 10 → 6 秒（缩短下载测速总耗时）
        if c.get("speed_seconds") == 10:
            c["speed_seconds"] = DEFAULT_CONF["speed_seconds"]
        c["_defaults_v7"] = True
    c.pop("expand_neighbors", None)      # 已移除的功能，清掉旧配置里的残留键
    c.pop("min_speed", None)             # 已去掉的「速度下限」配置项
    c.pop("max_loss", None)              # 已去掉的「丢包率上限」配置项
    c.pop("subnet_top", None)            # 已去掉的独立配置，改用 speed_count / count
    c.pop("subnet_samples", None)
    c.pop("speed_conns", None)           # 已去掉的配置项，下载并发固定内置
    c.pop("_loss_migrated", None)
    return c


# ---------------- 网段解析与采样 ----------------

def load_ranges(path: str = "") -> list[ipaddress.IPv4Network]:
    """读取 IP 段文件（每行一个 CIDR 或单个 IP，# 开头为注释）。

    文件不存在或为空时回退到内置官方网段。
    """
    ranges: list[ipaddress.IPv4Network] = []
    if path:
        try:
            with open(path, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.split("#", 1)[0].strip()
                    if not line:
                        continue
                    try:
                        net = ipaddress.ip_network(line, strict=False)
                    except ValueError:
                        continue
                    if isinstance(net, ipaddress.IPv4Network):
                        ranges.append(net)
        except OSError:
            pass
    if not ranges:
        ranges = [ipaddress.ip_network(r) for r in DEFAULT_RANGES]
    return ranges


def sample_ips(ranges: list[ipaddress.IPv4Network], count: int,
               rng: random.Random | None = None) -> list[str]:
    """按网段大小加权随机采样 count 个 IP（近似 cfst 的采样方式）。

    跳过网段的网络地址与广播地址（>2 个地址的网段），/31 与 /32 全部保留。
    """
    rng = rng or random
    spans: list[tuple[ipaddress.IPv4Network, int, int]] = []
    for net in ranges:
        num = net.num_addresses
        if num > 2:
            spans.append((net, 1, num - 1))
        else:
            spans.append((net, 0, num))
    weights = [hi - lo for _, lo, hi in spans]
    if not spans or sum(weights) <= 0:
        return []
    picked: list[str] = []
    seen: set[str] = set()
    for _ in range(max(count * 8, 100)):     # 容忍少量重复，凑够 count 即止
        if len(picked) >= count:
            break
        net, lo, hi = rng.choices(spans, weights=weights, k=1)[0]
        ip = str(net.network_address + rng.randrange(lo, hi))
        if ip in seen:
            continue
        seen.add(ip)
        picked.append(ip)
    return picked


SECOND_ROUND_TOP_BUCKETS = 6      # 二次采样聚焦的 /16 前缀数量
SECOND_ROUND_MAX_SHARE = 0.4      # 单个 /16 最多占二次采样预算的比例（保证多样性）


def sample_second_round(all_rows: list[dict], tested: set[str],
                        ranges: list[ipaddress.IPv4Network], budget: int,
                        max_latency: int = 200, rng: random.Random | None = None,
                        top_buckets: int = SECOND_ROUND_TOP_BUCKETS) -> list[str]:
    """基于首轮表现的 /16 前缀加权二次采样（不避开 /24，只避开首轮已测 IP 本身）。

    算法：
    1. 按 /16 汇总首轮结果：对每个可达 IP（avg_latency>0）计算质量
       q = (1 - loss_rate) × max(0, 1 - avg_latency / (2 × max_latency))；
       前缀得分 = (Σq + 0.4) / (可达样本数 + 2)，平滑掉偶然只测到 1 个 IP 的运气；
    2. 取得分最高的前 top_buckets 个 /16 作为重点区域，按得分占比分配预算
       （每桶至少 1 个、单桶不超过 40%，最大余数法取整）；
    3. 在每个 /16 内随机取 IP（**不按 /24 排除或限制**：首轮测过的 /24 照样可以再采，
       同一 /24 也可以采多个 IP），只避开首轮已测 IP 本身与网段的网络/广播地址；
       若某 /16 可用地址不足，剩余配额在全部允许网段里随机补足。

    这样把预算集中在首轮表现好的 /16 区域，同时不放弃首轮好 IP 所在 /24 的邻居；
    总补测量固定为 budget（默认取 count）。
    """
    rng = rng or random
    budget = max(0, int(budget))
    if budget <= 0 or not ranges:
        return []
    ml = max(1.0, float(max_latency or 200) * 2.0)
    stats: dict[str, list[float]] = {}
    for r in all_rows:
        try:
            addr = ipaddress.IPv4Address(r["ip"])
        except ValueError:
            continue
        prefix = str(ipaddress.IPv4Network(f"{addr}/16", strict=False))
        bucket = stats.setdefault(prefix, [0.0, 0])
        lat = float(r.get("avg_latency") or 0)
        if lat > 0:
            loss = max(0.0, min(1.0, float(r.get("loss_rate") or 0)))
            q = (1.0 - loss) * max(0.0, 1.0 - lat / ml)
            bucket[0] += q
            bucket[1] += 1
    if not stats:
        return []
    scored = [((sum_q + 0.4) / (n + 2), prefix)
              for prefix, (sum_q, n) in stats.items()]
    scored.sort(key=lambda x: (-x[0], x[1]))
    chosen = scored[:max(1, min(int(top_buckets), len(scored)))]
    total_score = sum(sc for sc, _ in chosen) or 1.0

    # 预算分配：按得分占比 + 单桶上限 + 最大余数法
    raw = [(budget * sc / total_score, prefix) for sc, prefix in chosen]
    alloc = {prefix: max(1, int(v)) for v, prefix in raw}
    cap = max(int(budget * SECOND_ROUND_MAX_SHARE),
              (budget + len(chosen) - 1) // len(chosen), 1)
    for prefix in alloc:
        alloc[prefix] = min(alloc[prefix], cap)
    remaining = budget - sum(alloc.values())
    order = sorted(raw, key=lambda x: (-(x[0] - int(x[0])), x[1]))
    guard = 0
    while remaining > 0 and order and guard < budget * len(order) * 2:
        prefix = order[guard % len(order)][1]
        guard += 1
        if alloc[prefix] < cap:
            alloc[prefix] += 1
            remaining -= 1
    while remaining < 0:
        prefix = max(alloc, key=lambda k: alloc[k])
        if alloc[prefix] <= 1:
            break
        alloc[prefix] -= 1
        remaining += 1

    def spans_of(lo_net: ipaddress.IPv4Network) -> list[tuple[int, int]]:
        """允许网段与 lo_net 的交集区间（闭区间整数地址，跳过网络/广播地址）。"""
        spans: list[tuple[int, int]] = []
        for net in ranges:
            if not lo_net.overlaps(net):
                continue
            lo = max(int(lo_net.network_address), int(net.network_address))
            hi = min(int(lo_net.broadcast_address), int(net.broadcast_address))
            if net.num_addresses > 2:
                if lo == int(net.network_address):
                    lo += 1
                if hi == int(net.broadcast_address):
                    hi -= 1
            if lo <= hi:
                spans.append((lo, hi))
        return spans

    seen = set(tested)
    out: list[str] = []

    def fill(spans: list[tuple[int, int]], need: int) -> None:
        """从区间列表按地址数加权随机取 need 个未测过的 IP（不限制 /24）。"""
        weights = [hi - lo + 1 for lo, hi in spans]
        if need <= 0 or not spans or sum(weights) <= 0:
            return
        attempts = 0
        limit = max(need * 20, 100)
        while need > 0 and attempts < limit:
            attempts += 1
            lo, hi = rng.choices(spans, weights=weights, k=1)[0]
            ip = str(ipaddress.IPv4Address(lo + rng.randrange(hi - lo + 1)))
            if ip in seen:
                continue
            seen.add(ip)
            out.append(ip)
            need -= 1

    for _score, prefix in chosen:
        need = alloc.get(prefix, 0)
        if need <= 0:
            continue
        fill(spans_of(ipaddress.IPv4Network(prefix)), need)

    # 个别 /16 可用地址不足时，在全部允许网段里随机补足
    leftover = budget - len(out)
    if leftover > 0:
        full_spans: list[tuple[int, int]] = []
        for net in ranges:
            lo, hi = int(net.network_address), int(net.broadcast_address)
            if net.num_addresses > 2:
                lo += 1
                hi -= 1
            if lo <= hi:
                full_spans.append((lo, hi))
        fill(full_spans, leftover)
    return out


def sample_quick_ips(seed_rows: list[dict], ranges: list[ipaddress.IPv4Network],
                     budget: int | None = None,
                     per_seed_neighbors: int = QUICK_PER_SEED_NEIGHBORS,
                     rng: random.Random | None = None) -> list[str]:
    """基于上次测速结果采样一批 IP 供快速测速复测（跳过全量首轮/二次采样）。

    采样构成：
    1. 上次结果里的 IP（合法且在允许网段内）全部保留、必须重测；
    2. 每个种子 IP 所在 /24 随机采 per_seed_neighbors 个未选过的邻居；
    3. 剩余预算在种子 IP 所在的 /16（按种子数量加权）随机取 IP；
    4. 仍不足时在全部允许网段按地址数加权随机补足。

    仅本轮内部去重（不排除历史已测 IP），跳过网段的网络/广播地址；
    快速测速调用时 budget = 随机采样 IP 数量的一半（至少保留全部种子），
    未指定 budget 时兜底为 max(种子数×6, 60)。
    """
    rng = rng or random
    if not ranges:
        return []

    def allowed(addr: ipaddress.IPv4Address) -> bool:
        for net in ranges:
            if addr not in net:
                continue
            if net.num_addresses > 2 and addr in (net.network_address, net.broadcast_address):
                continue
            return True
        return False

    seeds: list[str] = []
    seen: set[str] = set()
    for r in seed_rows or []:
        ip = str((r or {}).get("ip") or "").strip()
        if not ip or ip in seen:
            continue
        try:
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if not allowed(addr):
            continue
        seen.add(ip)
        seeds.append(ip)
    if not seeds:
        return []

    if budget is None:
        budget = max(len(seeds) * 6, QUICK_MIN_COUNT)
    budget = max(len(seeds), int(budget))
    out: list[str] = list(seeds)

    # 同 /24 邻居：每个种子所在 /24 随机取 per_seed_neighbors 个
    for seed in seeds:
        if len(out) >= budget:
            break
        try:
            n24 = ipaddress.IPv4Network(f"{seed}/24", strict=False)
        except ValueError:
            continue
        base = int(n24.network_address)
        hosts = list(range(1, 255))
        rng.shuffle(hosts)
        picked = 0
        for off in hosts:
            if len(out) >= budget or picked >= max(0, int(per_seed_neighbors)):
                break
            ip = str(ipaddress.IPv4Address(base + off))
            if ip in seen or not allowed(ipaddress.IPv4Address(ip)):
                continue
            seen.add(ip)
            out.append(ip)
            picked += 1

    # 剩余预算在种子所在 /16（按种子数量加权）随机取
    prefix_counts: dict[str, int] = {}
    for seed in seeds:
        p = str(ipaddress.IPv4Network(f"{seed}/16", strict=False))
        prefix_counts[p] = prefix_counts.get(p, 0) + 1
    prefixes = list(prefix_counts)
    weights = [prefix_counts[p] for p in prefixes]
    attempts = 0
    limit = max((budget - len(out)) * 40, 200)
    while len(out) < budget and attempts < limit:
        attempts += 1
        p = rng.choices(prefixes, weights=weights, k=1)[0]
        addr = ipaddress.IPv4Address(
            int(ipaddress.IPv4Network(p).network_address) + rng.randrange(65536))
        ip = str(addr)
        if ip in seen or not allowed(addr):
            continue
        seen.add(ip)
        out.append(ip)

    # 仍不足：全部允许网段按地址数加权补足
    spans: list[tuple[int, int]] = []
    for net in ranges:
        lo, hi = int(net.network_address), int(net.broadcast_address)
        if net.num_addresses > 2:
            lo += 1
            hi -= 1
        if lo <= hi:
            spans.append((lo, hi))
    sw = [hi - lo + 1 for lo, hi in spans]
    attempts = 0
    limit = max((budget - len(out)) * 50, 200)
    while len(out) < budget and spans and attempts < limit:
        attempts += 1
        lo, hi = rng.choices(spans, weights=sw, k=1)[0]
        ip = str(ipaddress.IPv4Address(lo + rng.randrange(hi - lo + 1)))
        if ip in seen:
            continue
        seen.add(ip)
        out.append(ip)
    return out


def ips_from_results(rows: list[dict]) -> list[str]:
    """从测速结果行里取出全部合法且去重后的 IPv4（保持原顺序），供结果重测使用。"""
    out: list[str] = []
    seen: set[str] = set()
    for r in rows or []:
        ip = str((r or {}).get("ip") or "").strip()
        if not ip or ip in seen:
            continue
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        seen.add(ip)
        out.append(ip)
    return out


# ---------------- 结果过滤与排序 ----------------

def filter_results(rows: list[dict], max_latency: int, min_latency: int,
                   max_jitter: float = 0) -> list[dict]:
    """按平均延迟上下限与延迟波动上限过滤。

    丢包率不设门槛（仍统计、展示并用于排序）；max_jitter>0 时剔除
    「平均快但抖动大」的不稳定 IP。
    """
    out = []
    for r in rows:
        if r["avg_latency"] <= 0:            # 全部超时，没有有效延迟
            continue
        if not (min_latency <= r["avg_latency"] <= max_latency):
            continue
        if max_jitter > 0 and r.get("jitter", 0) > max_jitter:
            continue
        out.append(r)
    return out


def rank_results(rows: list[dict], limit: int) -> list[dict]:
    """最终排名：只按下载速度降序（同速再按丢包率、延迟、极差升序）；取前 limit 条。

    未做下载测速时 speed 全为 0，退化为按丢包率、延迟、极差升序。
    """
    def key(r: dict):
        return (-(r.get("speed") or 0), r.get("loss_rate", 0),
                r["avg_latency"], r.get("jitter", 0))

    return sorted(rows, key=key)[:max(1, int(limit))]


def ping_timeout(max_latency: int) -> float:
    """单次 TCP 连接超时（秒）：随延迟上限放宽，限制在 1~3 秒。

    延迟上限 200ms 时超时 1s 已足够——超过 1s 的连接本来就会被过滤掉，
    提前放弃能显著缩短整轮测速时间。
    """
    return round(min(3.0, max(1.0, float(max_latency) / 1000.0 * 2.0)), 2)


# ---------------- 测速本体 ----------------

def _connect_once(ip: str, port: int, timeout: float) -> float | None:
    """做一次 TCP 连接，成功返回耗时（ms），失败返回 None。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        s.connect((ip, port))
        return (time.perf_counter() - t0) * 1000
    except OSError:
        return None
    finally:
        try:
            s.close()
        except OSError:
            pass


def _tcp_ping(ip: str, port: int, times: int, timeout: float,
              stop: threading.Event, warmup: bool = True,
              max_latency: float = 0.0, max_jitter: float = 0.0) -> dict:
    """对单个 IP 连测 times 次 TCP 连接，返回延迟/丢包/波动统计。

    warmup=True 时先做一次不计入统计的预连接：cfst 文档指出开机后首次
    测速延迟明显偏高，丢掉这次能让「平均延迟」与「波动」更真实。
    若预热失败，再给一次计入统计的机会；仍失败就直接判定不可达，
    省掉剩余次数 × timeout 的无效等待。
    波动（jitter）取成功样本的最大值 - 最小值，是稳定性的关键指标：
    平均值低但抖动大的 IP 往往时快时慢。

    早停（传入 max_latency / max_jitter 时生效，不改变过滤结果）：
    - 连续 2 次连接超时且一个成功样本都没有 → 判定不可达，直接放弃；
    - 已收样本之和 > max_latency × times：即使剩余样本全是 0ms，平均延迟也必然
      超过上限，继续测只会被过滤，立即放弃；
    - 已收样本极差 > max_jitter：极差只会随样本增多而变大，必然被波动上限淘汰。
    这样「连得上但明显不达标」的 IP 不用再耗满全部次数。
    """
    sent = received = 0
    samples: list[float] = []
    if warmup and not stop.is_set():
        if _connect_once(ip, port, timeout) is None:
            lat = _connect_once(ip, port, timeout)
            if lat is None:
                return {"ip": ip, "sent": times, "received": 0, "loss_rate": 1.0,
                        "avg_latency": 0.0, "jitter": 0.0, "speed": 0.0}
            sent = received = 1
            samples.append(lat)
    for _ in range(max(0, times - sent)):
        if stop.is_set():
            break
        sent += 1
        lat = _connect_once(ip, port, timeout)
        if lat is not None:
            received += 1
            samples.append(lat)
        if received == 0 and sent >= 2:
            break                                   # 连续超时，判不可达
        if samples and max_latency > 0 and sum(samples) > max_latency * times:
            break                                   # 平均延迟必然超上限
        if len(samples) >= 2 and max_jitter > 0 \
                and max(samples) - min(samples) > max_jitter:
            break                                   # 极差必然超波动上限
    avg = sum(samples) / received if received else 0.0
    jitter = (max(samples) - min(samples)) if len(samples) >= 2 else 0.0
    loss = (sent - received) / sent if sent else 1.0
    return {"ip": ip, "sent": sent, "received": received,
            "loss_rate": loss, "avg_latency": round(avg, 2),
            "jitter": round(jitter, 2), "speed": 0.0}


def _tcp_screen(ip: str, port: int, timeout: float, stop: threading.Event,
                max_latency: float = 0.0) -> dict:
    """延迟粗筛：只做 1 次 TCP 连接判活 + 明显超限淘汰，不产出最终数值。

    - 连不上（超时/拒绝）：直接判死（avg_latency=0），不再进入精测；
    - 首连耗时 > max_latency × SCREEN_LATENCY_FACTOR：淘汰（阈值故意放宽，
      避免首次连接偏慢误杀好 IP，最终过滤仍按精测值与原阈值）；
    - 其余 IP 进入精测阶段，由 _tcp_ping 在低并发下测满 test_times 次。
    返回结构与 _tcp_ping 一致，方便和精测结果合并。
    """
    lat = None if stop.is_set() else _connect_once(ip, port, timeout)
    limit = float(max_latency) * SCREEN_LATENCY_FACTOR if max_latency and max_latency > 0 else 0.0
    if lat is None or (limit > 0 and lat > limit):
        return {"ip": ip, "sent": 1, "received": 0, "loss_rate": 1.0,
                "avg_latency": 0.0, "jitter": 0.0, "speed": 0.0}
    return {"ip": ip, "sent": 1, "received": 1, "loss_rate": 0.0,
            "avg_latency": round(lat, 2), "jitter": 0.0, "speed": 0.0}


def _build_request(url: str) -> tuple[bool, str, int, bytes]:
    """把测速/检查网址解析成 (https, host, port, 请求报文)。

    请求头伪装成 Chrome 的页面导航请求（真实 UA / sec-ch-ua / sec-fetch-* 等），
    降低被测速端点的 Bot 风控识别并返回 429 的概率。两处刻意保留差异：
    - Accept-Encoding 仍是 identity：测速要按原始响应体字节计速，gzip/br 压缩
      会让速度失真；
    - Connection 仍是 close：下载循环靠对端关闭连接判定单次响应结束。
    """
    u = urllib.parse.urlsplit(url)
    https = (u.scheme or "https").lower() == "https"
    host = u.hostname or "speed.cloudflare.com"
    port = u.port or (443 if https else 80)
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    req = (f"GET {path} HTTP/1.1\r\n"
           f"Host: {host}\r\n"
           "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
           "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n"
           "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,"
           "image/webp,image/apng,*/*;q=0.8\r\n"
           "Accept-Language: zh-CN,zh;q=0.9\r\n"
           "Accept-Encoding: identity\r\n"
           "sec-ch-ua: \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"\r\n"
           "sec-ch-ua-mobile: ?0\r\n"
           "sec-ch-ua-platform: \"Windows\"\r\n"
           "sec-fetch-dest: document\r\n"
           "sec-fetch-mode: navigate\r\n"
           "sec-fetch-site: none\r\n"
           "Upgrade-Insecure-Requests: 1\r\n"
           "Connection: close\r\n\r\n").encode("ascii")
    return https, host, port, req


def _speed_consistency(samples: list[float]) -> float:
    """由下载过程中的分段速率样本计算稳定性（0~1，1=平滑稳定）。样本不足返回 1。

    样本 ≥3 个时去掉第一个窗口：下载刚起步的 0.5 秒包含 TCP 慢启动爬坡，
    速率天然偏低，不应当作「时快时慢」。
    用线性趋势拟合后的残差波动（而非原始方差）衡量：平稳爬坡/缓慢回落
    不算抖动，忽高忽低才算，避免把测速服务端的平滑限速误判为不稳定。
    """
    vals = [float(s) for s in samples if s > 0]
    if len(vals) >= 3:
        vals = vals[1:]
    n = len(vals)
    if n < 2:
        return 1.0
    mean = sum(vals) / n
    if mean <= 0:
        return 1.0
    if n >= 3:
        mx = (n - 1) / 2
        den = sum((i - mx) ** 2 for i in range(n))
        slope = sum((i - mx) * (v - mean) for i, v in enumerate(vals)) / den
        resid = [v - (mean + slope * (i - mx)) for i, v in enumerate(vals)]
    else:
        resid = [v - mean for v in vals]
    std = (sum(r * r for r in resid) / n) ** 0.5
    return round(max(0.0, min(1.0, 1.0 - std / mean)), 2)


def _download_stream(ip: str, url: str, deadline: float,
                     stop_evt: threading.Event, agg: dict, lock: threading.Lock) -> None:
    """单条下载连接：在 deadline 前循环请求测速网址，把收到的响应体字节累加到 agg。

    只计数不缓存响应体；支持 3xx 跳转（≤3 次）；4xx/5xx 与连续失败立即退出。
    """
    ctx = ssl.create_default_context()
    current = url
    redirects = 0
    fail_streak = 0
    last_status = 0
    last_note = ""
    while time.monotonic() < deadline and not stop_evt.is_set():
        https, host, port, req = _build_request(current)
        status = 0
        req_bytes = 0
        head_text = ""
        sock = None
        try:
            remaining = max(0.5, min(5.0, deadline - time.monotonic()))
            sock = socket.create_connection((ip, port), timeout=remaining)
            sock.settimeout(1.0)
            if https:
                sock = ctx.wrap_socket(sock, server_hostname=host)
            sock.sendall(req)
            head_read = False
            pending = b""
            while not stop_evt.is_set():
                try:
                    chunk = sock.recv(65536)
                except (TimeoutError, OSError):
                    break
                if not chunk:
                    break
                n = 0
                if not head_read:
                    pending += chunk               # 响应头可能跨多个 chunk
                    idx = pending.find(b"\r\n\r\n")
                    if idx < 0:
                        if len(pending) > 65536:
                            break
                        continue
                    head_text = pending[:idx].decode("iso-8859-1", "replace")
                    m = re.match(r"HTTP/[\d.]+\s+(\d+)", head_text)
                    status = int(m.group(1)) if m else 0
                    n = len(pending) - (idx + 4)
                    head_read = True
                else:
                    n = len(chunk)
                if n and status in (200, 206):
                    req_bytes += n
                    with lock:
                        if agg["first"] == 0.0:
                            agg["first"] = time.monotonic()
                        agg["bytes"] += n
                if time.monotonic() >= deadline:
                    break
        except OSError:
            status = 0
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        last_status = status
        redirected = False
        if status in (301, 302, 303, 307, 308) and redirects < 3:
            loc = ""
            for line in head_text.splitlines()[1:]:
                if line.lower().startswith("location:"):
                    loc = line.split(":", 1)[1].strip()
                    break
            if loc:
                current = urllib.parse.urljoin(current, loc)
                redirects += 1
                redirected = True
        if status in (200, 206):
            if req_bytes > 0:
                fail_streak = 0
            else:
                last_note = "响应为空（无下载数据）"
                break
        elif redirected:
            pass
        else:
            fail_streak += 1
        if status in (301, 302, 303, 307, 308):
            if not redirected:
                last_note = "重定向过多" if redirects >= 3 else "HTTP 跳转无 Location"
                break
            continue
        if status not in (0, 200, 206):
            last_note = f"HTTP {status}" if status else "连接失败"
            break
        if fail_streak >= 2:
            last_note = "连接失败"
            break
    with lock:
        agg["statuses"].append(last_status)
        if last_note:
            agg["notes"].append(last_note)


def _download_speed_detail(ip: str, url: str, seconds: int,
                           stop: threading.Event, conns: int = 1) -> dict:
    """直连候选 IP 做真实下载，返回 {speed, note, stability}。

    - 连接并发（conns，测速固定用 DOWNLOAD_CONNS=1，单连接）：同时开 N 条连接下载
      同一个测速网址并累加字节（N=1 即单连接测速）；
    - 只统计响应体字节数、不缓存响应体（旧实现 `body += chunk` 对几十 MB
      文件是 O(n²) 拷贝，会把测速本身拖慢）；
    - 吞吐计时从第一个响应体字节到达开始，排除建连/TLS 握手时间；
    - 每 0.5 秒采样一次聚合字节增量，算出持续吞吐稳定性 stability
      （0~1，1=平滑稳定，忽高忽低越低），随结果显示在下载速度提示里；
    - 4xx/5xx 与连续失败立即放弃。
    """
    conns = max(1, min(16, int(conns or 1)))
    start_t = time.monotonic()
    deadline = start_t + max(1, int(seconds))
    stop_evt = threading.Event()
    lock = threading.Lock()
    agg = {"bytes": 0, "first": 0.0, "statuses": [], "notes": []}
    threads = [threading.Thread(
        target=_download_stream,
        args=(ip, url, deadline, stop_evt, agg, lock),
        name=f"cfip-dl-{i}", daemon=True) for i in range(conns)]
    for t in threads:
        t.start()
    buckets: list[float] = []
    prev_t = 0.0
    prev_bytes = 0
    while True:
        alive = any(t.is_alive() for t in threads)
        now = time.monotonic()
        with lock:
            total = agg["bytes"]
            first = agg["first"]
        if first:
            if prev_t == 0.0:
                prev_t = now
                prev_bytes = total
            span = now - prev_t
            if span >= 0.5:
                buckets.append((total - prev_bytes) / span)
                prev_t = now
                prev_bytes = total
        if now >= deadline:
            stop_evt.set()
            break
        if not alive:
            break
        time.sleep(0.05)
    stop_evt.set()
    for t in threads:
        t.join(timeout=3.0)
    end_t = time.monotonic()
    with lock:
        total = agg["bytes"]
        first = agg["first"]
        notes = list(agg["notes"])
        statuses = list(agg["statuses"])
    if first and prev_t and total > prev_bytes:
        span = end_t - prev_t
        if span >= 0.4:
            buckets.append((total - prev_bytes) / span)
    if total:
        elapsed = max(end_t - first, 0.001)
        note = ""
    else:
        elapsed = 0.001
        note = next((n for n in notes if n), "")
        if not note:
            st = next((x for x in statuses if x), 0)
            note = f"HTTP {st}" if st else "连接失败"
    mbs = round(total / elapsed / 1048576, 2) if total else 0.0
    stability = _speed_consistency(buckets) if total else 1.0
    return {"speed": mbs, "note": note, "stability": stability}


def _download_speed(ip: str, url: str, seconds: int,
                    stop: threading.Event, conns: int = 1) -> tuple[float, str]:
    """兼容接口：返回 (MB/s, 失败原因说明)。"""
    d = _download_speed_detail(ip, url, seconds, stop, conns)
    return d["speed"], d["note"]


def _check_url(ip: str, url: str, timeout: float,
               stop: threading.Event) -> int:
    """用候选 IP 直接访问测试链接，返回 HTTP 状态码（0 = 连接失败）。

    连接目标 IP（HTTP 80 / HTTPS 443），Host 与 SNI 用测试链接的域名，
    等价于「把 DNS 强行指向这个 IP 再打开网址」，验证 IP 对该站点真的可用。
    请求头复用 _build_request 的 Chrome 伪装特征，避免被目标站点的
    Bot 风控误拦（否则可用性会被低估）。
    """
    https, host, port, req = _build_request(url)
    if not host:
        return 0
    sock = None
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
        sock.settimeout(timeout)
        if https:
            sock = ssl.create_default_context().wrap_socket(
                sock, server_hostname=host)
        sock.sendall(req)
        data = b""
        while b"\r\n" not in data and len(data) < 8192:
            chunk = sock.recv(1024)
            if not chunk:
                break
            data += chunk
        m = re.match(r"HTTP/[\d.]+\s+(\d+)", data.decode("iso-8859-1", "replace"))
        return int(m.group(1)) if m else 0
    except OSError:
        return 0
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


class CfIpTester:
    """后台测速线程：持有进度快照，界面通过 poll 拉取。"""

    def __init__(self):
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._state = {"stage": "idle", "tested": 0, "total": 0,
                       "speed_done": 0, "speed_total": 0,
                       "message": "", "results": [], "best_ip": "",
                       "speed_summary": ""}

    # ---- 对外 ----
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def snapshot(self) -> dict:
        with self._lock:
            snap = dict(self._state)
            snap["running"] = self.running()
            return snap

    def stop(self) -> None:
        self._stop.set()

    def start(self, conf: dict, on_done=None, quick: bool = False,
              retest: bool = False) -> None:
        if self.running():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, args=(conf, on_done, quick, retest), name="cfip-tester", daemon=True)
        self._thread.start()

    def _set(self, **kw) -> None:
        with self._lock:
            self._state.update(kw)

    # ---- 并发小工具 ----
    def _run_pool(self, items, workers, fn, on_progress=None) -> list:
        """并发跑 fn(item)，按完成顺序返回结果；停止时取消未开始的任务。"""
        if not items:
            return []
        out = []
        pool = ThreadPoolExecutor(max_workers=max(1, min(int(workers), len(items))))
        try:
            futs = [pool.submit(fn, it) for it in items]
            for i, fut in enumerate(as_completed(futs), 1):
                if self._stop.is_set():
                    for f in futs:
                        f.cancel()
                    break
                out.append(fut.result())
                if on_progress:
                    on_progress(i)
        finally:
            pool.shutdown(wait=True, cancel_futures=True)
        return out

    # ---- 延迟测速（两阶段：粗筛 → 精测）----
    def _measure_latency(self, ips: list[str], conf: dict, timeout: float,
                         max_jitter: float, label: str) -> list[dict]:
        """先单次连接粗筛，再对通过者测满次数（带早停）；粗筛与精测使用同一并发数。

        粗筛只判活 + 淘汰首连就明显超限的 IP，不产出最终数值；通过粗筛的 IP
        才进入精测，延迟/丢包/极差都测满 test_times 次得到。
        返回结构与原先单阶段测速一致（未通过粗筛的 IP 以 avg_latency=0 占位）。
        """
        if not ips:
            return []
        workers = min(int(conf["threads"]), len(ips))
        self._set(stage="latency", tested=0, total=len(ips),
                  message=f"{label}延迟粗筛：{len(ips)} 个 IP 单次连接判活（并发 {workers}）")
        screened = self._run_pool(
            ips, workers,
            lambda ip: _tcp_screen(ip, conf["port"], timeout, self._stop,
                                   conf["max_latency"]),
            lambda done: self._set(tested=done))
        if self._stop.is_set():
            raise RuntimeError("已停止")
        passed = [r["ip"] for r in screened if r.get("avg_latency", 0) > 0]
        dead = [r for r in screened if r.get("avg_latency", 0) <= 0]
        if not passed:
            return screened
        self._set(stage="latency", tested=0, total=len(passed),
                  message=f"{label}延迟精测：{len(passed)}/{len(ips)} 个通过粗筛，"
                          f"每个测 {conf['test_times']} 次（并发 {conf['threads']}）")
        precise = self._run_pool(
            passed, conf["threads"],
            lambda ip: _tcp_ping(ip, conf["port"], conf["test_times"], timeout,
                                 self._stop, max_latency=conf["max_latency"],
                                 max_jitter=max_jitter),
            lambda done: self._set(tested=done))
        if self._stop.is_set():
            raise RuntimeError("已停止")
        return precise + dead

    # ---- 流程 ----
    def _run(self, conf: dict, on_done, quick: bool = False,
             retest: bool = False) -> None:
        try:
            self._set(speed_summary="")          # 每轮开始清掉上一轮的下载测速明细
            if retest:
                # 结果 IP 重测：原顺序只更新数据，不走排名/淘汰流程
                rows = self._retest(conf)
                with self._lock:
                    summary = self._state.get("speed_summary", "")
                    self._state.update(
                        stage="done", results=rows,
                        best_ip=rows[0]["ip"] if rows else "",
                        message=f"结果重测完成，已按原顺序更新 {len(rows)} 个 IP 的测速数据"
                                + (f"；下载测速：{summary}" if summary else ""))
            else:
                results = self._test(conf, quick=quick)
                rows = rank_results(results, conf["results"])
                with self._lock:
                    summary = self._state.get("speed_summary", "")
                    self._state.update(stage="done", results=rows,
                                       best_ip=rows[0]["ip"] if rows else "",
                                       message=f"测速完成，共 {len(results)} 个 IP 通过筛选"
                                               + (f"；下载测速：{summary}" if summary else ""))
            if on_done:
                try:
                    on_done(rows)
                except Exception:  # noqa: BLE001
                    pass
        except Exception as e:  # noqa: BLE001
            self._set(stage="error", message=f"测速失败：{e}")

    def _retest(self, conf: dict) -> list[dict]:
        """结果 IP 重测：对结果表里的全部 IP 按原顺序复测，只更新数据。

        与普通测速的区别：
        - 不重新采样、不做二次采样，只测结果里已有的 IP；
        - 不按延迟/波动上限过滤淘汰，每个 IP 都保留在原位置；
        - 不做下载候选排名，只把延迟、可用性、下载速度等数据原位刷新。
        """
        base = conf.get("seed_results") or []
        ips = ips_from_results(base)
        if not ips:
            raise RuntimeError("没有可重测的结果 IP，请先完成一次完整测速")
        timeout = ping_timeout(conf["max_latency"])
        max_jitter = conf.get("max_jitter", 0)
        by_ip = {r.get("ip"): r for r in base if isinstance(r, dict) and r.get("ip")}
        rows = [dict(by_ip[ip]) for ip in ips]           # 原顺序副本

        # ---- 延迟重测（粗筛 + 精测，口径与普通测速一致）----
        measured = {r["ip"]: r for r in self._measure_latency(
            ips, conf, timeout, max_jitter, "结果重测")}
        for r in rows:
            m = measured.get(r["ip"])
            if not m:
                continue
            r["loss_rate"] = m.get("loss_rate", 0)
            r["avg_latency"] = m.get("avg_latency", 0)
            r["jitter"] = m.get("jitter", 0)

        # ---- 可用性检查（配置了网址才检查）----
        test_url = conf.get("test_url") or ""
        if test_url:
            self._set(stage="check", tested=0, total=len(rows),
                      message=f"结果重测可用性检查：{test_url}")
            checked = self._run_pool(
                rows, min(8, len(rows)),
                lambda r: (r["ip"], _check_url(r["ip"], test_url, 8, self._stop)),
                lambda done: self._set(tested=done))
            if self._stop.is_set():
                raise RuntimeError("已停止")
            status = dict(checked)
            for r in rows:
                st = status.get(r["ip"], 0)
                r["check_status"] = st
                r["available"] = 200 <= st < 400

        # ---- 下载测速（开启时逐个复测；可用性检查没过的沿用旧速度数据）----
        if conf["speed_test"]:
            targets = [r for r in rows if not test_url or r.get("available")]
            self._set(stage="speed", speed_done=0, speed_total=len(targets), message="")
            for i, r in enumerate(targets, 1):
                if self._stop.is_set():
                    break
                self._set(message=f"正在测速 {r['ip']}")
                try:
                    detail = _download_speed_detail(
                        r["ip"], conf["speed_url"], conf["speed_seconds"],
                        self._stop, DOWNLOAD_CONNS)
                    r["speed"] = detail["speed"]
                    r["speed_stability"] = detail["stability"]
                    if detail["note"]:
                        r["speed_note"] = detail["note"]
                except OSError:
                    r["speed"] = 0.0
                    r["speed_stability"] = 1.0
                    r["speed_note"] = "连接失败"
                self._set(speed_done=i)
            self._set(speed_summary=speed_status_summary(targets))
            if self._stop.is_set():
                raise RuntimeError("已停止")
        return rows

    def _test(self, conf: dict, quick: bool = False) -> list[dict]:
        ranges = load_ranges(conf["ip_file"])
        timeout = ping_timeout(conf["max_latency"])
        max_jitter = conf.get("max_jitter", 0)

        # 延迟结果优先按丢包率升序，再按延迟 + 极差升序
        def lat_key(r: dict):
            return (r.get("loss_rate", 0), r["avg_latency"], r.get("jitter", 0))

        if quick:
            # ---- 快速测速：基于上次测速结果采样，跳过首轮全量采样与二次采样 ----
            seeds = conf.get("seed_results") or []
            ips = sample_quick_ips(seeds, ranges,
                                   budget=max(1, int(conf["count"]) // 2))
            if not ips:
                raise RuntimeError("没有可用于快速测速的结果，请先完成一次完整测速")
            self._set(stage="latency", tested=0, total=len(ips),
                      message=f"快速采样：基于上次结果生成 {len(ips)} 个 IP")
            all_rows: list[dict] = self._measure_latency(
                ips, conf, timeout, max_jitter, "快速测速")
            rows = filter_results(all_rows, conf["max_latency"], conf["min_latency"],
                                  max_jitter)
            rows.sort(key=lat_key)
        else:
            ips = sample_ips(ranges, conf["count"])
            if not ips:
                raise RuntimeError("没有可测速的 IP")

            # ---- 延迟测速（两阶段：高并发粗筛 → 低并发精测）----
            all_rows = self._measure_latency(
                ips, conf, timeout, max_jitter, "首轮")

            # ---- 过滤 ----
            rows = filter_results(all_rows, conf["max_latency"], conf["min_latency"],
                                  max_jitter)
            rows.sort(key=lat_key)

            # ---- 二次采样测速 ----
            # 按首轮各 /16 前缀的表现加权，取表现最好的几个 /16 再随机采样一批
            # IP 补测（总数量 = count，不避开 /24，仅避开首轮已测 IP 本身）；
            # 合格结果合并后按丢包率优先重新排序。
            extra_ips = sample_second_round(all_rows, set(ips), ranges,
                                            conf["count"], conf["max_latency"])
            if extra_ips:
                extra_rows = self._measure_latency(
                    extra_ips, conf, timeout, max_jitter, "二次采样")
                extra_rows = filter_results(extra_rows, conf["max_latency"],
                                            conf["min_latency"], max_jitter)
                if extra_rows:
                    rows.extend(extra_rows)
                    rows.sort(key=lat_key)
        if not rows:
            raise RuntimeError(
                "没有 IP 通过过滤（可放宽延迟或波动上限后重试）")

        # ---- 可用性检查（前移到确定下载候选之前，并发）----
        # 先用可用性检查网址验证「这个 IP 能不能真的打开该站点」，打不开的
        # 直接淘汰，避免把下载测速时间浪费在被 WAF/路由拦截的 IP 上；
        # 按延迟排序分批检查：每批 max(2×候选数, 20) 个，通过数够用即停，
        # 不够就继续往后补查（上限 max(4×候选数, 60) 个），避免靠前的 IP
        # 被批量拦截（如 Cloudflare 1034）时凑不够下载候选。
        test_url = conf.get("test_url") or ""
        if test_url:
            need = int(conf["speed_count"] if conf["speed_test"] else conf["results"])
            batch_size = max(need * 2, 20)
            max_check = min(len(rows), max(need * 4, 60))
            available: list[dict] = []
            status: dict[str, int] = {}
            checked_n = 0
            while checked_n < max_check and len(available) < need:
                batch = rows[checked_n:min(checked_n + batch_size, max_check)]
                if not batch:
                    break
                self._set(stage="check", tested=0,
                          total=min(max_check, checked_n + len(batch)),
                          message=f"下载测速前先做可用性检查：{test_url}"
                                  f"（已通过 {len(available)}/{need}）")
                base = checked_n
                checked = self._run_pool(
                    batch, min(8, len(batch)),
                    lambda r: (r["ip"], _check_url(r["ip"], test_url, 8, self._stop)),
                    lambda done, base=base: self._set(tested=base + done))
                if self._stop.is_set():
                    raise RuntimeError("已停止")
                status.update(checked)
                for r in batch:
                    st = status.get(r["ip"], 0)
                    r["check_status"] = st
                    r["available"] = 200 <= st < 400
                    if r["available"]:
                        available.append(r)
                checked_n += len(batch)
            if not available:
                bad_counts: dict[int, int] = {}
                fail = 0
                for st in status.values():
                    if st == 0:
                        fail += 1
                    elif st >= 400:
                        bad_counts[st] = bad_counts.get(st, 0) + 1
                parts = [f"HTTP {k} ×{v}" for k, v in sorted(bad_counts.items())]
                if fail:
                    parts.append(f"连接失败 ×{fail}")
                detail = "、".join(parts)
                raise RuntimeError(
                    f"没有 IP 能通过可用性检查（检查 {checked_n} 个"
                    + (f"：{detail}" if detail else "")
                    + "；请检查网址或站点 WAF/IP 限制）")
            rows = available

        # ---- 下载测速 ----
        if conf["speed_test"]:
            candidates = rows[:conf["speed_count"]]
            self._set(stage="speed", speed_done=0, speed_total=len(candidates),
                      message="")
            for i, r in enumerate(candidates, 1):
                if self._stop.is_set():
                    break
                self._set(message=f"正在测速 {r['ip']}")
                try:
                    detail = _download_speed_detail(
                        r["ip"], conf["speed_url"], conf["speed_seconds"],
                        self._stop, DOWNLOAD_CONNS)
                    r["speed"] = detail["speed"]
                    r["speed_stability"] = detail["stability"]
                    if detail["note"]:
                        r["speed_note"] = detail["note"]
                except OSError:
                    r["speed"] = 0.0
                    r["speed_stability"] = 1.0
                    r["speed_note"] = "连接失败"
                self._set(speed_done=i)
            self._set(speed_summary=speed_status_summary(candidates))
            if self._stop.is_set():
                raise RuntimeError("已停止")
            if not any(r["speed"] > 0 for r in candidates):
                # 全部失败时汇总各候选的失败原因（HTTP 状态码 / 连接失败 / 空响应等），
                # 便于直接判断是测速网址被限流（如 HTTP 429）还是网络不通
                fail_counts: dict[str, int] = {}
                for r in candidates:
                    note = r.get("speed_note") or "速度过低"
                    fail_counts[note] = fail_counts.get(note, 0) + 1
                parts = [f"{k} ×{v}"
                         for k, v in sorted(fail_counts.items(), key=lambda kv: (-kv[1], kv[0]))]
                raise RuntimeError(
                    f"下载测速全部失败（检查 {len(candidates)} 个"
                    + (f"：{'、'.join(parts)}" if parts else "")
                    + "；请检查测速网址能否正常访问并返回 200）")
            # 延迟阶段已做多轮采样与波动过滤，下载测速本身是真实流量，
            # 这里只保留下载成功的候选。
            rows = [r for r in candidates if r["speed"] > 0]
        if self._stop.is_set():
            raise RuntimeError("已停止")

        if self._stop.is_set():
            raise RuntimeError("已停止")
        return rows


def speed_status_summary(candidates: list[dict]) -> str:
    """把下载测速候选汇总成简短状态文案（参照全部失败提示的统计口径，按数量汇总）。

    下载测速结束时无论整体成败，提示里都给出候选的总体情况，不逐 IP 列出：
    - 成功与失败并存：`成功 2 个、失败 1 个（HTTP 429 ×1）`；
    - 全部成功：`成功 3 个`。
    失败原因取 speed_note（缺失时兜底「速度过低」），按出现次数降序排列。
    """
    rows = [r for r in candidates or [] if r]
    if not rows:
        return ""
    ok = sum(1 for r in rows if float(r.get("speed") or 0) > 0)
    if ok == len(rows):
        return f"成功 {ok} 个"
    fail_counts: dict[str, int] = {}
    for r in rows:
        if float(r.get("speed") or 0) > 0:
            continue
        note = r.get("speed_note") or "速度过低"
        fail_counts[note] = fail_counts.get(note, 0) + 1
    parts = [f"{k} ×{v}"
             for k, v in sorted(fail_counts.items(), key=lambda kv: (-kv[1], kv[0]))]
    return f"成功 {ok} 个、失败 {len(rows) - ok} 个（{'、'.join(parts)}）"


def pick_ip_file() -> str:
    """弹系统「打开文件」对话框选 IP 段文件，取消返回空串。"""
    import ctypes
    from ctypes import wintypes

    class OPENFILENAMEW(ctypes.Structure):
        _fields_ = [
            ("lStructSize", wintypes.DWORD),
            ("hwndOwner", wintypes.HWND),
            ("hInstance", wintypes.HINSTANCE),
            ("lpstrFilter", wintypes.LPCWSTR),
            ("lpstrCustomFilter", wintypes.LPWSTR),
            ("nMaxCustFilter", wintypes.DWORD),
            ("nFilterIndex", wintypes.DWORD),
            ("lpstrFile", wintypes.LPWSTR),
            ("nMaxFile", wintypes.DWORD),
            ("lpstrFileTitle", wintypes.LPWSTR),
            ("nMaxFileTitle", wintypes.LPWSTR),
            ("lpstrInitialDir", wintypes.LPCWSTR),
            ("lpstrTitle", wintypes.LPCWSTR),
            ("Flags", wintypes.DWORD),
            ("nFileOffset", wintypes.WORD),
            ("nFileExtension", wintypes.WORD),
            ("lpstrDefExt", wintypes.LPCWSTR),
            ("lCustData", ctypes.c_void_p),
            ("lpfnHook", ctypes.c_void_p),
            ("lpTemplateName", ctypes.c_wchar_p),
        ]

    buf = ctypes.create_unicode_buffer(1024)
    ofn = OPENFILENAMEW()
    ofn.lStructSize = ctypes.sizeof(OPENFILENAMEW)
    ofn.hwndOwner = ctypes.windll.user32.GetForegroundWindow()
    ofn.lpstrFilter = "IP 段文件 (*.txt)\0*.txt\0所有文件 (*.*)\0*.*\0\0"
    ofn.lpstrFile = ctypes.cast(buf, wintypes.LPWSTR)
    ofn.nMaxFile = len(buf)
    ofn.lpstrTitle = "选择 CF IP 段文件（如 cfst 的 ip.txt）"
    ofn.Flags = 0x00001000 | 0x00000800 | 0x00000008
    ofn.lpstrDefExt = "txt"
    try:
        ok = ctypes.windll.comdlg32.GetOpenFileNameW(ctypes.byref(ofn))
    except (OSError, AttributeError):
        return ""
    return buf.value if ok else ""
