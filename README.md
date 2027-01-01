# Socks Gateway

把本机 SOCKS5h 代理（默认 `127.0.0.1:18080`）接成 **Windows 系统级代理** 的桌面小工具。

Windows 的「系统代理」只认 HTTP 代理，不认 SOCKS；而 `socks=host:port` 这种写法大多数应用并不买账。
本程序在本机起一个 HTTP 代理网关（默认 `127.0.0.1:18081`），把流量按规则转交给上游 SOCKS5，
并把系统代理指向这个网关——于是 Edge / Chrome / Office / Electron 应用都能走 SOCKS5 出网，
且域名交给上游解析（socks5h），本地不做 DNS 查询，不会泄漏。

```
应用 ──HTTP代理──> 127.0.0.1:18081 (本程序) ──SOCKS5h──> 127.0.0.1:18080 (你的代理) ──> 互联网
```

界面本身跑在 `127.0.0.1` 的随机端口上（每次启动不同，带会话令牌），窗口用 WebView2 内嵌；
接口是普通 HTTP + JSON，`curl` 就能调试，不依赖浏览器扩展或任何在线服务。

## 快速开始

**方式一（推荐）**：双击 `dist\SocksGateway.exe`
**方式二**：双击 `启动 SocksGateway.bat`（需要 Python 3.10+ 与 `pip install pywebview`）

1. 确认上游 SOCKS5 已在 `127.0.0.1:18080` 监听；
2. 点右上角 **启动网关**；
3. 拨动 **接管系统代理**（或直接点「启动网关」时已按设置自动接管）；
4. 打开浏览器访问任意网站验证；在「概览 → 最近连接」能看到实时连接。

不需要管理员权限：只改当前用户的 WinINET 代理（`HKCU` 范围）。

## 用 IDE 打开（IntelliJ IDEA / PyCharm）

工程已经按 IDE 习惯整理好，直接 `File → Open` 选目录 `C:\Users\Lu\Desktop\SocksGateway` 即可：

| 已准备好 | 说明 |
| --- | --- |
| `.venv/` | 项目内虚拟环境，已装好 pywebview / pytest / ruff / pyinstaller，IDEA 会自动识别 |
| `.idea/` | 模块（`SocksGateway.iml`）、源码根、测试根、编码 UTF-8 |
| `.run/` | 5 个运行配置，右键即可 Run / Debug |
| `pyproject.toml` | 依赖声明、pytest 与 ruff 配置（IDEA 会直接用） |
| `conftest.py` | 把工程根加入 `sys.path`，测试与调试时 `from core import ...` 不会报红 |
| `tests/test_rules.py` | 纯单元测试（规则匹配 / gfwlist 解析 / PAC），毫秒级 |
| `tests/test_smoke.py` | 端到端冒烟：子进程跑 selftest，自带假 SOCKS5 与源站 |

运行配置：

- **Socks Gateway（桌面界面）** —— `app.py`，可直接断点调试；界面在 WebView2 里，逻辑都在 Python 侧
- **无界面模式（--headless）** —— 只跑网关 + 接管系统代理，适合脚本/计划任务
- **协议自检 selftest** —— 9 项协议级检查
- **真实链路 live_check** —— 走真实上游 `18080` 验证出网
- **界面服务（浏览器调试）** —— 只起 HTTP 服务，改完前端刷新浏览器即可，不必重启窗口

常用命令：

```bash
.venv/Scripts/python.exe -m pytest      # 全部测试（约 15 秒）
.venv/Scripts/ruff.exe check .          # 静态检查
```

> 单实例保护只对打包后的 exe 生效；IDE 里可以反复启动调试，不会互相顶掉。
>
> 若 IDEA 提示解释器无效，选 `Project Structure → SDK → Add → Existing → .venv\Scripts\python.exe` 即可；
> `.run` 里的配置已直接指向该路径，选好解释器就能直接跑。

## 界面说明

| 页面 | 作用 |
| --- | --- |
| 概览 | 运行状态、实时上下行速率、并发连接、连通性自检 |
| 最近连接 | 实时连接明细：时间、目标、路由（代理/直连）、状态、上下行、耗时 |
| 代理服务器 | 上游协议/地址/端口、认证、本地监听端口、不代理的地址列表；可指定 .bat 一键拉起上游服务，程序启动时也会自动执行一次 |
| 切换规则 | 按域名（域名 / 通配符 / 正则）决定「通过代理」还是「直接连接」 |
| 规则列表 | 订阅 AutoProxy / gfwlist 列表（`||domain` 走代理，`@@||domain` 直连），默认每天自动更新一次 |
| 优选节点 | 测出延迟最低、下载最快的 Cloudflare CDN IP：网段随机采样 → TCP 延迟测速 → 丢包率/延迟过滤 → 下载测速排名（参考 XIU2/CloudflareSpeedTest 的方法） |
| 系统代理 | 查看当前注册表代理项、接管/还原、WinHTTP、命令行环境变量、PAC 导出 |

默认已在「不代理的地址列表」里放好回环与内网网段（`127.*`、`10.*`、`172.16-31.*`、`192.168.*`、`*.local`），
内网 ERP / 数据库 / 打印机不会被绕进代理。

## 优选节点

「优选节点」页面按 [CloudflareSpeedTest](https://github.com/XIU2/CloudflareSpeedTest)（cfst）的思路，
在程序内完成两阶段测速：

1. **首轮采样 + 两阶段延迟测速**：从 Cloudflare 官方网段（或你指定的 ip.txt，每行一个 CIDR）做
   **按网段大小加权随机采样**（近似 cfst：大网段被选中的概率更高，`/31`、`/32` 全部保留），
   跳过网络/广播地址；延迟测速分两步：
   - **粗筛**：按「延迟测速并发数」（默认 10，与精测相同）对全部 IP 只连 1 次（单次超时随延迟上限
     在 1~3 秒间自适应），连不上或首连耗时超过 `延迟上限 × 1.5` 的直接淘汰，不再进入后续测试；
     粗筛数值不参与最终统计；
   - **精测**：通过粗筛的 IP 以同一并发数测满 N 次，先做一次不计分的预热连接
     （cfst 文档指出开机首次测速偏高），统计平均延迟、丢包率与延迟波动（最大-最小）；
     中途已确定不可能通过过滤的 IP 提前放弃——连续 2 次超时判不可达、已测样本之和已超过
     `延迟上限 × 次数`（剩余全 0ms 也必然超限）、极差已超过波动上限（极差只会越测越大）；
2. **过滤与排序**：按平均延迟上下限、延迟波动上限（多次测速的最大-最小差值）过滤，
   结果**优先按丢包率升序**，再按延迟、极差升序排序（丢包率不再作为淘汰门槛，但丢包更少的 IP 排在前面）；
3. **二次采样（按首轮表现的 /16 前缀加权，不避开 /24）**：
   - 按 `/16` 汇总首轮结果，对每个可达 IP 计算质量 `q = (1-丢包率) × max(0, 1 - 延迟/(2×延迟上限))`，
     前缀得分 `(Σq + 0.4) / (可达样本数 + 2)`（平滑掉只测到 1 个 IP 的偶然性）；
   - 取得分最高的前 6 个 `/16` 作为重点区域，按得分占比分配预算（单桶上限 40%、每桶至少 1 个）；
   - 在每个 `/16` 内随机取 IP（**不避开 `/24`**：首轮测过的 `/24` 照样可以再采，
     同一 `/24` 也可采多个 IP），只避开首轮已测 IP 本身与网段的网络/广播地址；
   - 二次采样总数 = 随机采样 IP 数量（默认 500），某 `/16` 可用地址不够时在全部允许网段随机补足；
     补测结果合并后重新按「丢包率优先」排序；
4. **可用性检查（并发，前移到确定下载候选之前）**：测速前会校验「可用性检查网址」已填写
   （未填直接提示并拒绝开始）；检查时先按延迟排序
   （丢包率优先）分批检查候选 IP：每批 `max(2×候选数, 20)` 个，逐个用「IP 直连 + Host/SNI」
   打开一次，打不开的直接淘汰；通过数够用即停，不够则继续往后补查（最多检查
   `max(4×候选数, 60)` 个），避免靠前的 IP 被批量拦截（如 Cloudflare 1034）时凑不够下载候选；
   全部打不开时提示里会给出 HTTP 状态统计；
5. **下载测速**：通过可用性检查的延迟前 N 个 IP（默认 20）直连做真实下载（TLS SNI 用测速地址的域名），
   **每个 IP 固定用 1 条连接**下载并统计吞吐；
   **反复请求直到用完时间预算**——不依赖 CF 大文件端点（`speed.cloudflare.com` 的
   大文件地址有风控会 403/429），任何 CF 站点（包括自己的小文件）都能测出持续吞吐；
   支持 3xx 跳转，4xx/5xx 与连续连接失败立即放弃；
   **下载测速结束时无论整体成败**，完成提示里都会简要汇总候选情况（成功/失败个数与
   失败原因计数，如 `下载测速：成功 18 个、失败 2 个（HTTP 429 ×1、连接失败 ×1）`）；
   全部候选都失败时，提示里会给出失败原因统计（如 `HTTP 429 ×20`、`连接失败 ×2`），
   便于直接判断是测速网址被限流还是网络不通；
   测速只统计响应体字节数、不缓存响应体，并从第一个响应体字节开始计时（排除握手与慢启动），
   避免把测速程序自身的开销算进 IP 速度里；
**最终结果只按下载速度降序排序**（同速再比丢包率、延迟、极差）；未开启下载测速时退化为按丢包率、
延迟、极差升序。下载速度稳定性（0.5 秒分段速率的平滑度）仍会统计并显示在下载速度的悬停提示里。
最佳 IP 与全部结果写入配置持久保存。
旧版配置里仍是旧默认值的项（随机 IP 数 500→1000→500、测速次数 4→5→20→10、下载时长 6→10→6 秒、
下载数量 10→20、延迟并发 100→50→20→10）会在启动时一次性升级，用户手动改过的值不受影响。
「速度下限」「丢包率上限」配置项已去掉：下载测速固定按「单个 IP 下载时长」跑满。
下载测速按 IP 串行执行（一次只测一个 IP），每个 IP 固定用 1 条连接下载。

### 快速测速

页面上的「快速测速」按钮用于跳过全量采样、基于上次结果快速复测一批 IP：

- **种子**：上次测速结果（完整测速重置 `seed_results`；快速测速与旧种子合并去重后保留，避免种子池越测越小）；
- **采样**（`sample_quick_ips`）：上次结果 IP 全部保留必测 + 每个种子同 `/24` 随机取 2 个邻居 + 剩余预算在种子所在 `/16`（按种子数量加权）随机取 IP，仍不足时在全部允许网段随机补足；**采样总数 = 随机采样 IP 数量的一半**（默认 500 → 250，至少保留全部种子），仅本轮内部去重（不排除历史已测 IP/`/24`）；
- **流程**：跳过首轮全量采样与二次采样，直接对快速采样结果做「粗筛 → 精测 → 延迟/波动过滤 → 可用性检查（配置了才做）→ 下载测速 → 排名」；
- **运行参数与普通测速一致**：延迟并发/次数、延迟与波动上限、可用性检查网址、下载测速网址、下载测速 IP 数量、单个 IP 下载时长、保留结果数量等全部沿用当前配置（快速测速不会修改已保存的配置）；
- 结果照常写入结果表、最佳 IP 与最近测速时间；没有上次结果时按钮禁用并提示先完成一次完整测速。

界面参数与 cfst 命令行参数的对应关系：

| 界面项 | cfst 参数 | 默认值 |
| --- | --- | --- |
| IP 段文件 | `-f ip.txt` | 内置 Cloudflare 官方网段 |
| 延迟测速端口 | （内置 443） | 443 |
| 随机采样 IP 数量 | `‑n`（近似） | 500 |
| 每个 IP 延迟测速次数 | `-t` | 10 |
| 平均延迟上限 / 下限 | `-tl` / `-tll` | 200 / 0 |
| 延迟波动上限 | （内置 100） | 100 |
| 延迟测速并发数 | （内置 200） | 10（粗筛与精测共用） |
| 下载测速网址 | `-url` | `https://speed.cloudflare.com/__down?bytes=50000000`（官方地址 ≥100MB 会被风控 403） |
| 可用性检查网址 | （无对应） | 必填（测速前校验），如 `http://www.ehadoop.bond` |
| 下载测速 IP 数量 | `-dn` | 20 |
| 单个 IP 下载时长（秒） | `-dt` | 6 |
| 保留结果数量 | （内置 10） | 10 |

测速为直连、不经过上游代理；如果挂在代理环境下测出的延迟异常低，先关掉代理再测。

### 设置本地 Hosts

参照 [cfst_hosts.bat](https://github.com/XIU2/CloudflareSpeedTest) 的做法，结果表里每条测速结果都有「设为 Hosts」：
把该行 IP 写入系统 hosts（`C:\Windows\System32\drivers\etc\hosts`），
绑定的**域名取自「可用性检查网址」的主机名**（例如填 `https://www.ehadoop.bond` 就绑定 `www.ehadoop.bond`）。
当前已生效的 IP 会标记为「已写入」，页面顶部同时显示当前 Hosts 绑定。

- 只替换目标域名的映射，同一域名的旧记录（含重复行、多别名行里的该域名）会被清理，其它 hosts 行原样保留；
- 写入前把原 hosts 备份到 `%APPDATA%\SocksGateway\hosts-backups\hosts_backup_*.bin`；
- 兼容 UTF-8 / UTF-8 BOM / UTF-16 LE/BE / ANSI 编码，统一写回 UTF-8 无 BOM + CRLF；
- 写完后校验并执行 `ipconfig /flushdns`；
- 修改 hosts 需要管理员权限：程序已是管理员就直接写入，否则弹出 UAC 提权子进程完成写入。

## 它到底改了什么

接管走 `InternetSetOption(INTERNET_OPTION_PER_CONNECTION_OPTION)`，由 Windows 一次性同步
三处状态（而不是只写注册表）：

```
ProxyEnable   = 1                                    # HKCU\...\Internet Settings
ProxyServer   = http=127.0.0.1:18081;https=127.0.0.1:18081
ProxyOverride = <不代理列表> + 你原有的例外项（合并保留）
AutoConfigURL = 清空（PAC 的优先级高于手动代理）
```

同时更新的还有 `Connections\DefaultConnectionSettings`（Internet 选项对话框的显示来源），
并向所有顶层窗口广播 `WM_SETTINGCHANGE`，让已打开的应用立即重读。

为什么不再直接写注册表：直写能改到实际生效值，但对话框仍显示旧配置，用户点一下「确定」
就会按旧值写回去；已经在跑的浏览器也不会重读，看起来像"设置没生效"或"自己掉了"。

- 接管前的原始配置（flags / 代理串 / 例外 / PAC）备份到配置文件里，点「还原 / 关闭」、点「停止网关」或在窗口关闭时（默认开启）都会精确还原；
- 例外项里的 IPv6 会自动规范成 `[::1]` 形式——WinINET 的 API 不接受裸 `::1`（注册表则照收）；
- 备份兼容旧版本的注册表格式，升级后仍能正确还原；
- 如果程序被强杀，系统代理会停留在网关地址上——重新打开程序并关闭系统代理即可，或手动把 `ProxyEnable` 置 0；
- 上述情况下再次接管不会把「网关地址」存成备份：已有备份就沿用，没有备份则按「直连」记录，不会出现关闭代理后仍卡在网关上的情况。

## 覆盖范围（重要）

| 程序类型 | 是否生效 |
| --- | --- |
| Edge / Chrome / Firefox（用系统代理时）、Office、Electron 应用、.NET `WebRequest` | ✅ 走网关 |
| 自己读 `HTTP_PROXY` 的 CLI（git/npm/pip…） | 打开「系统代理 → 写入用户环境变量」 |
| 走 WinHTTP 的系统服务 | 「设置 WinHTTP（管理员）」 |
| 直接建 TCP 连接的程序（部分游戏、P2P、QQ/微信主流量） | ❌ 系统代理管不到，需要 TUN 模式 |

程序只能接管「愿意读系统代理」的流量，这点和 Zero Omega 只能管浏览器是同一类边界，别指望它等于全局 VPN。

## 自检

```bash
# 1. 上游 SOCKS5 是否可用（socks5h）
python tests/live_check.py 18080 28091

# 2. 网关链路（HTTP / CONNECT / 规则 / 不代理列表 / 502 / 环路保护）
python tests/selftest.py

# 3. 手动验证
curl -x http://127.0.0.1:18081 https://www.gstatic.com/generate_204 -o NUL -w "%{http_code}\n"
```

界面里也有「检测上游 SOCKS5」「检测网关出网」两个按钮。

## 文件与路径

- 配置：`%APPDATA%\SocksGateway\config.json`
- 代理备份：`%APPDATA%\SocksGateway\proxy-backup.json`（接管前的原始代理配置，配置被删也能还原）
- 日志：`%APPDATA%\SocksGateway\app.log`（窗口模式无控制台，排障看这里）
- 导出：`socks-gateway.pac`、`enable-proxy.bat`

```
app.py                 入口：创建窗口 + 启动本地界面服务 + 后台事件循环
conftest.py            pytest 引导（把工程根加入 sys.path）
core/__init__.py       包元信息（版本号唯一来源）
core/socks5.py         asyncio SOCKS5 客户端（socks5h / 用户名密码）
core/gateway.py        HTTP 代理前端：CONNECT 隧道、HTTP 转发、路由判定、统计
core/rules.py          不代理列表、通配符/正则规则、gfwlist 解析
core/rulesync.py       规则列表自动更新：到期判定（纯函数，可单测）
core/cfip.py           优选节点测速：网段采样、TCP 延迟、下载测速（纯函数可单测）
core/hosts.py          本地 hosts 读写：域名提取、映射替换、备份、刷新 DNS（纯函数可单测）
core/launcher.py       执行用户指定的 .bat 启动上游代理服务
core/sysproxy.py       WinINET 代理接管与还原、WinHTTP、用户环境变量
core/pac.py            PAC 生成
core/webui.py          本地界面服务（静态文件 + 带令牌的 JSON API）
core/config.py         配置读写（%APPDATA%\SocksGateway\config.json）
ui/                    界面（HTML/CSS/JS，无外部依赖，支持 #overview 这类深链）
tests/                 单元测试 + 协议自检 + 真实链路验证
tools/                 开发辅助：图标生成、无窗口起服务、批量截图、诊断
```

开发时可以直接用浏览器调界面（不弹窗口）：

```bash
python tools/serve.py     # 打印带令牌的 http://127.0.0.1:xxxxx/?t=...
```

## 重新打包

```bash
.venv/Scripts/python.exe -m PyInstaller --noconfirm --onefile --windowed --name SocksGateway ^
  --icon assets/icon.ico --collect-all webview --add-data "ui;ui" app.py
```

`--collect-all webview` 建议保留：pywebview 在部分 WebView2 版本上缺少运行时文件会导致内嵌窗口起不来。

无界面运行（做计划任务/脚本时有用）：

```bash
SocksGateway.exe --headless
```

## 版本管理

仓库已初始化（`main` 分支，首个提交打 `v1.0.0` 标签），换行统一为仓库内 LF、`.bat` 检出 CRLF。

```bash
git status                  # 看改动
git log --oneline --graph   # 看历史
git diff                    # 看具体差异
git tag -a v1.1.0 -m "说明" # 打版本
```

已忽略：`.venv/`、`dist/`、`build/`、缓存、`.idea/workspace.xml`、`.workbuddy/`。
`dist/SocksGateway.exe` 是构建产物默认不入库；若确实想把 exe 放进历史，用 `git add -f dist/SocksGateway.exe`。

接远端：

```bash
git remote add origin <仓库地址>
git push -u origin main --tags
```
