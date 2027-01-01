"""本地 hosts 文件读写：把优选 IP 绑定到域名（参考 cfst_hosts.bat / update_hosts_elevated.ps1）

- 域名取自「可用性检查网址」的 hostname（如 https://www.example.com → www.example.com）；
- 写入前按原样备份 hosts（默认 %APPDATA%\\SocksGateway\\hosts-backups\\hosts_backup_*.bin）；
- 只替换目标域名的映射：同一域名的旧记录会被清理，其它行原样保留，
  不会像「全局替换旧 IP」那样误伤共用同一 IP 的其它域名；
- 兼容 UTF-8 / UTF-8 BOM / UTF-16 LE/BE / ANSI(GBK) 编码，统一写回 UTF-8 无 BOM + CRLF；
- 写完后校验并执行 ipconfig /flushdns。

纯函数（域名提取、hosts 文本解析/替换、编码解码）可单测；
真正落盘需要管理员权限，提权由调用方（app.py）负责。
"""
from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import time
import urllib.parse

# hosts 为空时使用的默认文件头（与 Windows 自带 hosts 一致）
HOSTS_HEADER = [
    "# Copyright (c) 1993-2009 Microsoft Corp.",
    "#",
    "# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.",
    "#",
    "# localhost name resolution is handled within DNS itself.",
    "#\t127.0.0.1       localhost",
    "#\t::1             localhost",
]

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def hosts_path() -> str:
    """Windows hosts 文件完整路径。"""
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    return os.path.join(root, "System32", "drivers", "etc", "hosts")


def domain_from_url(url: str) -> str:
    """从网址提取可写入 hosts 的域名（小写、IDNA ASCII）；无效或 IP 字面量返回空串。"""
    s = str(url or "").strip()
    if not s:
        return ""
    if "://" not in s:
        s = "http://" + s
    try:
        host = (urllib.parse.urlsplit(s).hostname or "").strip().rstrip(".").lower()
    except ValueError:
        return ""
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return ""               # IP 字面量不是域名，不能拿来写 hosts 绑定
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return ""
    if len(host) > 253:
        return ""
    labels = host.split(".")
    if len(labels) < 2 or any(not _LABEL_RE.match(x) for x in labels):
        return ""
    return host


def normalize_ip(ip: str) -> str:
    """校验并规范化 IPv4 地址（优选结果都是 IPv4）；非法时抛 ValueError。"""
    return str(ipaddress.IPv4Address(str(ip or "").strip()))


def decode_hosts(data: bytes) -> str:
    """按 BOM / 编码试探把 hosts 原始字节解码成文本；全 0 字节视为空文件。"""
    if not data or not any(data):
        return ""
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le", "replace")
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", "replace")
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("gb18030", "replace")


def _is_ip(token: str) -> bool:
    try:
        ipaddress.ip_address(token)
        return True
    except ValueError:
        return False


def current_ip(domain: str, hosts_file: str | None = None) -> str:
    """读取 hosts 中该域名当前生效的 IPv4 映射；没有/读不到返回空串。"""
    domain = str(domain or "").strip().lower()
    if not domain:
        return ""
    path = hosts_file or hosts_path()
    try:
        with open(path, "rb") as f:
            text = decode_hosts(f.read())
    except OSError:
        return ""
    for line in text.splitlines():
        code = line.split("#", 1)[0]
        tokens = code.split()
        if len(tokens) < 2 or not _is_ip(tokens[0]):
            continue
        if any(t.lower() == domain for t in tokens[1:]):
            try:
                return normalize_ip(tokens[0])
            except ValueError:
                continue
    return ""


def apply_hosts_text(text: str, domain: str, ip: str) -> str:
    """返回把 domain 指向 ip 后的 hosts 文本。

    - 清理该域名已有的全部生效映射（重复行、旧 IP、多别名行里的该域名）；
    - 多别名行只摘掉目标域名，其余别名与行内注释保留；
    - 其它行（含注释行、空行）原样保留，末尾空行收敛后追加新映射。
    """
    domain = str(domain or "").strip().lower()
    ip = normalize_ip(ip)
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n") if text else []
    kept: list[str] = []
    for line in lines:
        code, sep, comment = line.partition("#")
        tokens = code.split()
        if len(tokens) >= 2 and _is_ip(tokens[0]):
            rest = tokens[1:]
            aliases = [t for t in rest if t.lower() != domain]
            if len(aliases) != len(rest):
                # 命中目标域名：若还有别的别名就保留该行（保留原 IP 与注释），否则整行丢弃
                if aliases:
                    tail = (" " + sep + comment) if sep else ""
                    kept.append(f"{tokens[0]}\t{' '.join(aliases)}{tail}")
                continue
        kept.append(line)
    while kept and not kept[-1].strip():
        kept.pop()
    if not kept:
        kept = list(HOSTS_HEADER)
    kept.append("")
    kept.append(f"{ip}\t{domain}")
    return "\r\n".join(kept) + "\r\n"


def flush_dns() -> bool:
    """刷新 Windows DNS 解析缓存；失败不抛异常，只返回是否成功。"""
    try:
        proc = subprocess.run(
            ["ipconfig", "/flushdns"], capture_output=True, timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def apply_hosts(ip: str, domain: str, hosts_file: str | None = None,
                backup_dir: str | None = None, flush: bool = True) -> dict:
    """把 domain 指向 ip 写入 hosts：先备份，再写入、校验、刷新 DNS。

    没有管理员权限时写入会抛 PermissionError；返回 {ip, domain, path, backup, flushed}。
    """
    ip_n = normalize_ip(ip)
    domain_n = str(domain or "").strip().lower()
    if not domain_n or domain_from_url("http://" + domain_n) != domain_n:
        raise ValueError(f"域名不合法：{domain!r}")
    path = hosts_file or hosts_path()
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except FileNotFoundError:
        raw = b""

    text = decode_hosts(raw)
    new_text = apply_hosts_text(text, domain_n, ip_n)

    backup = ""
    if backup_dir and raw:
        try:
            os.makedirs(backup_dir, exist_ok=True)
            stamp = time.strftime("%Y%m%d_%H%M%S")
            backup = os.path.join(backup_dir, f"hosts_backup_{stamp}.bin")
            if os.path.exists(backup):
                backup = os.path.join(backup_dir, f"hosts_backup_{stamp}_{int(time.time() * 1000) % 1000:03d}.bin")
            with open(backup, "wb") as f:
                f.write(raw)
        except OSError:
            backup = ""

    try:
        with open(path, "wb") as f:
            f.write(new_text.encode("utf-8"))
    except PermissionError as e:
        raise PermissionError("没有权限写入 hosts 文件（需要管理员身份运行）") from e

    if current_ip(domain_n, path) != ip_n:
        raise OSError("hosts 写入后校验失败，请检查文件是否被其它程序占用")

    flushed = flush_dns() if flush else False
    return {"ip": ip_n, "domain": domain_n, "path": path,
            "backup": backup, "flushed": flushed}
