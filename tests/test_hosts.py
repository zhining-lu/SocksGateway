"""core/hosts.py 单元测试：域名提取、hosts 文本替换、编码解码与落盘备份。"""
import os

import pytest

from core import hosts


# ---------------- 域名提取 ----------------

def test_domain_from_url_variants():
    assert hosts.domain_from_url("https://www.ehadoop.bond/path?x=1") == "www.ehadoop.bond"
    assert hosts.domain_from_url("http://Example.COM:8080/a") == "example.com"
    assert hosts.domain_from_url("www.ehadoop.bond") == "www.ehadoop.bond"
    assert hosts.domain_from_url("  https://www.ehadoop.bond.  ") == "www.ehadoop.bond"


def test_domain_from_url_rejects_invalid():
    assert hosts.domain_from_url("") == ""
    assert hosts.domain_from_url("   ") == ""
    assert hosts.domain_from_url("https://1.2.3.4/path") == ""      # IP 字面量不是域名
    assert hosts.domain_from_url("localhost") == ""                 # 单标签主机名
    assert hosts.domain_from_url("https://") == ""
    assert hosts.domain_from_url("http://-bad.example.com") == ""
    assert hosts.domain_from_url("http://bad-.example.com") == ""
    assert hosts.domain_from_url("http://a..b.com") == ""


def test_normalize_ip():
    assert hosts.normalize_ip(" 104.18.37.139 ") == "104.18.37.139"
    for bad in ("", "not-an-ip", "1.2.3", "999.1.1.1", "::1"):
        with pytest.raises(ValueError):
            hosts.normalize_ip(bad)


# ---------------- 编码解码 ----------------

def test_decode_hosts_encodings():
    text = "127.0.0.1 localhost\r\n# 注释\r\n"
    assert hosts.decode_hosts(text.encode("utf-8")) == text
    assert hosts.decode_hosts(b"\xef\xbb\xbf" + text.encode("utf-8")) == text
    assert hosts.decode_hosts(b"\xff\xfe" + text.encode("utf-16-le")) == text
    assert hosts.decode_hosts(b"\xfe\xff" + text.encode("utf-16-be")) == text
    assert hosts.decode_hosts(text.encode("gbk")) == text
    assert hosts.decode_hosts(b"") == ""
    assert hosts.decode_hosts(b"\x00" * 32) == ""      # 全 0 文件按空处理


# ---------------- hosts 文本替换 ----------------

def test_apply_hosts_text_replaces_existing_mapping():
    old = "127.0.0.1\tlocalhost\r\n104.16.1.1\twww.ehadoop.bond\r\n"
    out = hosts.apply_hosts_text(old, "www.ehadoop.bond", "104.18.37.139")
    assert "104.18.37.139\twww.ehadoop.bond\r\n" in out
    assert "104.16.1.1" not in out
    assert "127.0.0.1\tlocalhost" in out


def test_apply_hosts_text_dedupes_and_ignores_case_and_comments():
    old = (
        "# 1.1.1.1 www.ehadoop.bond\r\n"          # 注释行不动
        "104.16.1.1 WWW.EHADOOP.BOND\r\n"
        "104.16.2.2 www.ehadoop.bond # old\r\n"
        "104.16.3.3 other.example.com\r\n"
    )
    out = hosts.apply_hosts_text(old, "www.ehadoop.bond", "104.18.37.139")
    active = [ln for ln in out.splitlines() if ln and not ln.startswith("#")]
    assert active == ["104.16.3.3 other.example.com", "104.18.37.139\twww.ehadoop.bond"]
    assert "# 1.1.1.1 www.ehadoop.bond" in out


def test_apply_hosts_text_keeps_other_aliases_on_same_line():
    old = "104.16.1.1\twww.ehadoop.bond alias.example.com # note\r\n"
    out = hosts.apply_hosts_text(old, "www.ehadoop.bond", "104.18.37.139")
    assert "104.16.1.1\talias.example.com # note" in out
    assert "104.18.37.139\twww.ehadoop.bond" in out
    assert "www.ehadoop.bond alias" not in out


def test_apply_hosts_text_appends_to_empty_with_header():
    out = hosts.apply_hosts_text("", "www.ehadoop.bond", "104.18.37.139")
    assert out.startswith("# Copyright (c) 1993-2009 Microsoft Corp.")
    assert out.endswith("\r\n104.18.37.139\twww.ehadoop.bond\r\n")
    assert "127.0.0.1       localhost" in out


def test_current_ip_parsing(tmp_path):
    p = tmp_path / "hosts"
    p.write_text(
        "# 104.1.1.1 www.ehadoop.bond\n"
        "104.16.1.1\tother.example.com www.ehadoop.bond\n"
        "104.18.37.139\twww.ehadoop.bond\n",
        encoding="utf-8",
    )
    assert hosts.current_ip("WWW.EHADOOP.BOND", str(p)) == "104.16.1.1"
    assert hosts.current_ip("missing.example.com", str(p)) == ""
    assert hosts.current_ip("", str(p)) == ""
    assert hosts.current_ip("www.ehadoop.bond", str(tmp_path / "nope")) == ""


# ---------------- 落盘 + 备份 ----------------

def test_apply_hosts_writes_backup_and_verifies(tmp_path):
    hosts_file = tmp_path / "hosts"
    hosts_file.write_bytes(b"127.0.0.1\tlocalhost\r\n104.16.1.1\twww.ehadoop.bond\r\n")
    backup_dir = tmp_path / "backups"

    res = hosts.apply_hosts("104.18.37.139", "www.ehadoop.bond",
                            hosts_file=str(hosts_file), backup_dir=str(backup_dir), flush=False)

    assert res["ip"] == "104.18.37.139"
    assert res["domain"] == "www.ehadoop.bond"
    assert res["flushed"] is False
    assert hosts.current_ip("www.ehadoop.bond", str(hosts_file)) == "104.18.37.139"
    assert "127.0.0.1\tlocalhost" in hosts_file.read_text(encoding="utf-8")
    assert os.path.exists(res["backup"])
    with open(res["backup"], "rb") as f:
        assert f.read() == b"127.0.0.1\tlocalhost\r\n104.16.1.1\twww.ehadoop.bond\r\n"


def test_apply_hosts_rejects_bad_domain_or_ip(tmp_path):
    hosts_file = tmp_path / "hosts"
    with pytest.raises(ValueError):
        hosts.apply_hosts("104.18.37.139", "not a domain",
                          hosts_file=str(hosts_file), flush=False)
    with pytest.raises(ValueError):
        hosts.apply_hosts("999.1.1.1", "www.ehadoop.bond",
                          hosts_file=str(hosts_file), flush=False)
