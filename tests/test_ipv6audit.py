import argparse
import socket
import struct

from ipv6audit import _core as core
from ipv6audit import _gpo as gpo
from ipv6audit import cli

MAC = bytes.fromhex("7adb760ac5d2")


def opt(code, data):
    return struct.pack(">HH", code, len(data)) + data


def enc(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"


def solicit(fqdn="ws01.corp.local", vendor=True, duid_type=1):
    duid = struct.pack(">HHI", 1, 1, 7) + MAC if duid_type == 1 else struct.pack(">HH", 3, 1) + MAC
    m = bytes([1]) + b"\x01\x02\x03" + opt(1, duid) + opt(39, b"\x00" + enc(fqdn))
    if vendor:
        m += opt(16, struct.pack(">IH", 311, 8) + b"MSFT 5.0")
    return m


def reply():
    return (bytes([7]) + b"\x01\x02\x03" + opt(2, struct.pack(">HH", 3, 1) + MAC)
            + opt(23, socket.inet_pton(socket.AF_INET6, "fd00::53") + socket.inet_pton(socket.AF_INET6, "fd00::54"))
            + opt(24, enc("corp.local") + enc("eu.corp.local")))


def ra(flags=0xC0, rdnss=True):
    m = struct.pack(">BBHBBHII", 134, 0, 0, 64, flags, 1800, 0, 0) + bytes([1, 1]) + MAC
    m += struct.pack(">BBBBIII", 3, 4, 64, 0xC0, 86400, 14400, 0) + socket.inet_pton(socket.AF_INET6, "fd77::")
    m += struct.pack(">BBHI", 5, 1, 0, 1500)
    if rdnss:
        m += struct.pack(">BBHI", 25, 3, 0, 600) + socket.inet_pton(socket.AF_INET6, "fd77::10")
    return m


def test_parse_solicit():
    m = cli.parse_dhcp6(solicit())
    assert m["type"] == "SOLICIT" and m["mac"] == "7a:db:76:0a:c5:d2" and m["fqdn"] == "ws01.corp.local"
    assert m["vendor"] == "Microsoft MSFT 5.0"
    assert cli.parse_dhcp6(solicit(duid_type=3))["mac"] == "7a:db:76:0a:c5:d2"
    assert cli.parse_dhcp6(b"\x01") is None


def test_parse_reply():
    m = cli.parse_dhcp6(reply())
    assert m["type"] == "REPLY" and m["dns"] == ["fd00::53", "fd00::54"] and m["domains"] == ["corp.local", "eu.corp.local"]
    assert m["server_mac"] == "7a:db:76:0a:c5:d2"


def test_parse_ra():
    r = cli.parse_ra(ra())
    assert r["managed"] and r["other"] and r["lifetime"] == 1800 and r["mtu"] == 1500 and r["preference"] == "medium"
    assert r["prefixes"] == [{"prefix": "fd77::/64", "autonomous": True, "on_link": True}]
    assert r["rdnss"] == ["fd77::10"] and r["mac"] == "7a:db:76:0a:c5:d2"
    assert cli.parse_ra(b"\x87" + b"\x00" * 20) is None


def test_probe_packets():
    ir = cli.parse_dhcp6(cli.information_request())
    assert ir["type"] == "INFORMATION-REQUEST" and len(cli.information_request()) > 20
    assert cli.information_request()[1:4] != cli.information_request()[1:4]
    assert cli.router_solicitation()[0] == 133


def client(fqdn, vendor="Microsoft MSFT 5.0", msgs=None):
    return {"mac": "aa:bb:cc:dd:ee:ff", "fqdn": fqdn, "vendor": vendor, "messages": msgs or {"SOLICIT": 3}, "iface": "eth0"}


def router(rdnss=()):
    return dict(cli.parse_ra(ra(rdnss=bool(rdnss))), count=1, iface="eth0")


def test_mitm6_no_server_is_high():
    res = {"clients": {"fe80::1": client("ws01.corp.local"), "fe80::2": client("", "")}, "routers": {}, "servers": {}}
    rows, findings = cli.analyze(res, active=True)
    assert [r["kind"] for r in rows] == ["dhcpv6-client", "dhcpv6-client"]
    f = findings[0]
    assert f.check == "ipv6-mitm6-exposure" and f.severity == "high" and "no DHCPv6 server" in f.title
    assert "(1 Windows)" in f.detail and len(f.evidence["clients"]) == 2


def test_mitm6_with_server_is_medium():
    res = {"clients": {"fe80::1": client("ws01")}, "routers": {}, "servers": {"fe80::9": {"mac": "", "dns": ["fd00::53"], "domains": [], "iface": ""}}}
    _, findings = cli.analyze(res, active=True)
    assert findings[0].severity == "medium" and findings[0].evidence["dhcpv6_servers"] == ["fe80::9"]


def test_passive_only_cannot_claim_no_server():
    _, findings = cli.analyze({"clients": {"fe80::1": client("ws01")}, "routers": {}, "servers": {}}, active=False)
    assert findings[0].severity == "medium" and "--no-probe" in findings[0].detail


def test_renew_only_clients_are_not_counted():
    _, findings = cli.analyze({"clients": {"fe80::1": client("ws01", msgs={"RENEW": 1})}, "routers": {}, "servers": {}}, active=True)
    assert findings == []


def test_routers():
    res = {"clients": {}, "routers": {"fe80::a": router(["fd77::10"]), "fe80::b": router()}, "servers": {}}
    rows, findings = cli.analyze(res, active=True)
    by = {f.check: f.severity for f in findings}
    assert by == {"ipv6-multiple-routers": "medium", "ipv6-ra-rdnss": "info"}
    assert rows[0]["detail"].startswith("flags MO")


def test_multiple_dhcpv6_servers():
    s = {"mac": "", "dns": [], "domains": [], "iface": ""}
    _, findings = cli.analyze({"clients": {}, "routers": {}, "servers": {"fe80::1": s, "fe80::2": s}}, active=True)
    assert [f.check for f in findings] == ["ipv6-multiple-dhcpv6-servers"]


def test_dns_names():
    assert cli.dns_names(enc("a.b") + enc("c")) == ["a.b", "c"] and cli.dns_names(b"") == []


# --- policy ---------------------------------------------------------------------------------------------------------------

XML = (b'<RegistrySettings><Registry name="x"><Properties action="U" hive="HKEY_LOCAL_MACHINE" '
       b'key="SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters" name="DisabledComponents" type="REG_DWORD" value="%s"/>'
       b'</Registry></RegistrySettings>')


def args(**kw):
    a = argparse.Namespace(user="alice", password="x", domain="", hashes=None, anonymous_sysvol=False, no_ldap=False, smb_port=445, timeout=1)
    a.__dict__.update(kw)
    return a


def run_policy(monkeypatch, pols, info=None):
    monkeypatch.setattr(cli.gpo, "read_policies", lambda h, a: pols)
    monkeypatch.setattr(cli.gpo, "ldap_info", lambda h, a: info or {})
    return cli.policy_check("10.0.0.10", args())


def test_policy_prefer_ipv4(monkeypatch):
    rows, findings = run_policy(monkeypatch, [gpo.Policy("{A}", prefs=gpo.parse_prefs_registry(XML % b"00000020"))])
    assert rows[0]["detail"] == "DisabledComponents=0x20" and findings == []


def test_policy_missing(monkeypatch):
    _, findings = run_policy(monkeypatch, [gpo.Policy("{A}")])
    assert [f.check for f in findings] == ["ipv6-not-restricted-by-gpo"]


def test_policy_unlinked(monkeypatch):
    info = {"{A}": {"name": "v6", "flags": 0, "links": []}}
    _, findings = run_policy(monkeypatch, [gpo.Policy("{A}", prefs=gpo.parse_prefs_registry(XML % b"000000FF"))], info)
    assert [f.check for f in findings] == ["ipv6-not-restricted-by-gpo"]


def test_policy_value_zero_does_not_protect(monkeypatch):
    _, findings = run_policy(monkeypatch, [gpo.Policy("{A}", prefs=gpo.parse_prefs_registry(XML % b"00000000"))])
    assert [f.check for f in findings] == ["ipv6-not-restricted-by-gpo"]


def test_listen_without_targets_is_allowed():
    a = cli.parser().parse_args(["--listen", "5"])
    assert a.no_targets_ok(a) and not a.no_targets_ok(cli.parser().parse_args([]))


def test_hostport_brackets_ipv6():
    assert core.hostport("fe80::1", 547) == "[fe80::1]:547" and core.hostport("10.0.0.1", 80) == "10.0.0.1:80"
    assert core.hostport("fe80::1", 0) == "fe80::1"
