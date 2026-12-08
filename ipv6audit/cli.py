"""IPv6Audit — the IPv6 that nobody manages: Windows clients sending DHCPv6 Solicits with no DHCPv6 server to answer them
(the mitm6 condition), router advertisements on the segment (several routers, managed / other flags, RDNSS), DHCPv6
servers, and whether Group Policy disables IPv6. Listens and asks (Router Solicitation, DHCPv6 Information-request);
never advertises, never answers."""
from __future__ import annotations

import argparse
import asyncio
import os
import select
import socket
import struct
import time

from . import __version__
from . import _core as core
from . import _gpo as gpo

ALL_DHCP, ALL_ROUTERS = "ff02::1:2", "ff02::2"
DHCP_TYPES = {1: "SOLICIT", 2: "ADVERTISE", 3: "REQUEST", 4: "CONFIRM", 5: "RENEW", 6: "REBIND", 7: "REPLY", 8: "RELEASE",
              9: "DECLINE", 11: "INFORMATION-REQUEST", 12: "RELAY-FORW", 13: "RELAY-REPL"}
CLIENT_MSGS = {1, 3, 4, 5, 6, 11}
ENTERPRISE = {311: "Microsoft", 4491: "CableLabs", 9: "Cisco", 2636: "Juniper", 1795: "Apple"}
TCPIP6 = "SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters"


# --- packet parsing -----------------------------------------------------------------------------------------------------

def dns_name(b: bytes) -> str:
    out, p = [], 0
    while p < len(b) and b[p]:
        out.append(b[p + 1:p + 1 + b[p]].decode("latin-1"))
        p += 1 + b[p]
    return ".".join(out)


def mac_from_duid(d: bytes) -> str:
    if len(d) >= 4:
        t, hw = struct.unpack(">HH", d[:4])
        mac = d[8:14] if t == 1 else (d[4:10] if t == 3 else b"")
        if hw == 1 and len(mac) == 6:
            return ":".join("%02x" % x for x in mac)
    return ""


def dhcp6_options(data: bytes) -> dict:
    out, p = {}, 0
    while p + 4 <= len(data):
        code, n = struct.unpack(">HH", data[p:p + 4])
        out.setdefault(code, []).append(data[p + 4:p + 4 + n])
        p += 4 + n
    return out


def parse_dhcp6(data: bytes) -> dict | None:
    if len(data) < 4:
        return None
    t = data[0]
    o = dhcp6_options(data[4:])
    out = {"type": DHCP_TYPES.get(t, str(t)), "code": t, "xid": data[1:4].hex(), "mac": "", "fqdn": "", "vendor": "", "dns": [], "domains": []}
    if 1 in o:
        out["mac"] = mac_from_duid(o[1][0])
    if 2 in o:
        out["server_duid"] = o[2][0].hex()
        out["server_mac"] = mac_from_duid(o[2][0])
    if 39 in o and len(o[39][0]) > 1:
        out["fqdn"] = dns_name(o[39][0][1:])
    if 16 in o and len(o[16][0]) >= 6:
        ent = struct.unpack(">I", o[16][0][:4])[0]
        n = struct.unpack(">H", o[16][0][4:6])[0]
        out["vendor"] = "%s %s" % (ENTERPRISE.get(ent, str(ent)), o[16][0][6:6 + n].decode("latin-1"))
    if 23 in o:
        out["dns"] = [socket.inet_ntop(socket.AF_INET6, o[23][0][i:i + 16]) for i in range(0, len(o[23][0]) - 15, 16)]
    if 24 in o:
        out["domains"] = dns_names(o[24][0])
    return out


def dns_names(b: bytes) -> list:
    """A sequence of uncompressed DNS names (DHCPv6 domain search list)."""
    out, p, cur = [], 0, []
    while p < len(b):
        n = b[p]
        if n == 0:
            if cur:
                out.append(".".join(cur))
            cur = []
            p += 1
            continue
        cur.append(b[p + 1:p + 1 + n].decode("latin-1"))
        p += 1 + n
    if cur:
        out.append(".".join(cur))
    return out


def parse_ra(data: bytes) -> dict | None:
    """ICMPv6 Router Advertisement (type 134) -> flags, lifetime, prefixes, RDNSS, source MAC."""
    if len(data) < 16 or data[0] != 134:
        return None
    hop, flags, lifetime = data[4], data[5], struct.unpack(">H", data[6:8])[0]
    out = {"managed": bool(flags & 0x80), "other": bool(flags & 0x40), "preference": {0: "medium", 1: "high", 3: "low", 2: "reserved"}[(flags >> 3) & 3],
           "lifetime": lifetime, "hop_limit": hop, "prefixes": [], "rdnss": [], "mac": "", "mtu": None}
    p = 16
    while p + 2 <= len(data):
        t, ln = data[p], data[p + 1] * 8
        if ln == 0:
            break
        body = data[p:p + ln]
        if t == 1 and ln >= 8:
            out["mac"] = ":".join("%02x" % x for x in body[2:8])
        elif t == 3 and ln >= 32:
            plen, pflags = body[2], body[3]
            out["prefixes"].append({"prefix": "%s/%d" % (socket.inet_ntop(socket.AF_INET6, body[16:32]), plen),
                                    "autonomous": bool(pflags & 0x40), "on_link": bool(pflags & 0x80)})
        elif t == 5 and ln >= 8:
            out["mtu"] = struct.unpack(">I", body[4:8])[0]
        elif t == 25 and ln >= 24:
            out["rdnss"] += [socket.inet_ntop(socket.AF_INET6, body[i:i + 16]) for i in range(8, ln - 15, 16)]
        p += ln
    return out


def information_request(xid: bytes | None = None) -> bytes:
    xid = xid or os.urandom(3)
    duid = struct.pack(">HH", 3, 1) + os.urandom(6)  # DUID-LL with a random MAC: nothing ties it to this machine
    oro = struct.pack(">HHHHH", 6, 6, 23, 24, 32)
    return bytes([11]) + xid + struct.pack(">HH", 1, len(duid)) + duid + oro + struct.pack(">HHH", 8, 2, 0)


def router_solicitation() -> bytes:
    return struct.pack(">BBHI", 133, 0, 0, 0)  # the kernel fills in the checksum on ICMPv6 raw sockets


# --- capture ------------------------------------------------------------------------------------------------------------

def interfaces(name: str = "") -> list:
    out = []
    for idx, n in socket.if_nameindex():
        if n == "lo" or n.startswith(("docker", "veth", "br-", "virbr")) and not name:
            continue
        if name and n != name:
            continue
        out.append((idx, n))
    return out


def own_addresses() -> set:
    out = set()
    try:
        with open("/proc/net/if_inet6") as f:
            for line in f:
                h = line.split()[0]
                out.add(socket.inet_ntop(socket.AF_INET6, bytes.fromhex(h)))
    except OSError:
        pass
    return out


def capture(seconds: float, ifaces: list, active: bool) -> dict:
    """Returns {"clients": {src: {...}}, "routers": {src: {...}}, "servers": {src: {...}}, "errors": [...]}."""
    res = {"clients": {}, "routers": {}, "servers": {}, "errors": []}
    socks = {}
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("::", 547))
        for idx, _ in ifaces:
            try:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, ALL_DHCP) + struct.pack("@I", idx))
            except OSError as e:
                core.debug("join %s on %d: %s" % (ALL_DHCP, idx, e))
        socks[s] = "dhcp-server-port"
    except OSError as e:
        res["errors"].append("DHCPv6 547: %s" % e)
    try:
        r = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
        socks[r] = "icmp"
    except OSError as e:
        res["errors"].append("ICMPv6 raw socket: %s" % e)
    c = None
    if active:
        try:
            c = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            c.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            c.bind(("::", 546))
            socks[c] = "dhcp-client-port"
        except OSError as e:
            res["errors"].append("DHCPv6 546: %s" % e)
            c = None
    mine = own_addresses()

    def send_probes():
        for idx, _ in ifaces:
            if c:
                try:
                    c.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, idx)
                    c.sendto(information_request(), (ALL_DHCP, 547, 0, idx))
                except OSError as e:
                    core.debug("information-request on %d: %s" % (idx, e))
            for rs, kind in socks.items():
                if kind == "icmp":
                    try:
                        rs.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
                        rs.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, idx)
                        rs.sendto(router_solicitation(), (ALL_ROUTERS, 0, 0, idx))
                    except OSError as e:
                        core.debug("router solicitation on %d: %s" % (idx, e))
    if active:
        send_probes()
    end = time.monotonic() + seconds
    next_probe = time.monotonic() + 10
    try:
        while socks and time.monotonic() < end:
            ready, _, _ = select.select(list(socks), [], [], min(1.0, max(0.0, end - time.monotonic())))
            for s in ready:
                try:
                    data, addr = s.recvfrom(9000)
                except OSError:
                    continue
                src = addr[0].split("%")[0]
                if src in mine:
                    continue
                iface = socket.if_indextoname(addr[3]) if len(addr) > 3 and addr[3] else ""
                kind = socks[s]
                if kind == "icmp":
                    ra = parse_ra(data)
                    if ra:
                        e = res["routers"].setdefault(src, dict(ra, count=0, iface=iface))
                        e["count"] += 1
                    continue
                m = parse_dhcp6(data)
                if not m:
                    continue
                if kind == "dhcp-server-port" and m["code"] in CLIENT_MSGS:
                    e = res["clients"].setdefault(src, {"mac": m["mac"], "fqdn": m["fqdn"], "vendor": m["vendor"], "messages": {}, "iface": iface})
                    e["messages"][m["type"]] = e["messages"].get(m["type"], 0) + 1
                    e["fqdn"] = e["fqdn"] or m["fqdn"]
                    e["vendor"] = e["vendor"] or m["vendor"]
                elif kind == "dhcp-client-port" and m["code"] in (2, 7):
                    res["servers"].setdefault(src, {"mac": m.get("server_mac", ""), "dns": m["dns"], "domains": m["domains"], "iface": iface})
            if active and time.monotonic() > next_probe:
                send_probes()
                next_probe = time.monotonic() + 30
    finally:
        for s in socks:
            s.close()
    return res


# --- findings -----------------------------------------------------------------------------------------------------------

def analyze(res: dict, active: bool) -> tuple[list, list]:
    rows, findings = [], []
    for src, e in sorted(res["clients"].items()):
        rows.append({"kind": "dhcpv6-client", "host": src, "mac": e["mac"], "name": e["fqdn"], "detail": e["vendor"],
                     "info": ", ".join("%s x%d" % kv for kv in e["messages"].items())})
    for src, e in sorted(res["routers"].items()):
        flags = "".join(c for c, on in (("M", e["managed"]), ("O", e["other"])) if on) or "-"
        rows.append({"kind": "router", "host": src, "mac": e["mac"], "name": ", ".join(p["prefix"] for p in e["prefixes"]),
                     "detail": "flags %s, lifetime %ds, pref %s" % (flags, e["lifetime"], e["preference"]),
                     "info": ("RDNSS " + ", ".join(e["rdnss"])) if e["rdnss"] else ""})
    for src, e in sorted(res["servers"].items()):
        rows.append({"kind": "dhcpv6-server", "host": src, "mac": e["mac"], "name": ", ".join(e["domains"]),
                     "detail": "DNS " + ", ".join(e["dns"]) if e["dns"] else "", "info": ""})
    solicitors = {s: e for s, e in res["clients"].items() if any(k in e["messages"] for k in ("SOLICIT", "INFORMATION-REQUEST",
                                                                                                 "REBIND", "CONFIRM"))}
    if solicitors:
        win = [s for s, e in solicitors.items() if "Microsoft" in e["vendor"]]
        names = [e["fqdn"] or s for s, e in solicitors.items()]
        no_server = active and not res["servers"]
        sev = "high" if no_server else "medium"
        findings.append(core.Finding(sorted(solicitors)[0], 547, "ipv6-mitm6-exposure",
                                     "%d host(s) ask for DHCPv6%s" % (len(solicitors), " and no DHCPv6 server answers" if no_server else ""),
                                     sev, "%d host(s) (%d Windows) send DHCPv6 requests: %s. %s Any machine on the segment can answer "
                                     "them, become their IPv6 DNS server and redirect lookups such as WPAD or internal names to itself "
                                     "(mitm6 + ntlmrelayx) — IPv6 is preferred over IPv4 by Windows."
                                     % (len(solicitors), len(win), ", ".join(names[:10]) + (", ..." if len(names) > 10 else ""),
                                        "No DHCPv6 server replied to an Information-request, so nobody competes with an attacker." if no_server
                                        else ("A DHCPv6 server exists, but an attacker can still answer faster." if res["servers"]
                                              else "Run without --no-probe to see whether a DHCPv6 server answers.")),
                                     {"clients": [{"address": s, "mac": e["mac"], "name": e["fqdn"], "vendor": e["vendor"]} for s, e in solicitors.items()][:200],
                                      "dhcpv6_servers": sorted(res["servers"])},
                                     "If IPv6 is not used, block inbound DHCPv6 (UDP 546) and router advertisements with the Windows "
                                     "firewall by GPO, or set DisabledComponents=0x20/0xFF; if it is used, deploy DHCPv6 Guard / RA Guard "
                                     "on the switches."))
    if len(res["routers"]) > 1:
        findings.append(core.Finding(sorted(res["routers"])[0], 0, "ipv6-multiple-routers", "%d IPv6 routers advertise on the segment"
                                     % len(res["routers"]), "medium",
                                     "Router advertisements from %s. More than one router is either intended redundancy or a rogue "
                                     "router; without RA Guard any host can send them." % ", ".join(sorted(res["routers"])),
                                     {"routers": sorted(res["routers"])}, "Confirm every router is intended; enable RA Guard."))
    for src, e in res["routers"].items():
        if e["rdnss"]:
            findings.append(core.Finding(src, 0, "ipv6-ra-rdnss", "Router %s hands out DNS servers in RAs" % src, "info",
                                         "RDNSS %s: clients that honour RDNSS take their DNS server from any router advertisement."
                                         % ", ".join(e["rdnss"]), {"rdnss": e["rdnss"]}, "Make sure the advertised DNS servers are intended."))
    if len(res["servers"]) > 1:
        findings.append(core.Finding(sorted(res["servers"])[0], 547, "ipv6-multiple-dhcpv6-servers", "%d DHCPv6 servers answer"
                                     % len(res["servers"]), "medium", "DHCPv6 replies from %s." % ", ".join(sorted(res["servers"])),
                                     {"servers": res["servers"]}, "Confirm every server is intended; enable DHCPv6 Guard."))
    return rows, findings


def policy_check(host: str, args):
    pols = gpo.read_policies(host, args)
    if pols is None:
        return None
    info = gpo.ldap_info(host, args) if not args.no_ldap else {}
    rows, protecting = [], []
    for p in pols:
        hits = [x for x in p.prefs if x.name.lower() == "disabledcomponents" and "tcpip6" in x.key.lower() and x.scope == "machine"
                and not x.disabled and x.action != "D"]
        if not hits:
            continue
        i = info.get(p.guid)
        applies = None if not i else bool(i["links"]) and not i["flags"] & 2
        name = (i or {}).get("name") or p.name or p.guid
        for x in hits:
            v = x.int_value()
            rows.append({"kind": "policy", "host": host, "mac": "", "name": name, "detail": "DisabledComponents=0x%X" % (v or 0),
                         "info": "linked" if applies else ("not linked" if applies is False else "")})
            if v is not None and (v & 0x20 or v & 0x01 or v == 0xFF) and applies is not False:
                protecting.append(name)
    f = []
    if not protecting:
        f.append(core.Finding(host, 445, "ipv6-not-restricted-by-gpo", "No linked GPO restricts IPv6 on clients", "low",
                              "No applied GPO Preferences item sets Tcpip6 DisabledComponents (prefer IPv4 / disable). Firewall "
                              "rules that block DHCPv6 and RAs are another valid mitigation this check cannot see.",
                              {"gpos_checked": len(pols)},
                              "Block inbound DHCPv6 / RA with Windows Firewall rules by GPO, or set DisabledComponents (0x20 prefer "
                              "IPv4, 0xFF disable)."))
    return rows, f


async def run(args) -> int:
    targets = core.build_targets(args, services=("smb", "microsoft-ds", "ldap"), ports=(445, 389))
    hosts = list(dict.fromkeys(t.host for t in targets))
    if not args.listen and not hosts:
        raise core.TargetError("give --listen SECONDS (segment capture) and / or DC targets with -u for the policy check")
    report = core.Report("ipv6audit", __version__, targets=len(hosts))
    tasks, kinds = [], []
    if args.listen:
        ifs = interfaces(args.iface)
        if not ifs:
            raise core.TargetError("no usable network interface%s" % (" named " + args.iface if args.iface else ""))
        core.info("ipv6audit: listening %ds on %s for DHCPv6 / router advertisements%s" % (
            args.listen, ", ".join(n for _, n in ifs), "" if args.no_probe else " (sending one RS and one Information-request)"), args.quiet)
        tasks.append(asyncio.to_thread(capture, args.listen, ifs, not args.no_probe))
        kinds.append("capture")
    if hosts and (args.user is not None or args.anonymous_sysvol):
        tasks.append(core.run_all(hosts, lambda h: policy_check(h, args), 4, 0, False, "policy"))
        kinds.append("policy")
    out = await asyncio.gather(*tasks)
    for kind, res in zip(kinds, out):
        if kind == "capture":
            for e in res["errors"]:
                core.warn("%s (run as root / administrator; stop a local DHCPv6 client or server using the port)" % e)
            rows, findings = analyze(res, not args.no_probe)
            report.results += rows
            report.findings += findings
        else:
            for r in [x for x in res if x][:1]:
                report.results += r[0]
                report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("kind", "KIND"), ("host", "ADDRESS"), ("mac", "MAC"), ("name", "NAME / PREFIX"), ("detail", "DETAIL"), ("info", "INFO")]


def parser():
    p = core.base_parser("ipv6audit", "IPv6 on the segment: DHCPv6 clients without a DHCPv6 server (mitm6), router advertisements, "
                         "DHCPv6 servers, and the IPv6 policy in GPO. Never advertises or answers.", __version__,
                         epilog="examples:\n  sudo ipv6audit --listen 120\n  sudo ipv6audit --listen 300 --iface eth0 -o v6.json\n"
                                "  ipv6audit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP")
    g = p.add_argument_group("options")
    g.add_argument("--listen", type=int, default=0, metavar="SECONDS", help="capture time (root needed: UDP 546 / 547 and raw ICMPv6)")
    g.add_argument("--iface", default="", help="interface name (default: all except lo / docker bridges)")
    g.add_argument("--no-probe", action="store_true", help="passive only: do not send a Router Solicitation and an Information-request")
    g.add_argument("--smb-port", type=int, default=445)
    a = p.add_argument_group("credentials (read the IPv6 policy from SYSVOL on targets that are DCs)")
    a.add_argument("-u", "--user")
    a.add_argument("-p", "--password")
    a.add_argument("-d", "--domain", default="")
    a.add_argument("-H", "--hashes", help="NT hash (LM:NT or NT)")
    a.add_argument("--no-ldap", action="store_true", help="do not look up GPO names and links over LDAP")
    a.add_argument("--ldaps", action="store_true", help=argparse.SUPPRESS)
    a.add_argument("--ldap-port", type=int, default=0, help=argparse.SUPPRESS)
    a.add_argument("--anonymous-sysvol", action="store_true", help="try SYSVOL without credentials")
    p.set_defaults(timeout=5.0, no_targets_ok=lambda a: bool(a.listen))
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
