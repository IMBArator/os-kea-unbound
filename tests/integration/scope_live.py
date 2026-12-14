#!/usr/local/bin/python3
# On-box test of the registration scope in the running listener (scenario L).
#
# Configure the scope first: untick "Register DHCPv6 leases" and/or select subnets
# under "Register subnets", then apply. With the default scope there is nothing to
# test. The other live suites need the default scope instead: their test addresses
# lie in no Kea subnet, so a subnet selection drops them.
import ipaddress
import json
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

import dns.query
import dns.tsig
import dns.tsigkeyring
import dns.update

UCONF = "/var/unbound/unbound.conf"
INCLUDE = "/usr/local/etc/unbound.opnsense.d/keaunbound.conf"
KEA4 = "/usr/local/etc/kea/kea-dhcp4.conf"

g = ET.parse("/conf/config.xml").getroot().find("./OPNsense/KeaUnbound/general")
KNAME = (g.findtext("tsig_key_name") or "keaunbound") + "."
KR = dns.tsigkeyring.from_text({KNAME: g.findtext("tsig_key_secret")})
PORT = int(g.findtext("listener_port") or 53535)
selected = {u.strip().lower() for u in (g.findtext("register_subnets") or "").split(",") if u.strip()}
v6_off = (g.findtext("register_v6") or "1").strip() != "1"

P = F = 0


def check(n, c):
    global P, F
    print(("PASS " if c else "FAIL ") + n)
    P, F = (P + 1, F) if c else (P, F + 1)


def in_file(s):
    try:
        return s in open(INCLUDE).read()
    except OSError:
        return False


def send(build):
    u = dns.update.Update("internal.", keyring=KR, keyname=KNAME,
                          keyalgorithm=dns.tsig.HMAC_SHA256)
    build(u)
    try:
        dns.query.udp(u, "127.0.0.1", port=PORT, timeout=5)
    except Exception:
        pass
    time.sleep(0.4)


def uuid_of(sn):
    return (((sn.get("user-context") or {}).get("opnsense") or {}).get("uuid") or "").lower()


if not v6_off and not selected:
    print("SKIP L (default registration scope: configure one first)")
    sys.exit(0)

if v6_off:
    send(lambda u: u.add("scope-v6.internal.", 1800, "AAAA", "2001:db8::77"))
    check("L DHCPv6 off: AAAA add dropped", not in_file("scope-v6.internal."))
    send(lambda u: u.add("scope-v4.internal.", 1800, "A", "10.10.10.77"))
    if not selected:   # with a selection, 10.10.10.77 lies in no selected subnet
        check("L DHCPv6 off: A add still applied", in_file("scope-v4.internal."))
    send(lambda u: u.delete("scope-v4.internal.", "A", "10.10.10.77"))

if selected:
    root4 = json.load(open(KEA4))["Dhcp4"]
    subnets4 = list(root4.get("subnet4") or [])
    for net in root4.get("shared-networks") or []:
        subnets4 += list(net.get("subnet4") or [])
    picks = (("unselected", next((sn for sn in subnets4 if uuid_of(sn) not in selected), None), False),
             ("selected", next((sn for sn in subnets4 if uuid_of(sn) in selected), None), True))
    for tag, sn, wanted in picks:
        if sn is None:
            print("SKIP L %s DHCPv4 subnet (none)" % tag)
            continue
        ip = str(ipaddress.ip_network(sn["subnet"], strict=False).network_address + 200)
        name = "scope-%s.internal." % tag
        send(lambda u, n=name, a=ip: u.add(n, 1800, "A", a))
        check("L %s subnet: A add for %s %s" % (tag, ip, "applied" if wanted else "dropped"),
              in_file(name) == wanted)
        send(lambda u, n=name, a=ip: u.delete(n, "A", a))
        subprocess.run(["unbound-control", "-c", UCONF, "local_data_remove", name],
                       capture_output=True)

print("RESULT pass=%d fail=%d" % (P, F))
