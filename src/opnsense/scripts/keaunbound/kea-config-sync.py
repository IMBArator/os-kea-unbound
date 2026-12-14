#!/usr/local/bin/python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 James (JameZUK)
"""
Phase 4 injector — runs as a `kea_sync` and a `kea_generate_dhcpv6` hook.

`pluginctl -c kea_sync` runs every plugin's kea_sync function in .inc filename
order. Kea's own `kea_configure_do` (kea.inc, sorts first) regenerates the daemon
configs from the model; this script (keaunbound.inc, sorts after) then injects the
DDNS settings that OPNsense's GUI cannot express globally — so Kea uses its native
DDNS pointed at our loopback listener, with no per-subnet config and no patching of
Kea's PHP/templates.

`pluginctl -c kea_generate_dhcpv6` works the same way for kea-dhcp6.conf alone. Kea's
kea_prefix_renew.py fires it on every IPv6 renewal of the WAN and then reloads Kea
DHCPv6, so the injection must land on that file too, or DHCPv6 DDNS stops after
every prefix change. The other files are unchanged then, and the patch functions
leave a file alone when nothing differs.

Safety (Phase 4.5):
  * Atomic: every file is written via os.replace (never a partial file).
  * Non-destructive: existing user-configured DDNS domains and TSIG keys in
    kea-dhcp-ddns.conf are PRESERVED — we add our catch-all alongside them (Kea
    picks the longest-suffix match, so a user's specific zone still goes to their
    server; everything else goes to our listener). We only strip a per-subnet
    "ddns-send-updates": false (Kea's "no DDNS" default) so subnets inherit our
    global true — never an explicit user value.
  * Alerted: every change is written to the plugin log.
  * Self-cleaning: a disabled plugin is a no-op, so the next Kea regeneration
    leaves a pristine config.
"""

import json
import os
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import scope as scopemod  # noqa: E402
from lib import suffix as suffixmod  # noqa: E402

CONFIG = "/conf/config.xml"
KEA4 = "/usr/local/etc/kea/kea-dhcp4.conf"
KEA6 = "/usr/local/etc/kea/kea-dhcp6.conf"
D2 = "/usr/local/etc/kea/kea-dhcp-ddns.conf"
LOG = "/var/log/keaunbound/keaunbound.log"

CATCHALL_FWD = "."
CATCHALL_REV = ("in-addr.arpa.", "ip6.arpa.")

# Only the algorithms the GUI offers and the listener verifies (lib/tsig.py). Keep
# this in lock-step with tsig._ALGO_MAP: if D2 were told to sign with an algorithm
# the listener doesn't accept, the listener's algorithm-pin would drop every NCR.
# Anything else falls back to HMAC-SHA256 (matching the listener's default).
KEA_ALGO = {
    "hmac-sha1": "HMAC-SHA1",
    "hmac-sha256": "HMAC-SHA256",
    "hmac-sha512": "HMAC-SHA512",
}


def log(msg):
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with open(LOG, "a") as f:
            f.write("%s [INFO] config-sync: %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    except Exception:
        pass


def _text(node, path, default=""):
    if node is None:
        return default
    el = node.find(path)
    return el.text.strip() if (el is not None and el.text) else default


def load_settings():
    """Return settings dict if the plugin is enabled, else None."""
    try:
        root = ET.parse(CONFIG).getroot()
    except Exception:
        return None
    gen = root.find("./OPNsense/KeaUnbound/general")
    if gen is None or _text(gen, "enabled") != "1":
        return None
    suffix = _text(gen, "qualifying_suffix") or _text(root.find("./system"), "domain", "")
    tsig_secret = _text(gen, "tsig_key_secret")
    return {
        "port": int(_text(gen, "listener_port", "53535") or 53535),
        "suffix": suffix,
        "update_on_renew": _text(gen, "update_on_renew", "1") == "1",
        "tsig": _text(gen, "tsig_enabled", "1") == "1" and bool(tsig_secret),
        "tsig_name": (_text(gen, "tsig_key_name", "keaunbound") or "keaunbound"),
        "tsig_secret": tsig_secret,
        "tsig_algo": KEA_ALGO.get(_text(gen, "tsig_algorithm", "hmac-sha256"), "HMAC-SHA256"),
        "scope": scopemod.Scope.from_general(gen),
    }


def _write_atomic(path, data):
    d = os.path.dirname(path) or "."
    # preserve the Kea config's existing mode/owner expectations (mkstemp is 0600,
    # which would make the regenerated config unreadable to non-root Kea tooling).
    try:
        st = os.stat(path)
        mode = st.st_mode & 0o777
    except OSError:
        st, mode = None, 0o644
    fd, tmp = tempfile.mkstemp(dir=d)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())  # contents on disk before the rename
        os.chmod(tmp, mode)
        if st is not None and os.geteuid() == 0:
            try:
                os.chown(tmp, st.st_uid, st.st_gid)
            except OSError:
                pass
        os.replace(tmp, path)
        try:                       # durable rename (no 0-byte config after a crash)
            dfd = os.open(d, os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def _load_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return None


def _d2_listen(path):
    """D2's loopback listen address (where kea-dhcp4/6 send NCRs). Defaults to
    Kea's 127.0.0.1:53001 when the field is absent — matches OPNsense's D2."""
    d2 = (_load_json(path) or {}).get("DhcpDdns") or {}
    ip = d2.get("ip-address") or "127.0.0.1"
    try:
        port = int(d2.get("port") or 53001)
    except (TypeError, ValueError):
        port = 53001
    return ip, port


def _save_if_changed(path, cfg, node, before):
    if json.dumps(node, sort_keys=True) == before:
        return False
    _write_atomic(path, json.dumps(cfg, indent=2))
    return True


def patch_dhcp(path, root_key, s):
    cfg = _load_json(path)
    if not isinstance(cfg, dict) or not isinstance(cfg.get(root_key), dict):
        return False
    node = cfg[root_key]
    before = json.dumps(node, sort_keys=True)
    scope = s.get("scope") or scopemod.Scope()
    if not scope.wants_family("4" if root_key == "Dhcp4" else "6"):
        # Registration of this family is off ("Register DHCPv6 leases" unticked).
        # Kea must send no DNS updates for it: a global false is inherited by every
        # subnet that carries no value of its own (OPNsense's per-subnet false stays
        # as generated), while a subnet the user pointed at their own DNS server in
        # OPNsense keeps its explicit true. Nothing else is injected.
        node["ddns-send-updates"] = False
        return _save_if_changed(path, cfg, node, before)
    node["ddns-send-updates"] = True
    if s["suffix"]:
        node["ddns-qualifying-suffix"] = s["suffix"]
    node["ddns-replace-client-name"] = "when-not-present"
    node["ddns-generated-prefix"] = "host"
    # Master DDNS switch. Without dhcp-ddns.enable-updates the server never sends
    # NCRs to D2 at all, regardless of ddns-send-updates (Kea logs "DDNS:
    # disabled"). Point it at D2's loopback listen address. ddns-update-on-renew
    # re-asserts records on every lease commit (not just first allocation), for
    # parity with a commit-hook approach and resilience if a record is ever lost.
    # Merge (don't clobber) — preserve any extra keys a user set on an existing
    # dhcp-ddns block (e.g. max-queue-size, sender-ip), only forcing the connection
    # params we require so NCRs reach our listener.
    ddns_block = dict(node.get("dhcp-ddns") or {})
    required = {
        "enable-updates": True,
        "server-ip": s.get("d2_ip", "127.0.0.1"),
        "server-port": s.get("d2_port", 53001),
        "ncr-protocol": "UDP",
        "ncr-format": "JSON",
    }
    if any(k not in required for k in ddns_block):
        log("preserving extra keys on the existing dhcp-ddns block")
    ddns_block.update(required)
    node["dhcp-ddns"] = ddns_block
    node["ddns-update-on-renew"] = bool(s.get("update_on_renew", True))
    # OPNsense emits a per-subnet "ddns-send-updates": false (no per-subnet DDNS
    # server is set), which would OVERRIDE our global true via Kea's subnet>global
    # inheritance. Strip ONLY that false default (never an explicit user true) so
    # those subnets inherit the global value. A subnet not selected under "Register
    # subnets" gets false instead: set, not only kept, so a file an earlier run
    # patched is corrected too. An explicit true is the user's own DNS server for
    # that subnet and stays either way.
    subnet_key = "subnet4" if root_key == "Dhcp4" else "subnet6"
    global_suffix = s.get("suffix") or ""
    for container in [node] + list(node.get("shared-networks", []) or []):
        for sn in (container.get(subnet_key, []) or []):
            if scope.wants_uuid(scopemod.subnet_uuid(sn)):
                if sn.get("ddns-send-updates") is False:
                    sn.pop("ddns-send-updates", None)
            elif sn.get("ddns-send-updates") is not True:
                sn["ddns-send-updates"] = False
            # Per-subnet qualifying suffix (issue #17): give the subnet its own
            # ddns-qualifying-suffix when it differs from the global; Kea honours
            # subnet scope over the root value. lib/suffix.py resolves it: a suffix
            # OPNsense already wrote (the subnet's DDNS "Qualifying suffix" field) is
            # kept, else the domain-name option is used. When it matches the global,
            # drop the key so the subnet just inherits (same effective suffix).
            sfx = suffixmod.subnet_suffix(sn, global_suffix)
            if suffixmod.norm(sfx) and suffixmod.norm(sfx) != suffixmod.norm(global_suffix):
                sn["ddns-qualifying-suffix"] = suffixmod.clean(sfx)
            else:
                sn.pop("ddns-qualifying-suffix", None)
    return _save_if_changed(path, cfg, node, before)


def patch_d2(path, s):
    cfg = _load_json(path)
    if not isinstance(cfg, dict) or not isinstance(cfg.get("DhcpDdns"), dict):
        return False
    d2 = cfg["DhcpDdns"]
    before = json.dumps(d2, sort_keys=True)
    keyname = (s["tsig_name"] + ".") if s["tsig"] else None
    our_server = {"ip-address": "127.0.0.1", "port": s["port"]}

    def catchall(name):
        dom = {"name": name, "dns-servers": [dict(our_server)]}
        if keyname:
            dom["key-name"] = keyname
        return dom

    # Forward: Kea D2 matches forward domains by DNS suffix and does NOT honour
    # "." as a catch-all (it never matches a normal FQDN — confirmed on Kea 3.0.3:
    # "DHCP_DDNS_NO_MATCH"). So register a forward zone PER qualifying suffix — the
    # global one plus every distinct per-subnet domain (issue #17). Every name Kea
    # emits is qualified into its subnet's suffix (ddns-qualifying-suffix +
    # ddns-replace-client-name), so each suffix needs its own zone pointed at our
    # listener. "." is kept only as a harmless fallback in case a future Kea honours
    # it; today it simply never matches.
    suffix_zones = []
    for sfx in (s.get("suffixes") or ([s["suffix"]] if s.get("suffix") else [])):
        z = suffixmod.norm(sfx) + "." if suffixmod.norm(sfx) else ""
        if z and z not in suffix_zones:
            suffix_zones.append(z)
    #
    # A forward domain is ours when it points only at our listener (an earlier run
    # wrote it; replaced below, or dropped when its suffix is gone). Any other domain
    # is the user's: OPNsense writes one for each subnet whose DDNS settings name a
    # forward zone and DNS server. A user's domain keeps its name even when it equals
    # one of our zones (e.g. the subnet's qualifying suffix): we add no zone of ours
    # under that name, so its updates still reach the user's server instead of being
    # taken over by our listener.
    def fwd_key(name):
        return name if name == CATCHALL_FWD else suffixmod.norm(name)

    def is_ours(d):
        servers = d.get("dns-servers") or []
        return bool(servers) and all(srv.get("ip-address") == our_server["ip-address"]
                                     and srv.get("port") == our_server["port"]
                                     for srv in servers)

    fwd = (d2.get("forward-ddns") or {}).get("ddns-domains") or []
    user_fwd = [d for d in fwd if not is_ours(d)]
    if user_fwd:
        log("preserving %d user forward DDNS domain(s)" % len(user_fwd))
    user_keys = {fwd_key(d.get("name") or "") for d in user_fwd}
    kept = [z for z in suffix_zones if fwd_key(z) in user_keys]
    if kept:
        log("forward zone(s) %s stay with the DNS server set in OPNsense" % ", ".join(kept))
    our_fwd = [catchall(z) for z in suffix_zones + [CATCHALL_FWD] if fwd_key(z) not in user_keys]
    d2["forward-ddns"] = {"ddns-domains": user_fwd + our_fwd}

    # Reverse: keep user domains, (re)add our in-addr.arpa./ip6.arpa. catch-alls.
    rev = (d2.get("reverse-ddns") or {}).get("ddns-domains") or []
    user_rev = [d for d in rev if d.get("name") not in CATCHALL_REV]
    if user_rev:
        log("preserving %d user reverse DDNS domain(s); adding catch-all" % len(user_rev))
    d2["reverse-ddns"] = {"ddns-domains": user_rev + [catchall(n) for n in CATCHALL_REV]}

    # TSIG: keep user keys (different name), (re)add ours.
    keys = d2.get("tsig-keys") or []
    if keyname:
        keys = [k for k in keys if k.get("name") != keyname]
        keys.append({"name": keyname, "algorithm": s["tsig_algo"], "secret": s["tsig_secret"]})
    d2["tsig-keys"] = keys

    if json.dumps(d2, sort_keys=True) == before:
        return False
    _write_atomic(path, json.dumps(cfg, indent=2))
    return True


def _collect_suffixes(global_suffix, scope=None):
    """Every distinct qualifying suffix to register a D2 forward zone for: the
    global one plus each subnet's domain-name across both families (issue #17),
    leaving out families and subnets outside the registration scope.
    Order: global first, then first-seen per-subnet; de-duped case-insensitively."""
    scope = scope or scopemod.Scope()
    out, seen = [], set()

    def add(sfx):
        n = suffixmod.norm(sfx)
        if n and n not in seen:
            seen.add(n)
            out.append(suffixmod.clean(sfx))

    add(global_suffix)
    for fam, path, key, subnet_key in (("4", KEA4, "Dhcp4", "subnet4"),
                                       ("6", KEA6, "Dhcp6", "subnet6")):
        if not scope.wants_family(fam):
            continue
        root = (_load_json(path) or {}).get(key) or {}
        for sn in suffixmod.iter_subnets(root, subnet_key):
            if scope.wants_uuid(scopemod.subnet_uuid(sn)):
                add(suffixmod.subnet_suffix(sn, global_suffix))
    return out


def main():
    s = load_settings()
    if s is None:
        print("keaunbound: disabled/unreadable — no DDNS injection")
        return 0
    s.setdefault("scope", scopemod.Scope())
    s["d2_ip"], s["d2_port"] = _d2_listen(D2)
    s["suffixes"] = _collect_suffixes(s["suffix"], s["scope"])
    changed = []
    if patch_dhcp(KEA4, "Dhcp4", s):
        changed.append("dhcp4")
    if patch_dhcp(KEA6, "Dhcp6", s):
        changed.append("dhcp6")
    if patch_d2(D2, s):
        changed.append("ddns")
    msg = "DDNS injection -> " + (", ".join(changed) if changed else "(no change)")
    print("keaunbound: " + msg)
    if changed:
        log("%s (listener 127.0.0.1:%d, tsig=%s, scope: %s)"
            % (msg, s["port"], "on" if s["tsig"] else "off", s["scope"].describe()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
