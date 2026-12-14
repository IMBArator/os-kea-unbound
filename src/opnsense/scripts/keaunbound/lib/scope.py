# SPDX-License-Identifier: BSD-2-Clause
"""
Registration scope: which DHCP leases the plugin registers in Unbound.

Two settings in OPNsense/KeaUnbound/general decide it:

  register_v6       "1" (default) registers DHCPv6 leases (AAAA + ip6.arpa PTR);
                    "0" registers DHCPv4 leases only.
  register_subnets  comma-separated UUIDs of the Kea subnets (DHCPv4 and DHCPv6)
                    whose leases are registered; empty (default) = every subnet.

A subnet is identified by its OPNsense UUID, which the generated Kea config carries
in user-context.opnsense.uuid. The UUID stays the same when a dynamic-prefix subnet
moves to a new delegated prefix; the subnet's Kea id and current prefix are looked
up in the generated configs (SubnetIndex).

The injector, the lease import, the listener and clean all decide through this
module, so they apply one rule. No third-party dependencies.
"""

import ipaddress
import json
import os

from . import suffix as suffixmod

_ROOTS = (("4", "Dhcp4", "subnet4"), ("6", "Dhcp6", "subnet6"))


def family_of_ip(ip):
    """'4' or '6' for an address string, None if it isn't one."""
    try:
        return "6" if ipaddress.ip_address(_bare(ip)).version == 6 else "4"
    except ValueError:
        return None


def _bare(ip):
    """Address string without an IPv6 zone id."""
    return (ip or "").strip().split("%", 1)[0]


def subnet_uuid(subnet):
    """OPNsense UUID of a subnet dict from a generated Kea config, or None."""
    ctx = subnet.get("user-context") if isinstance(subnet, dict) else None
    ctx = ctx.get("opnsense") if isinstance(ctx, dict) else None
    uuid = ctx.get("uuid") if isinstance(ctx, dict) else None
    return uuid.strip().lower() if isinstance(uuid, str) and uuid.strip() else None


class Scope:
    """The two settings. subnets=None means every subnet."""

    __slots__ = ("register_v6", "subnets")

    def __init__(self, register_v6=True, subnets=None):
        self.register_v6 = bool(register_v6)
        uuids = {u.strip().lower() for u in (subnets or ()) if u and u.strip()}
        self.subnets = frozenset(uuids) if uuids else None

    @classmethod
    def from_general(cls, gen):
        """Scope from the <general> element of config.xml. Missing fields keep
        today's behaviour: DHCPv6 on, every subnet."""
        def text(tag, default):
            el = gen.find(tag) if gen is not None else None
            return el.text.strip() if (el is not None and el.text) else default
        return cls(text("register_v6", "1") == "1",
                   text("register_subnets", "").split(","))

    @property
    def filtered(self):
        """True when a subnet selection is active."""
        return self.subnets is not None

    @property
    def is_default(self):
        """True when everything is registered (the behaviour before these settings)."""
        return self.register_v6 and self.subnets is None

    def wants_family(self, family):
        return family == "4" or (family == "6" and self.register_v6)

    def wants_uuid(self, uuid):
        if self.subnets is None:
            return True
        return bool(uuid) and uuid.lower() in self.subnets

    def wants_lease(self, family, subnet_id, index=None):
        """Register a lease of this family and Kea subnet id? With a selection active,
        a subnet id the index doesn't know is not registered (fail closed)."""
        if not self.wants_family(family):
            return False
        if self.subnets is None:
            return True
        return index is not None and self.wants_uuid(index.uuid_for_id(family, subnet_id))

    def wants_ip(self, family, ip, index=None):
        """Register a record for this address? With a selection active, an address
        outside every known subnet is not registered (fail closed)."""
        if not self.wants_family(family):
            return False
        if self.subnets is None:
            return True
        entry = index.subnet_for_ip(ip) if (index is not None and ip) else None
        return entry is not None and self.wants_uuid(entry[3])

    def outside_scope(self, family, ip, index=None):
        """Is an existing record known to be outside the scope, so clean removes it?
        True when its family is off, or when its address lies in a known subnet that
        is not selected. An address in no known subnet (an old delegated prefix, a
        config that couldn't be read) is left to the lease-based stale check."""
        if not self.wants_family(family):
            return True
        if self.subnets is None or index is None or not ip:
            return False
        if not index.readable.get(family, False):
            return False
        entry = index.subnet_for_ip(ip)
        return entry is not None and not self.wants_uuid(entry[3])

    def listener_args(self):
        """Arguments that hand this scope to the listener (start.py)."""
        args = [] if self.register_v6 else ["--no-v6"]
        for uuid in sorted(self.subnets or ()):
            args += ["--register-subnet", uuid]
        return args

    def describe(self):
        fams = "DHCPv4 + DHCPv6" if self.register_v6 else "DHCPv4 only"
        subs = ("all subnets" if self.subnets is None
                else "%d selected subnet(s)" % len(self.subnets))
        return "%s, %s" % (fams, subs)


class SubnetIndex:
    """Subnets of the generated Kea configs as (family, network, id, uuid) tuples,
    and per family whether its config could be read."""

    def __init__(self, entries=(), readable=None):
        self.entries = list(entries)
        self.readable = dict(readable) if readable is not None else {"4": True, "6": True}
        self._by_id = {}
        for fam, _net, sid, uuid in self.entries:
            if sid is not None:
                self._by_id[(fam, sid)] = uuid

    @classmethod
    def from_roots(cls, roots):
        """Index from {family: Dhcp4/Dhcp6 root dict}."""
        entries = []
        for fam, _key, subnet_key in _ROOTS:
            root = roots.get(fam) or {}
            for sn in suffixmod.iter_subnets(root, subnet_key):
                entries.append((fam, _network(sn.get("subnet")), _int(sn.get("id")),
                                subnet_uuid(sn)))
        return cls(entries, {fam: True for fam, _k, _s in _ROOTS})

    @classmethod
    def load(cls, paths):
        """Index from generated Kea config files. Each file's family comes from its
        root key (Dhcp4/Dhcp6). A missing file has no subnets; a file that can't be
        parsed marks its family unreadable (family guessed from the file name, both
        families when that fails)."""
        roots, readable = {}, {"4": True, "6": True}
        for path in paths:
            try:
                with open(path) as fh:
                    cfg = json.load(fh)
                if not isinstance(cfg, dict):
                    raise ValueError("not a JSON object")
            except FileNotFoundError:
                continue
            except (OSError, ValueError):
                base = os.path.basename(path)
                fams = ["6"] if "dhcp6" in base else ["4"] if "dhcp4" in base else ["4", "6"]
                for fam in fams:
                    readable[fam] = False
                continue
            for fam, key, _sk in _ROOTS:
                if isinstance(cfg.get(key), dict):
                    roots[fam] = cfg[key]
        index = cls.from_roots(roots)
        index.readable = readable
        return index

    def uuid_for_id(self, family, subnet_id):
        sid = _int(subnet_id)
        return None if sid is None else self._by_id.get((family, sid))

    def subnet_for_ip(self, ip):
        """The most specific subnet entry containing the address, or None."""
        try:
            addr = ipaddress.ip_address(_bare(ip))
        except ValueError:
            return None
        fam = "6" if addr.version == 6 else "4"
        best = None
        for entry in self.entries:
            net = entry[1]
            if entry[0] == fam and net is not None and addr in net:
                if best is None or net.prefixlen > best[1].prefixlen:
                    best = entry
        return best


def _network(value):
    try:
        return ipaddress.ip_network((value or "").strip(), strict=False)
    except (ValueError, TypeError, AttributeError):
        return None


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
