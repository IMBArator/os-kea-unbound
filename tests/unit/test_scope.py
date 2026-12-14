"""Registration scope (lib/scope.py): settings parsing, the subnet index built from
the generated Kea configs, and the predicates the injector, the lease import, the
listener and clean decide with."""
import json
import xml.etree.ElementTree as ET

from lib import scope as S

LAN4, GUEST4, DMZ4 = ("e9f2c866-5640-42b4-bb32-7c513c8b510b",
                      "8fa582f2-fc71-4f5e-bb42-3d5f6fd8f350",
                      "b3a5daae-e7db-4283-bc81-180d3d5ae4da")
LAN6, GUEST6 = ("f7404af1-b7b4-49a9-8d75-9aa3d60c193e",
                "af633a7c-ff05-4b10-b8f6-c36615362a9b")


def ctx(uuid, **extra):
    return {"opnsense": dict(uuid=uuid, **extra)}


# Shaped like OPNsense 26.7's generated configs: v4 subnets without an interface at
# the top level (plus one in a shared network), v6 dynamic-prefix subnets carrying
# their current delegated prefix.
DHCP4 = {"Dhcp4": {
    "subnet4": [
        {"id": 1, "subnet": "192.168.0.0/24", "user-context": ctx(LAN4, description="LAN")},
        {"id": 2, "subnet": "10.0.58.0/24", "user-context": ctx(GUEST4)},
    ],
    "shared-networks": [{"name": "interface_em2", "interface": "em2", "subnet4": [
        {"id": 3, "subnet": "10.0.55.0/24", "user-context": ctx(DMZ4)}]}],
}}
DHCP6 = {"Dhcp6": {"subnet6": [
    {"id": 1, "subnet": "2001:db8:100:201::/64", "interface": "bridge2",
     "user-context": ctx(LAN6, dynamic_prefix=True)},
    {"id": 2, "subnet": "2001:db8:100:202::/64", "interface": "bridge3",
     "user-context": ctx(GUEST6, dynamic_prefix=True)},
]}}


def write_confs(tmp_path, k4=DHCP4, k6=DHCP6):
    p4, p6 = tmp_path / "kea-dhcp4.conf", tmp_path / "kea-dhcp6.conf"
    p4.write_text(k4 if isinstance(k4, str) else json.dumps(k4))
    p6.write_text(k6 if isinstance(k6, str) else json.dumps(k6))
    return [str(p4), str(p6)]


def test_defaults_when_fields_missing():
    s = S.Scope.from_general(ET.fromstring("<general><enabled>1</enabled></general>"))
    assert s.register_v6 and s.subnets is None and s.is_default and not s.filtered
    assert S.Scope.from_general(None).is_default


def test_parse_settings():
    s = S.Scope.from_general(ET.fromstring(
        "<general><register_v6>0</register_v6>"
        "<register_subnets>%s, %s</register_subnets></general>" % (LAN4.upper(), LAN6)))
    assert not s.register_v6 and s.subnets == {LAN4, LAN6}   # trimmed, lower-cased
    assert not s.is_default and s.filtered
    empty = S.Scope.from_general(ET.fromstring(
        "<general><register_v6>1</register_v6><register_subnets/></general>"))
    assert empty.is_default


def test_subnet_uuid_tolerates_odd_user_context():
    assert S.subnet_uuid({"user-context": ctx(LAN4)}) == LAN4
    assert S.subnet_uuid({}) is None
    assert S.subnet_uuid({"user-context": "x"}) is None
    assert S.subnet_uuid({"user-context": {"opnsense": {"uuid": ""}}}) is None


def test_index_maps_ids_and_addresses(tmp_path):
    idx = S.SubnetIndex.load(write_confs(tmp_path))
    assert idx.readable == {"4": True, "6": True}
    assert idx.uuid_for_id("4", 1) == LAN4
    assert idx.uuid_for_id("4", "3") == DMZ4          # shared network, id as text
    assert idx.uuid_for_id("6", 1) == LAN6            # same id, other family
    assert idx.uuid_for_id("4", 99) is None and idx.uuid_for_id("4", None) is None
    assert idx.subnet_for_ip("192.168.0.10")[3] == LAN4
    assert idx.subnet_for_ip("10.0.55.7")[3] == DMZ4
    assert idx.subnet_for_ip("2001:db8:100:201::1000")[3] == LAN6
    assert idx.subnet_for_ip("2001:db8:100:101::1000") is None   # old delegated prefix
    assert idx.subnet_for_ip("172.16.0.1") is None
    assert idx.subnet_for_ip("not-an-ip") is None


def test_index_most_specific_subnet_wins():
    idx = S.SubnetIndex.from_roots({"4": {"subnet4": [
        {"id": 1, "subnet": "10.0.0.0/16", "user-context": ctx("wide")},
        {"id": 2, "subnet": "10.0.5.0/24", "user-context": ctx("narrow")},
    ]}})
    assert idx.subnet_for_ip("10.0.5.9")[3] == "narrow"
    assert idx.subnet_for_ip("10.0.6.9")[3] == "wide"


def test_index_unreadable_and_missing_configs(tmp_path):
    idx = S.SubnetIndex.load(write_confs(tmp_path, k6="{ half a file"))
    assert idx.readable == {"4": True, "6": False}
    assert idx.uuid_for_id("4", 2) == GUEST4 and idx.uuid_for_id("6", 1) is None
    missing = S.SubnetIndex.load([str(tmp_path / "nope-dhcp4.conf")])
    assert missing.readable == {"4": True, "6": True} and missing.entries == []


def test_wants_lease(tmp_path):
    idx = S.SubnetIndex.load(write_confs(tmp_path))
    everything = S.Scope()
    assert everything.wants_lease("4", 2) and everything.wants_lease("6", 2)
    v4only = S.Scope(register_v6=False)
    assert v4only.wants_lease("4", 2) and not v4only.wants_lease("6", 1, idx)
    lan = S.Scope(subnets=[LAN4, LAN6])
    assert lan.wants_lease("4", 1, idx) and lan.wants_lease("6", 1, idx)
    assert not lan.wants_lease("4", 2, idx)      # GUEST
    assert not lan.wants_lease("4", 99, idx)     # unknown subnet id: fail closed
    assert not lan.wants_lease("4", 1, None)     # no index: fail closed


def test_wants_ip(tmp_path):
    idx = S.SubnetIndex.load(write_confs(tmp_path))
    lan = S.Scope(subnets=[LAN4, LAN6])
    assert lan.wants_ip("4", "192.168.0.10", idx)
    assert not lan.wants_ip("4", "10.0.58.20", idx)               # GUEST
    assert lan.wants_ip("6", "2001:db8:100:201::1000", idx)       # LAN, current prefix
    assert not lan.wants_ip("6", "2001:db8:100:202::1000", idx)   # GUEST v6
    assert not lan.wants_ip("4", "172.16.0.1", idx)               # no known subnet
    assert not lan.wants_ip("4", None, idx)
    v4only = S.Scope(register_v6=False)
    assert v4only.wants_ip("4", "10.0.58.20") and not v4only.wants_ip("6", "2001:db8::1")


def test_outside_scope(tmp_path):
    idx = S.SubnetIndex.load(write_confs(tmp_path))
    lan = S.Scope(subnets=[LAN4, LAN6])
    assert lan.outside_scope("4", "10.0.58.20", idx)               # known, not selected
    assert not lan.outside_scope("4", "192.168.0.10", idx)         # selected
    assert not lan.outside_scope("6", "2001:db8:100:101::1000", idx)  # old prefix: stale pass
    assert not S.Scope().outside_scope("4", "10.0.58.20", idx)     # no selection
    assert S.Scope(register_v6=False).outside_scope("6", "2001:db8::1")   # family off
    bad = S.SubnetIndex.load(write_confs(tmp_path, k4="{ half"))
    assert not lan.outside_scope("4", "10.0.58.20", bad)           # unreadable: keep


def test_listener_args_and_describe():
    assert S.Scope().listener_args() == []
    assert S.Scope(False, [LAN6, LAN4]).listener_args() == [
        "--no-v6", "--register-subnet", LAN4, "--register-subnet", LAN6]
    assert S.Scope().describe() == "DHCPv4 + DHCPv6, all subnets"
    assert S.Scope(False, [LAN4]).describe() == "DHCPv4 only, 1 selected subnet(s)"
