# Design: registration scope (DHCPv6 on/off, selected subnets)

**Status:** implemented

## Problem

The plugin registers the leases of every Kea subnet, IPv4 and IPv6. Two setups need
less:

- **No IPv6 records.** Some sites want names for DHCPv4 leases only, for example while
  the IPv6 rollout is still being tested, or because the DHCPv6 addresses change with
  every new delegated prefix.
- **Only trusted networks.** With a guest network on Kea, any guest device can put a
  name into the same zone as the LAN: a phone that calls itself `printer` becomes
  `printer.<domain>`. Kea's per-subnet DDNS switch can't be used to stop that, because
  the plugin removes OPNsense's per-subnet `"ddns-send-updates": false` so that every
  subnet inherits its global `true`.

## Settings

| Field | Type | Default | Meaning |
|---|---|---|---|
| `register_v6` | BooleanField | `1` | Register DHCPv6 leases (AAAA and ip6.arpa PTR). |
| `register_subnets` | ModelRelationField, multiple | empty | Kea subnets whose leases are registered; empty = every subnet. |

The defaults reproduce the previous behaviour, so an upgrade changes nothing and needs
no model migration. The scripts read missing fields with the same defaults.

`register_subnets` refers to the Kea DHCPv4 and DHCPv6 subnets by their OPNsense UUID.
The generated Kea config carries that UUID in `user-context.opnsense.uuid` for every
subnet, next to its Kea `id` and its current network. The UUID is the only key that
stays the same when a dynamic-prefix DHCPv6 subnet moves to a new delegated prefix: its
network changes, and in the model it has neither a fixed subnet nor (often) a
description, only an interface. Selecting by interface was rejected because DHCPv4
subnets often have no interface in OPNsense; Kea picks them by the address of the
receiving interface, so the plugin would have to guess.

Validation refuses a scope that registers nothing: DHCPv6 off with only DHCPv6 subnets
selected. Unknown UUIDs are rejected by the field type.

## One rule, four places

`lib/scope.py` holds the rule; every path that writes or removes records asks it.

| Path | Inside the scope | Outside the scope |
|---|---|---|
| Injector (`kea-config-sync.py`) | as before: global `ddns-send-updates: true`, OPNsense's per-subnet `false` stripped | DHCPv6 off: global `false` in kea-dhcp6.conf, nothing else injected. Unselected subnet: `false` (set, not only kept, so a file an earlier run patched is corrected). An explicit per-subnet `true` (the user's own DNS server for that subnet) is left alone. No D2 forward zone for an excluded subnet's domain. |
| Lease import (`kea_source.desired_records`: sync, audit) | registered | skipped; a lease's Kea subnet id is mapped to the UUID through the generated config; an unknown id is skipped |
| Listener (`--no-v6`, `--register-subnet UUID`) | applied | add dropped before aggressive cleanup; with a selection active, an address in no known subnet is dropped too. Deletes always apply: they only remove our own records. |
| Clean (`clean.py`) | lease-based stale pass, unchanged | removed by a first, settings-driven pass |

The listener is a second line: Kea already sends no updates for excluded subnets. It
reloads the subnet index when a Kea config changes (a new delegated prefix rewrites
kea-dhcp6.conf), and keeps the last good index while a config can't be read.

## Removing records after a settings change

The stale pass in `clean.py` can't do this job. It compares records with the live
lease list, keeps a family whose list is empty (a transient empty answer must not wipe
everything), and aborts above an anomaly limit (a partial list must not either). After
DHCPv6 is switched off, or a large guest network is deselected, both safeguards would
keep the records.

So `clean.py` first removes records that are known to be outside the scope:

- every AAAA and ip6.arpa PTR when DHCPv6 registration is off;
- with a selection active, every record whose address lies in a **known** Kea subnet
  that is not selected (reverse records via their address).

That pass follows the settings, not a lease list, so it needs no Kea lease source and
has no anomaly limit; the records come back from the lease import if the scope widens.
It never removes an OPNsense-owned record (Host Override, reservation). An address in
no known subnet (an old delegated prefix, an unreadable config) is left to the stale
pass.

`start.py` runs `clean.py --scope-only` after the listener is up and before the lease
import, so **Apply** removes excluded records and registers newly included ones at once.
The daily clean and the **Remove stale records** button run both passes.

## Edge cases

- **Subnet deleted and created again:** it gets a new UUID, so it is no longer selected
  and its leases are not registered until it is selected again (the README says so).
- **Manual Kea configuration:** subnets without `user-context.opnsense.uuid` never match
  a selection; leave the selection empty there.
- **A user's own DDNS for a subnet** (Kea DDNS server set on the subnet in OPNsense):
  its explicit `true` is kept, so Kea still sends its updates; D2 routes them by domain,
  and the listener drops any that reach it while outside the scope.
- **OPNsense 26.1:** `user-context.opnsense.uuid` was verified on 26.7; on a release
  that doesn't write it, a selection matches nothing.

## Testing

Unit: `test_scope.py` (settings, index, rules), plus scope cases in
`test_config_sync.py`, `test_kea_source.py`, `test_listener.py`, `test_clean.py` and
`test_start.py`. Live: scenario K checks the DHCPv6 injection after
`kea_generate_dhcpv6` and follows the DHCPv6 setting.
