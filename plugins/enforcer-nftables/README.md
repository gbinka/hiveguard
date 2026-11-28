# enforcer.nftables

The enforcer preserves exact logical bans, including hosts covered by a broader
CIDR. Each change atomically replaces normalized nft sets, so removing or
expiring a subnet restores any remaining host bans. The daemon's persisted ban
state is authoritative: synchronize it at startup (including an empty list) and
periodically to repair failed operations or external changes. Failed transactions
return an error and leave the previous applied cache intact.

The configured table and its `input` chain belong to HiveGuard. Setup atomically
replaces that chain's six drop rules, preserving set contents and eliminating
rules duplicated by older versions. Every nft process has a ten-second deadline.

## `incremental_updates` (default `true`)

A single ban or unban is applied as one small transaction on the active set
(`add element` / `delete element`) instead of rewriting all six sets, so the
cost of a ban no longer grows with the number of active bans. A change that
interacts with an overlapping CIDR (a subnet covering existing host bans, or
removing a subnet that hides narrower bans) is applied as a full atomic
rewrite, and so is any change whose small transaction fails (e.g. the element
already exists / does not exist after an external change, or a timeout); each
such fallback logs a WARN. Duplicate bans and bans already covered by a broader
CIDR only update the in-memory cache. The daemon's periodic reconciliation
(`sync_full` on every ban-expiry tick) still rewrites the sets from the
persistent state and repairs any drift. Set `incremental_updates: false` to
restore the previous behaviour (full rewrite on every change).

Rollback note: builds older than this key reject it (`additionalProperties:
false`); deploy the binary before adding the key to the config.

## `ban_count_warn_threshold` (default `50000`)

When the number of active (logical) bans exceeds this value the enforcer logs a
single WARN (`number of active bans exceeds ban_count_warn_threshold`); it is
re-armed once the count drops below 90% of the threshold. `0` disables it. This
is an alarm only — no ban is ever refused, because a hard cap would let an
attacker who can trigger many bans push real attackers out. For dashboards and
alerting use the daemon gauge `active_bans` together with the full-sync
duration histogram `enforcement_duration_seconds{operation="sync"}`.

## `accept_outbound_replies` (default `false`)

With `true`, setup puts one rule before the six drop rules of the `input` chain:

```
ct state established,related ct direction reply accept
```

It accepts only packets travelling in the *reply* direction of a connection
this host opened (DNS queries, package mirrors, outgoing HTTP, cluster dials),
so a ban of such an address — e.g. one provoked by spoofed-source SYN packets —
does not cut the host off from it. A banned address still cannot open a
connection or continue one it initiated (its packets are in the *original*
direction). The `prerouting` chain (priority -300) runs before conntrack, so
with `prerouting_hook: true` such replies are still dropped there; a WARN is
logged at setup for that combination. The rule is part of the same atomic
setup transaction (the chain is flushed and rebuilt), so it is never
duplicated and disappears when the key is turned off. `scripts/upgrade`
accepts exactly this rule as the first rule of `input`.

Rollback note: builds older than this key reject it; remove it from the config
before running such a binary.

## `prerouting_hook` (default `false`)

The `input` hook does not see traffic that is DNAT-ed to another destination,
e.g. ports published by Docker (`0.0.0.0:5023->80/tcp`): such packets go
prerouting → forward → container, so a banned source still reaches the
container. With `prerouting_hook: true` the enforcer also owns a chain
`prerouting` (`type filter hook prerouting priority -300; policy accept;`)
holding the same six drop rules on the same sets:

```yaml
plugins:
  - id: enforcer.nftables
    config:
      table: hiveguard
      set_name: hiveguard_blocklist
      prerouting_hook: true
```

Priority -300 (`raw`) runs before conntrack (-200) and before destination NAT
(-100), so banned packets are dropped before Docker can redirect them and
without creating conntrack entries. Locally generated packets never traverse
prerouting. Side effect: replies from a banned address to connections opened
by containers (forwarded traffic) are dropped as well, exactly as the `input`
chain already does for the host itself.

Both chains are created/replaced in the same atomic `nft -f -` transaction.
On startup with the key off (or absent) a leftover `prerouting` chain from an
earlier run is flushed and deleted in that same transaction. Nothing is removed
at shutdown: bans keep being enforced while the daemon restarts.

Rollback note: builds older than this key reject it (`additionalProperties:
false`). Remove `prerouting_hook` from the config before running such a binary;
`scripts/upgrade/upgrade.py rollback` refuses to proceed otherwise and its
firewall restore recreates the table without the prerouting chain.

Run kernel integration tests in a disposable user/network namespace:

```sh
unshare -Urn cargo test -p hiveguard-enforce nftables::tests::integration_ -- --ignored --test-threads=1
```

These tests require nft and user/network namespace support. Never run them in
the host network namespace: they create and delete the test `hiveguard` table.
