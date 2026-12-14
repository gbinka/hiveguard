# detector.distributed_scan

Detects **path scans** (backup files, admin panels, config files, sign-up
forms …) also when they are **spread over many source addresses**, and bans
the participants. While a burst-speed scan is going on it raises an *under
attack* state (flag file, gauge, WARN) that the web server can act on.

Logic: `hiveguard-core/src/detectors/distributed_scan.rs`.

## Why

Agentic attack tooling sends one logical scan through a rotating
residential-proxy egress: almost every request comes from a different
address, in bursts of a few requests about a second apart followed by a
pause of roughly half a minute. One backup-file scan of ~90 paths can arrive
from ~180 addresses in a day, one request per address, all with the same
User-Agent — even the http→https redirect is followed from another address.
Per-address and per-/24 counters never fire on that. Two simpler shapes slip
through as well: a single address probing ~100 missing paths in a minute
(the raw 4xx counter of `detector.http_4xx_flood` is deliberately high,
because raw 4xx counts are false-positive prone) and slow single-address
scans (one probe every ten minutes for hours).

## How it decides

**Evidence** is a request answered with a *dead* status (`dead_statuses`,
default 400, 403, 404, 405, 444) for a **path template that has never been
live** on that vhost (2xx or 304 within `live_memory_secs`). A live request
is counter-evidence. Templates collapse ids: every path segment that is all
digits, or at least 8 characters of which a third are digits, becomes `#`
(`/p/123` and `/p/456` are both `/p/#`). A file-like segment is judged by its
stem and keeps its extension (`/12345678.html` → `/#.html`, `/2024.zip` →
`/#.zip`, `/bak2017.tgz` unchanged), so a scan for numbered backup files does
not collapse into one template or into the template of numeric page ids.

Never counted:

- sources covered by the daemon whitelist (incl. private/loopback/
  documentation ranges);
- crawler User-Agents in `ignore_user_agents`, verified by ASN like in
  `detector.campaign` (`ignore_user_agents_asns`, `ignore_user_agents_unverified`);
- with `trust_same_site_referer` (default on): a dead request whose Referer
  is **another** page of the same site (host equal to the vhost modulo a
  leading `www.`) — a visitor clicking a broken link — **provided the same
  source loaded that page** (a live request for the Referer's path template,
  the home page included, among its last 16 live templates). The Referer is
  attacker-controlled: a scanner that sends `Referer: https://<site>/` with
  every probe, from addresses that never fetched the page, is still counted
  (`referers_unverified` counter). A Referer equal to the requested URL
  (scanners following a redirect send that) always counts. With the source
  level off (`source_min_paths: 0`) nothing is known about the source and
  the Referer is trusted unverified;
- request targets that are not origin-form after normalisation (not
  starting with `/`): `-`, `*`, `CONNECT host:443` authority form, TLS or
  SOCKS bytes sent to the HTTP port. This protocol noise comes from many
  unrelated sources, mostly with an empty User-Agent, and would otherwise
  stitch into a "scan" group on the default server;
- `/`, static assets (`ignore_extensions`), well-known files
  (`ignore_paths`: `/robots.txt`, `/favicon.ico`, `/.well-known/`, `/ads.txt`,
  `/llms.txt`, `/security.txt`, `/manifest.json` …), any last segment
  containing `sitemap`, and broken-link artifacts of crawlers resolving
  `mailto:` / `javascript:` / bare host names as relative links (a last
  segment with `@`, starting with `www.`, `mailto`, `tel:`, … or looking like
  a host name such as `shop.example.org`, or `http:/` inside the path);

**Sequential test.** The evidence feeds Wald's sequential probability ratio
test in CUSUM form — the Threshold Random Walk idea of Jung, Paxson, Berger
and Balakrishnan ("Fast Portscan Detection Using Sequential Hypothesis
Testing", 2004), here over distinct never-live paths instead of failed
connections:

```
a = ln(θ1/θ0)          added per novel dead observation     (defaults: 1.609)
b = ln((1-θ0)/(1-θ1))  subtracted per live observation      (defaults: 1.224)
h = ln((1-β)/α)        decision threshold                   (defaults: 9.159)
```

with θ0 = `p_dead_benign`, θ1 = `p_dead_scan`, α = `false_positive_rate`,
β = `miss_rate`. Every accumulator keeps a *fast* and a *slow* score that
leak `h` per `window_secs` resp. `slow_window_secs`, so a change is detected
at any time and old evidence fades. Scores are capped at `2h` (CUSUM cap):
after the evidence stops, the alarm condition ends within one horizon
(fast: `window_secs`, slow: `slow_window_secs`), however long the scan ran.
With the defaults six novel dead paths within a few seconds reach `h`; one
new dead path every ten minutes reaches it through the slow horizon after
seven probes.

**Self-declared crawlers** (`ignore_declared_bots`, default on: a
User-Agent containing `http://` or `https://`) crawl stale links from many
addresses and would look like a rotating-proxy scan — but the info URL is
spoofable, so they are not skipped. They are observed at the source level
like everybody else; they never take part in the vhost level; and their
group fires only when its sources are spread like a rotating residential
egress: at least `declared_bot_min_networks` (default 10) /24 (/48) networks
and at most 4 sources per 3 networks. A crawler's own few ranges never
satisfy that; a scan through residential exits (one address per network)
does.

## The three levels

| level | key | fires when | result |
|---|---|---|---|
| `source` | one source (IPv4 address, IPv6 `/ipv6_prefix`) | score ≥ h and ≥ `source_min_paths` distinct dead paths inside that horizon | signal, `ban_duration_secs` |
| `group` | `(vhost, User-Agent)` — the stitched session of a rotating-proxy scan | score ≥ h and ≥ `group_min_sources` sources from ≥ `group_min_networks` /24 (/48) networks with ≥ `group_min_paths` distinct paths inside the horizon | key hot for `hot_secs`; participants signalled |
| `vhost` | vhost | the same with the `vhost_min_*` minima (fast horizon only) | key hot — **state only, never signals** |

Group and vhost keys use *first-contact* semantics: each source contributes
counter-evidence only once (its first live request), so one browsing user
cannot erase the evidence of many probes, and a source that ever made a live
request in the group is never signalled as a participant.

**Who gets banned.** At every fire and re-fire of a group, participants
that never made a live request are queued for a signal if they are
**recent** — a dead request inside the fast window (`window_secs`), whatever
horizon fired — or **multi-path probers** with at least
`participant_min_paths` distinct dead paths inside the firing horizon (full
ban). Older single-path exits are not banned: a rotating residential exit
seen hours ago is very likely somebody else's address by now. The source of
the current request is signalled at once, the others from a queue drained
`retro_batch` per processed event (at most `max_retro_bans` per trigger); no
source is queued twice. While the group is hot, a first-time source is
signalled on its first dead
request. The hot period is extended only by a dead request that satisfies the
firing condition again (score ≥ h and the minima inside the horizon); sparse
background 404s on a popular User-Agent therefore do not keep a key hot.

**Episodes.** When a hot period ends, the episode is closed: the minima and
the retro pass of a later firing count only dead requests made *after* that
moment. A finished scan therefore does not lend its sources, networks and
paths to whatever happens next — without this, for `slow_window_secs` after
a scan any six visitors following one dead link with the scan's User-Agent
re-ignited the group and were banned. The price: a slow campaign that
pauses for longer than `hot_secs` has to show the full minima again, so its
first few exits after each pause are not signalled (on two real days of a
slow backup-file scan: 78 of 86 and 111 of 133 participants still were).

Participant ban length: `ban_duration_secs` when the source has at least
`participant_min_paths` dead paths in the group, else `participant_ban_secs`
(default 1 h). Rotating residential exits are shared with innocent users, and
in this default mode a first-time visitor who hits a single dead link while a
scan with the same User-Agent is hot gets that short ban.
**`participant_ban_secs: 0` is the conservative mode**: single-path
participants are not signalled at all; they are signalled with
`ban_duration_secs` as soon as they reach `participant_min_paths` while the
key is hot. Bans then hit only exits that probed at least twice; the flag
file remains the main lever against one-shot exits.

## The under-attack state

By default the state (flag file, gauge, `WARN … UNDER ATTACK`) is raised only
by keys that fired or re-fired on the **fast** horizon (`window_secs`)
within the last `hot_secs`; it ends `hot_secs` after the last fast-horizon
(re-)fire. A group that fires on the **slow** horizon still turns hot and
still signals its participants, but does not raise the state; an INFO line
`distributed_scan: slow distributed scan — key hot, state not raised
(state_on_slow=false): …` makes it visible in the journal. Reason: a slow
persistent distributed scan (a few probes per hour for days) would otherwise
hold the state — and with it a challenge for every visitor — on almost
permanently, while a burst from an agent framework (tens of probes a minute)
fires the fast horizon within seconds. `state_on_slow: true` restores "any
hot key raises the state". Vhost keys only have the fast horizon, so they
always raise it.

The vhost level never bans: unrelated background noise on a quiet vhost
looks like a distributed scan (banning on it produced false positives in an
offline evaluation). It catches a scan with a random User-Agent per request
and only raises the state.

Budgets cap the signals per sliding hour: `max_signals_per_hour` for the
source level and, separately, for every group key, and
`max_total_signals_per_hour` for all of them together. Signals beyond a
budget are dropped and counted (`signals_suppressed`); the under-attack
state does not depend on budgets. A one-shot campaign through 100 000 exits
cannot flood the firewall, and a noisy decoy scan cannot spend the budget of
another scan (a single shared budget let one decoy silence the detector for
an hour).

**Memory pressure.** All maps are bounded. A full map is swept at most once
a second down to 90 % (lowest by least-recent-use, where more sources of a
key / more dead paths of a source buy time; hot keys are kept), and between
sweeps a new entry evicts one sampled entry instead of being refused. A
flood of random User-Agents or Host headers therefore cannot lock a real
campaign out of the key map. Keys with more than 64 entries evaluate their
firing condition at most once per second of event time (a first fire is at
most a second late), which bounds the per-event cost under a 404 flood.

## Config

All keys are optional.

| key | default | |
|---|---|---|
| `window_secs` | 600 | fast horizon, 10..86400 |
| `slow_window_secs` | 21600 | slow horizon; 0 = off, else > `window_secs` |
| `hot_secs` | 3600 | hot period of a group / vhost key after its last re-fire |
| `dead_statuses` | `[400, 403, 404, 405, 444]` | each in 400..599 |
| `p_dead_benign` | 0.15 | θ0, < `p_dead_scan` |
| `p_dead_scan` | 0.75 | θ1 |
| `false_positive_rate` | 0.0001 | α |
| `miss_rate` | 0.05 | β |
| `source_min_paths` | 6 | 0 = source level off (max 64) |
| `group_min_sources` | 4 | 0 = group level off |
| `group_min_networks` | 3 | /24 (IPv6 /48) |
| `group_min_paths` | 5 | |
| `vhost_min_sources` | 8 | 0 = vhost level off |
| `vhost_min_networks` | 6 | |
| `vhost_min_paths` | 10 | |
| `participant_min_paths` | 2 | 1..16 |
| `ban_duration_secs` | 86400 | |
| `participant_ban_secs` | 3600 | 0 = conservative mode (see above) |
| `max_signals_per_hour` | 600 | per budget: source level, each group key; 0 = never signal (state only) |
| `max_total_signals_per_hour` | 3000 | all signals together |
| `retro_batch` | 20 | |
| `max_retro_bans` | 500 | per trigger |
| `ignore_user_agents` | `Googlebot, bingbot, Jetpack, WordPress/, UptimeRobot` | replaces the default |
| `extra_ignore_user_agents` | `[]` | appended |
| `ignore_user_agents_asns` | `[15169, 8075, 13238, 714, 2635]` | verification of UA matches |
| `ignore_user_agents_unverified` | true | events without `geo_asn` |
| `ignore_declared_bots` | true | UA with `http://` / `https://`: no vhost level, group needs a rotating egress |
| `declared_bot_min_networks` | 10 | see above |
| `ignore_extensions` | `.css .js .mjs .map .png .jpg .jpeg .gif .webp .avif .svg .ico .woff .woff2 .ttf .eot .mp4 .webm .pdf` | replaces the default |
| `extra_ignore_extensions` | `[]` | appended |
| `ignore_paths` | well-known files (see above) | prefixes, replaces the default |
| `extra_ignore_paths` | `[]` | appended |
| `trust_same_site_referer` | true | needs metadata `referer`; only when the source loaded the referring page |
| `live_memory_secs` | 604800 | two generations: remembered ½..1× this |
| `max_live_paths` | 400000 | |
| `ipv6_prefix` | 64 | 0 = per address, else 48..128 |
| `max_sources` | 100000 | group/vhost entries: 2× this in total |
| `max_keys` | 20000 | group + vhost keys |
| `max_sources_per_key` | 512 | oldest non-signalled (else oldest) entry dropped |
| `flag_file` | `/run/hiveguard/under_attack_scan` | absolute, `""` = none |
| `eval_interval_secs` | 5 | 1..300 |
| `state_on_slow` | false | let slow-horizon firings raise the state too |

```yaml
plugins:
  - id: detector.distributed_scan
    config:
      participant_ban_secs: 3600
      extra_ignore_paths: ["/api/"]     # e.g. an API whose clients probe missing ids
      flag_file: /run/hiveguard/under_attack_scan
```

## Outputs

- **Signals** (`detector_name` `distributed_scan`, host-scoped `/32` or the
  IPv6 `/ipv6_prefix`): source level severity 130 × confidence 0.9, group
  participants 130 × 0.85 — each bans on its own at the default scoring
  threshold. Reasons, e.g.
  `Scan: 6 distinct never-live paths in 600s (sequential test fast 9.6 >= 9.2), e.g. /join, /register, /signup`
  and
  `Distributed scan stitched across 7 sources / 7 networks on shop.example.org (UA "Mozilla/5.0 …"): 7 distinct never-live paths in 600s; this source requested 1, e.g. /archiv.rar`.
  Path and User-Agent samples are cut to 80 characters with control
  characters replaced (log content is attacker-controlled).
- **Metrics**: `hiveguard_under_attack{detector="distributed_scan"}` (0/1)
  and `hiveguard_under_attack_fresh_ips{detector="distributed_scan"}` (here:
  source entries with a dead request in all hot keys, also slow ones that
  do not raise the state).
- **Flag file** `flag_file`: created atomically (mode 0644) when the state is
  raised, removed when it ends, removed on start (stale) and on shutdown;
  re-created if deleted while on. Content:
  `under_attack since=… alarm_keys=N hot_groups=N hot_vhosts=N participants=N`.
- **Log**: `WARN distributed_scan: UNDER ATTACK — distributed path scan: group shop.example.org UA "…": 7 sources / 7 networks / 7 paths, …`
  and `WARN distributed_scan: attack over …`; an INFO line with the counters
  (signals emitted / suppressed, hot keys, tracked state) whenever a key
  turns hot, and the "slow distributed scan" INFO line described above.

The state is evaluated every `eval_interval_secs` by a background task with
the wall clock; all windows inside the detector run on event timestamps.

## nginx example

The flag is meant for **burst-speed scans** (the fast horizon). Slow
campaigns are handled by participant bans and the INFO log line; they do not
raise the flag unless `state_on_slow: true`.

Placement of the flag file under systemd: see
`plugins/detector-distributed-crawl/README.md` ("Where to put the flag").

```nginx
# Challenge first-time clients while HiveGuard reports a distributed scan.
location / {
    set $hg_challenge 0;
    if (-f /run/hiveguard/under_attack_scan) { set $hg_challenge 1; }
    # IP-bound, expiring cookie issued by the challenge endpoint (never a
    # static value; details in plugins/detector-distributed-crawl/README.md).
    secure_link     $cookie_hg_ok,$cookie_hg_exp;
    secure_link_md5 "$secure_link_expires$remote_addr CHANGE_ME_SECRET";
    if ($secure_link = "1") { set $hg_challenge 0; }
    if ($hg_challenge) { return 302 /challenge.html?next=$request_uri; }
    # … normal proxy_pass / fastcgi_pass …
}
```

A narrower variant challenges only requests that are not for a known page,
e.g. by excluding the shop's real URL prefixes.

## Scoring: no subnet escalation

Do **not** add `distributed_scan` to the `escalation_detectors` of
`scoring.default`. Participants are rotating residential exits: several
banned exits in one /24 are normal for such a pool and say nothing about the
rest of the subnet, so escalation would turn them into /24 bans of innocent
users. The detector is not in the default list.

## Limits and evasion

- **Padding with live requests**: a scanner that interleaves enough requests
  for existing pages (counter-evidence) stays below `h`. At group level only
  the first live request of each source counts, so this costs it one extra
  request per exit — and a source with a live request is never signalled.
- **Forged same-site Referer**: a scanner sending `Referer: https://<vhost>/`
  is exempt with `trust_same_site_referer: true`. Disable it if that is seen.
- **Spoofed crawler User-Agent**: a UA with an info URL is skipped
  (`ignore_declared_bots`); a copied crawler UA from `ignore_user_agents` is
  skipped only when GeoIP cannot verify it (`ignore_user_agents_unverified`).
- **Per-request random User-Agent**: every group key holds one source; only
  the state-only vhost level sees the scan (flag, no bans).
- **One-shot exits**: an exit that sends a single request is banned after
  that request (retro, only if it falls inside the fast window before the
  firing) or on it (while hot). Bans are therefore only partly
  effective against a rotating pool — measured on a synthetic trace with a
  pool of 120 exits, 60 % of 300 probes came from already signalled sources;
  with a pool larger than the scan nothing would be blocked. The flag file /
  challenge is the main lever.
- **Shared exits**: residential exits carry innocent users too; that is why
  single-path participants get only `participant_ban_secs` (or nothing in
  the conservative mode).
- **Id-like file names collapse**: a file name whose stem is all digits, or
  ≥ 8 characters with at least a third digits, becomes `#.<ext>`, so
  `/2024.zip` and `/2025.zip` count as one template per directory and
  extension (`/2024.rar` is another one; `/db-1234.sql` and `/bak2017.tgz`
  keep their names).
- State is kept in memory only (not persisted); after a restart the live
  memory is empty, so the first dead requests for existing-but-not-yet-seen
  pages count as novel until those pages are requested successfully.

## False positives

- **API clients probing many missing ids** (`GET /api/orders/<id>` → 404 by
  design) look like a scan: ids collapse into one template, but distinct
  endpoints do not. Whitelist such clients or put the prefix into
  `extra_ignore_paths`.
- **Stale-content crawlers** (old sitemaps, link checkers, archive
  crawlers) request many removed pages. Crawlers that declare themselves with
  a URL are skipped by default; others may need `extra_ignore_user_agents`
  (with `ignore_user_agents_asns`) or the whitelist.
- **Site migrations**: right after a URL scheme change, many visitors hit
  removed pages from search results. Their Referer is usually a search
  engine (not same-site), but they also load live pages (counter-evidence and
  first-contact exemption). Watch the signals after such a change.

## Offline replay

```
cargo run --release -p hiveguard-core --example distributed_scan_replay -- \
    requests.tsv [--json-config '{"participant_ban_secs": 0}']
```

Input: one request per line, TAB-separated, in time order (`-` = empty):
`unix_ts ip method path status referer user_agent vhost`. Output: one line
per signal (`unix_ts source level ban_secs reason`), one per state
transition (`unix_ts STATE on|off description`) and a summary on stderr. The
whitelist is empty and `evaluate` runs every 5 s of event time. The JSON
config takes the keys above except `flag_file` and `eval_interval_secs`.
