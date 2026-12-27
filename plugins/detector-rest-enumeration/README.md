# detector.rest_enumeration

One source mapping the WordPress REST API. Known-path rules see `/wp-json/…`
as an ordinary application path, and a server rule that blocks
`/wp-json/wp/v2/users` still answers `/wp-json/wp/v2/posts?author=N` with the
same accounts. Logic: `hiveguard-core/src/detectors/rest_enumeration.rs`.
Ban / detector name: `rest_enumeration`.

Two kinds of series within `window_secs`, counted per source and vhost,
whatever the answers were:

- **endpoints**: `min_endpoints` different `wp/v2` collections (`posts`,
  `settings`, `block-types` …);
- **accounts**: `min_accounts` different account ids, asked as `users/N` or
  through the `author` filter of any collection.

Both `/wp-json/wp/v2/…` and `?rest_route=/wp/v2/…` count, also encoded.

Low weight, cumulative: a series is worth 54 points by default
(`scoring.default` → `detector_severities: { rest_enumeration: { severity: 60 } }`
x confidence 0.9) and does not ban by itself. The next one needs as many *new*
endpoints or accounts again; two within the scoring window ban.

**Editors.** The block editor asks for as many collections as a scanner. A
source that was *served* a dashboard screen (`/wp-admin/post.php` and the like
with status 200, which an anonymous client never gets) is not counted on that
site for `editor_memory_secs`. A `wp-admin` Referer proves nothing and is not
believed. Not covered: a WordPress below the root of its site, a front that
answers 200 to every path, and the time after a daemon restart until the next
dashboard screen. An application that reads many collections without a login
belongs in the HiveGuard whitelist or its site in `ignore_vhosts`.

Verified crawlers are skipped (`ignore_user_agents*`, as in
`detector.error_spike`).

```yaml
plugins:
  - id: detector.rest_enumeration
    config:
      window_secs: 1800
      min_endpoints: 10            # 0 = off
      min_accounts: 5              # 0 = off
      confidence: 0.9
      ban_duration_secs: 21600
      editor_memory_secs: 43200    # 0 = no exemption
      ignore_vhosts: []
      ipv6_prefix: 64
      max_keys: 20000
```
