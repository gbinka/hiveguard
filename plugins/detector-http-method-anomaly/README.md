# detector.http_method_anomaly

Requests with a method outside `allowed_methods` (default `GET HEAD POST
OPTIONS`). Logic: `hiveguard-core/src/detectors/http_method_anomaly.rs`.
Ban / detector name: `http_method_anomaly`.

| tier | example | points by default | counted |
|---|---|---|---|
| unknown method | `FOOBAR`, `t3`, `get` | 108, bans alone | every request |
| known method | `PUT DELETE PATCH PROPFIND TRACE …` | 54 | once per source, method and `window_secs` |

One client repeating `PUT` therefore never adds up to a ban; a tool walking
through the methods is banned at the second one. Below `api_paths` a known
method counts only when the server does not know it there (405, 501); 401 and
403 count once whatever the method (an integration with an expired token), and
the application's own answers (400, 404, 409, 422 …) not at all.

Per-site tuning: an application outside `api_paths` that uses `PUT` and
`DELETE` needs its prefix in `api_paths` or the methods in `allowed_methods`.
Start with `enforce: false` where unsure: signals then carry severity 0, i.e.
they appear in `/api/threats` and never contribute to a ban.
The weights are set in `scoring.default` → `detector_severities`
(`http_method_anomaly: { severity: 120, partial_severity: 60 }`).

`-` (no readable request) and TLS garbage are not methods and are ignored.

```yaml
plugins:
  - id: detector.http_method_anomaly
    config:
      enforce: true
      allowed_methods: [GET, HEAD, POST, OPTIONS]
      api_paths: ["/wp-json/", "/index.php/wp-json/", "/api/", "/rest/", "/index.php/rest/", "/jsonapi/", "/graphql", "/remote.php/", "/dav/", "/webdav/"]
      confidence: 0.9
      window_secs: 1800
      ban_duration_secs: 86400
      ignore_vhosts: []
      ipv6_prefix: 64
      max_keys: 20000
```
