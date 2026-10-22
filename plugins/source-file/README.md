# source-file

File-backed log source plugin bundle for HiveGuard.

This crate registers four log-source plugin ids:

- `source.file.ssh`
- `source.file.nginx`
- `source.file.postfix`
- `source.file.custom`

Example configuration:

```yaml
plugins:
  - id: source.file.ssh
    config:
      path: /var/log/auth.log

  - id: source.file.nginx
    config:
      path: /var/log/nginx/access.log

  - id: source.file.postfix
    config:
      path: /var/log/mail.log

  - id: source.file.custom
    config:
      path: /var/log/app/security.log
      detector: app_abuse
      pattern: 'FAILED_LOGIN ip=(?P<ip>\S+) user=(?P<user>\S+)'
```

All file-backed sources persist offsets under the plugin `data_dir` so they can
resume after restart.

## nginx event metadata

`source.file.nginx` parses the `combined` format and sets `metadata` keys
`path`, `method`, `user_agent`, `status_code` and — when the log line ends with
an extra quoted field such as `"$host"` (e.g. `log_format` `... "$http_user_agent" "$host"`) —
`vhost` (lower-cased; `-`/empty ignored). `detector.campaign` and
`detector.webshell_probe` use `vhost` (per-vhost keys, `ignore_vhosts`).

`path` is the raw request target as logged (detectors normalise it for
matching, see `hiveguard_core::http_path`). A request line that cannot be
split — `"" 400`, `"-" 400`, a TLS handshake on the plain-HTTP port logged as
`"\x16\x03\x01…"` — still produces an event with `method` `-` and an empty
`path`, so `detector.http_flood` and `detector.http_4xx_flood` count
connection floods that never send a valid request. (Before 2026-10-22 such
lines were dropped.)
