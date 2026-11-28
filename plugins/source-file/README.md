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

## SSH from a log file: the `sshd` tag is not verified

A line in `/var/log/auth.log` carries only the program tag the writer chose.
Any local user (for example `www-data` after a web application compromise)
can run

```sh
logger -p auth.info -t sshd "Failed password for root from 203.0.113.9 port 22 ssh2"
```

and rsyslog stores it exactly like a line from the real sshd. A few such lines
make `detector.ssh_bruteforce` ban the named address, and bans of four hosts
in one /24 can escalate to a subnet ban that replicates to cluster peers.
**Use `source.journald` for SSH**: it accepts sshd messages only when the
journal's kernel-attested `_COMM` is sshd and `_UID` is 0.

`source.file.ssh` therefore logs a WARN at startup. The `trust_sshd_tag` key
makes the choice explicit:

| `trust_sshd_tag` | Behaviour |
|---|---|
| not set (default) | lines are parsed as before; WARN at startup recommending `source.journald` |
| `true` | lines are parsed; INFO instead of the WARN (the operator accepted the risk) |
| `false` | the source does not read the file and emits no events; it stays up until shutdown |

The key is accepted only by `source.file.ssh` (its schema has
`additionalProperties: false`). Older binaries reject it and the daemon exits
with code 1, so deploy the binary before adding the key to `config.yaml`.

## nginx event metadata

`source.file.nginx` parses the `combined` format and sets `metadata` keys
`path`, `method`, `user_agent`, `status_code` and — when the log line ends with
an extra quoted field such as `"$host"` (e.g. `log_format` `... "$http_user_agent" "$host"`) —
`vhost` (lower-cased; `-`/empty ignored). `detector.campaign` and
`detector.webshell_probe` use `vhost` (per-vhost keys, `ignore_vhosts`).

`referer` is `$http_referer` as logged (key absent for `-` or empty).
`detector.path_probe` checks a non-URL Referer for payloads and
`detector.distributed_crawl` uses it for `require_no_referer`. Like the user
agent it is chosen by the client.

`remote_user` is nginx's `$remote_user` as logged — the Basic-Auth user name
the client sent, `-` when the request carried no credentials.
`detector.http_auth_failure` uses it for its distinct-username tiers and to
skip credential-less browser challenges in its subnet tier. The field is
attacker-controlled: nginx escapes `"`, `\` and control bytes but not spaces
or brackets, so the parser matches it lazily up to the ` [<time>] "` that
follows (a username such as `a b` or `x] [y` no longer makes the line
unparseable — before, such lines were invisible to every HTTP detector).

Lines the parser rejects are counted (`source_unparsed_lines_<key>` in the
plugin registry, like `source_lag_bytes_<key>` — note that plugin-registry
metrics are not exported on `/metrics` today); for nginx sources the plugin
also logs a `WARN` with the count at most every 5 minutes (no line content).
`source-syslog` uses the same pattern (`hiveguard_plugin_utils::nginx::COMBINED_PATTERN`).

`path` is the raw request target as logged (detectors normalise it for
matching, see `hiveguard_core::http_path`). A request line that cannot be
split — `"" 400`, `"-" 400`, a TLS handshake on the plain-HTTP port logged as
`"\x16\x03\x01…"` — still produces an event with `method` `-` and an empty
`path`, so `detector.http_flood` and `detector.http_4xx_flood` count
connection floods that never send a valid request. (Before 2026-10-22 such
lines were dropped.)
