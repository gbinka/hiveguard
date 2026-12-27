# detector.traversal_lfi

Path traversal and local file inclusion, also where the path stays inside the
document root: `/wp-content/uploads/%2e%2e/index.php` walks around a web
server rule that refuses `../`. Encoded dot segments are looked for in the text
as sent, everything else after two percent-decodes with `\` read as `/`.

Further: system files, PHP stream wrappers, `wp-config` in any spelling,
backup / editor copies of source files, `.env`, `.git`. `path_probe` knows some
of these paths; both may signal one request, which is still one ban.

Logic: `hiveguard-core/src/detectors/traversal_lfi.rs` (rules) and `payload_inspect.rs`
(engine). Ban / detector name: `traversal_lfi`.

## Strong and weak rules

- **Strong**: a payload nobody sends by accident; every request is a signal
  (a full hit).
- **Weak**: ordinary text can hit it too; a partial hit, counted once
  per source, path and first query parameter within `weak_window_secs`. Three
  different ones reach the usual threshold of 100. Two different weak rules in
  one request count as strong.

Strong: `encoded_traversal`, `traversal`, `system_file`, `stream_wrapper`, `wp_config`, `backup_file`, `dotfile`.

Weak: `parent_directory`, `encoded_dot`, `backup_copy`, `file_uri`, `wp_config_name`.

`disabled_rules` switches single rules off on a site where one misfires;
`ignore_paths` / `ignore_vhosts` exempt a whole application.

What a hit is worth is set in `scoring.default` → `detector_severities`
(`traversal_lfi: { severity: 150, partial_severity: 40 }` by default, i.e. 135 and
36 points at confidence 0.9), not here.

The signal reason names the rule and the field, never the payload.

A single plain `../` is weak because careless crawlers do not resolve relative
links. `/wp-config-sample.php` ships with WordPress and is not matched.

## YAML

```yaml
plugins:
  - id: detector.traversal_lfi
    config:
      weak_window_secs: 1800
      confidence: 0.9
      ban_duration_secs: 21600     # 6 h
      inspect_user_agent: true
      inspect_referer: true
      disabled_rules: []
      ignore_paths: []
      ignore_vhosts: []
      ipv6_prefix: 64
      max_keys: 20000
```

Deploy the binary before a config that names this plugin. Replay an access
log first: `cargo run --release -p hiveguard-core --example payload_replay`.
