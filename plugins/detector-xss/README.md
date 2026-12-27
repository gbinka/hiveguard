# detector.xss

Cross-site scripting in the query, the path and the `User-Agent` / `Referer`
headers (`User-Agent: <img src=x onerror=…>` aims at log viewers and admin
panels). Two percent-decodes, lower case, whitespace folded; a second form
without tabs and newlines catches `java%0ascript:`.

Logic: `hiveguard-core/src/detectors/xss.rs` (rules) and `payload_inspect.rs`
(engine). Ban / detector name: `xss`.

## Strong and weak rules

- **Strong**: a payload nobody sends by accident; every request is a signal
  (a full hit).
- **Weak**: ordinary text can hit it too; a partial hit, counted once
  per source, path and first query parameter within `weak_window_secs`. Three
  different ones reach the usual threshold of 100. Two different weak rules in
  one request count as strong.

Strong: `script_tag`, `event_handler`, `event_handler_call`, `event_attribute`, `script_uri`, `dialog_call`, `dom_access`, `embedded_frame`.

Weak: `html_tag`, `metacharacters`, `script_scheme`.

`disabled_rules` switches single rules off on a site where one misfires;
`ignore_paths` / `ignore_vhosts` exempt a whole application.

What a hit is worth is set in `scoring.default` → `detector_severities`
(`xss: { severity: 120, partial_severity: 40 }` by default, i.e. 108 and
36 points at confidence 0.9), not here.

The signal reason names the rule and the field, never the payload.

Rules about bare JavaScript and frames do not run on the path: browsers and
crawlers turn broken links (`href="javascript:alert('…')"`, an `<iframe>`
pasted into a link field) into requests for such paths.

## YAML

```yaml
plugins:
  - id: detector.xss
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
