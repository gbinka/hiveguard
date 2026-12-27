# detector.sqli

SQL injection in what an access log shows: path, query string (REST routes such
as `/wp-json/…?search=` included), `User-Agent` and `Referer`. POST bodies are
not logged and stay invisible.

The text is normalised **before** matching: two percent-decodes, `+` as space,
lower case, SQL comments removed (`/*!UNION*/` keeps its body), whitespace and
newlines folded. `SLEEP%0a(3)`, `'/**/AND/**/SLEEP%0A(2)`, `%2527…` and
`uNiOn` all read the same. `path_probe` keeps its list of literal tokens; both
may signal one request, which is still one ban.

Logic: `hiveguard-core/src/detectors/sqli.rs` (rules) and `payload_inspect.rs`
(engine). Ban / detector name: `sqli`.

## Strong and weak rules

- **Strong**: a payload nobody sends by accident; every request is a signal
  (a full hit).
- **Weak**: ordinary text can hit it too; a partial hit, counted once
  per source, path and first query parameter within `weak_window_secs`. Three
  different ones reach the usual threshold of 100. Two different weak rules in
  one request count as strong.

Strong: `time_delay`, `union_select`, `boolean`, `subselect`, `error_based`, `schema`, `stacked_query`, `file_access`, `column_count`.

Weak: `quote_comment`, `quote_operator`, `md5_call`, `stacked_keyword`.

`disabled_rules` switches single rules off on a site where one misfires;
`ignore_paths` / `ignore_vhosts` exempt a whole application.

What a hit is worth is set in `scoring.default` → `detector_severities`
(`sqli: { severity: 180, partial_severity: 40 }` by default, i.e. 162 and
36 points at confidence 0.9), not here.

The signal reason names the rule and the field, never the payload.

Not matched on purpose: "European Union select committee", "Sleep (2003)",
CQL such as `title="war" and author="x"`.

## YAML

```yaml
plugins:
  - id: detector.sqli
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
