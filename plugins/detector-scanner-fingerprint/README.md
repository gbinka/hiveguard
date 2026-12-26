# detector.scanner_fingerprint

Detects known scanner user-agent signatures.

## YAML

```yaml
plugins:
  - id: detector.scanner_fingerprint
    name: web-scanners
    config:
      scanners: ["nikto", "sqlmap", "nuclei"]
      ban_duration_secs: 259200
```

## Config fields

- `scanners`: user-agent signature substrings.
- `ban_duration_secs`: suggested ban duration in seconds.
- `extra_scanners`: appended to `scanners` (or to the built-in defaults when
  `scanners` is not set) — the easiest way to add signatures on a host whose
  config already overrides the list.
- `ipv6_prefix` (default `64`): ban the scanner's whole /64 (`0`/`128` = per
  address; otherwise `48..128`).
- `agent_marks` (default `true`): built-in marks of agentic (LLM-driven)
  attack tooling, applied **on top of** `scanners` even on a host that sets
  that list, so a new binary brings them without a config change:
  - probe clients hard-coded in the frameworks and their forks (`norma/0.`,
    `spa-api-recon`, `scopeweaver`, `autosrcscan`, ...), other autonomous
    frameworks, and ffuf's real User-Agent `Fuzz Faster U Fool` (it does not
    contain "ffuf");
  - the framework brand names as whole words: `artex-enrich/1.0`,
    `Mozilla/5.0 (artex-recon)`, `artx-census` match, `Smartex-Crawler` and
    `Cartex/1.0` do not (the bare substring is not safe to list in
    `scanners`);
  - a `recon/<digit>` client;
  - a browser string cut off after the engine token (the whole User-Agent is
    `Mozilla/5.0 (<platform>) AppleWebKit/<n>`). No browser sends it. It is
    nearly always a scanner with a mangled default identity; now and then it
    is a desktop app fetching one page or document, or a filter on the
    visitor's side that shortens the header. So this one is a **scored
    signal** (80 points, below the ban threshold): it bans together with any
    other evidence inside the scoring window (a reconnaissance hit, a 4xx
    burst, a login failure) and never alone. It is sent once per source in
    35 minutes (the scoring engine adds up every signal it is given, and the
    scoring window is 20-30 minutes). When 20,000 such sources are being
    tracked, further ones go unscored until there is room: forgetting the
    earlier ones would let a flood of them turn this mark into a ban.
    IPv6 sources are keyed by /64 here; `detector.path_probe` needs
    `ipv6_prefix: 64` for its reconnaissance hits to add up with this one.

  What is deliberately not matched: the desktop browser strings current
  framework releases draw per request. Real visitors send the same strings;
  that behaviour is `detector.ua_rotation`'s business. The list lives in
  `hiveguard-core/src/detectors/agent_marks.rs`.

Matching is a case-insensitive substring of the `User-Agent`.

Built-in defaults (used when `scanners` is absent): `nikto sqlmap nuclei
nessus openvas w3af skipfish wpscan dirbuster gobuster masscan zgrab wp2shell
cve-20 l9scan l9explore infrawatch pbx-scanner censysinspect odin-scanner
modatscanner mozlila` (`Mozlila` = misspelt UA of a webshell checker), the
ARTEX LLM attack-agent framework (2026-12, FBI IC3 PSA 2026-12-05):
`artex-auth-pentest artex-enrich artex-pentest artex-worker`, ` artex` (with a
leading space, for `Mozilla/5.0 ARTeX`), `norma/0.` (its fetch tool `norma/0.4`)
and `spa-api-recon`, plus exploit payloads carried in the UA itself: `jndi:`
(Log4Shell), `/etc/passwd`, `win.ini`, `boot.ini`, `() {` (Shellshock),
`sleep(` (time-based SQLi), `<script` (XSS). None of these occurs in browser
or search-engine UAs.

**Production configs that set `scanners:` explicitly do not get the new
defaults.** Add them with `extra_scanners` (binary with this key first):

```yaml
      extra_scanners: ["wp2shell", "cve-20", "l9scan", "l9explore", "infrawatch",
                       "pbx-scanner", "censysinspect", "odin-scanner", "modatscanner", "mozlila",
                       "artex-auth-pentest", "artex-enrich", "artex-pentest", "artex-worker",
                       " artex", "norma/0.", "spa-api-recon",
                       "jndi:", "/etc/passwd", "win.ini", "boot.ini", "() {", "sleep(", "<script"]
```

The ARTEX tool names are listed one by one on purpose: a generic `artex-` or
`artex/` substring would also match unrelated products whose names end in
"artex" (`Cartex-…`, `Smartex/…`); ` artex` needs the leading space for the same
reason — keep it **quoted** in YAML (`" artex"`), unquoted YAML drops the
space and a bare `artex` matches those words. A future `artex-<newtool>` UA is therefore not caught until it is added.
