# detector.ssh_bruteforce

Detects SSH brute-force and user-enumeration patterns.

## Config example

```yaml
plugins:
  - id: detector.ssh_bruteforce
    name: ssh-main
    config:
      threshold: 5
      window_secs: 300
      ban_duration_secs: 86400
      enum_threshold: 3
      enum_window_secs: 120
      enum_ban_duration_secs: 172800
      long_window_secs: 86400        # slow brute-force tier
      long_threshold: 8              # 0 = off
      long_ban_duration_secs: 172800
      preauth_threshold: 10          # pre-auth closes of an existing user; 0 = off
      preauth_window_secs: 3600
      preauth_ban_duration_secs: 86400
```

- `ipv6_prefix` (default `64`): IPv6 failures are counted per /64 and the ban
  covers that /64, so rotating addresses inside one /64 does not reset the
  counter. `0` or `128` = per address; otherwise `48..128`. IPv4 is unchanged
  (per address).

- Slow brute-force tier (`long_window_secs` 86400, `long_threshold` 8,
  `long_ban_duration_secs` 172800): every failure (normal and invalid user) is
  also counted in a 24 h window, so attackers that stay below the short window
  (one attempt per hour on `root`, or a spray where each address retries every
  ~1.5 h) are banned after 8 failures in 24 h. `long_threshold: 0` disables it.
  Only the last `long_threshold` timestamps (4 bytes each) are kept per source,
  so memory does not grow with the attack rate. A short-tier ban resets the
  long counter. Lower thresholds (5–6) catch more of a slow spray but also a
  misconfigured client retrying with a wrong user name; whitelist known
  automation instead of raising the window.

- Pre-auth tier (`preauth_threshold` 10, `preauth_window_secs` 3600,
  `preauth_ban_duration_secs` 86400): on hosts that accept SSH keys only, a
  password spray against an existing account (`root`) logs no "Failed
  password", only `Connection closed by authenticating user root <ip> port N
  [preauth]` and/or `Disconnected from authenticating user root <ip> port N
  [preauth]`. The SSH sources mark these as `AuthFailure` with metadata
  `preauth_close=true` (plus `src_port` and, when the envelope has it,
  `sshd_pid`). They are weak evidence (a legitimate client whose agent offers
  a wrong key produces the same line), so they only feed this tier, never the
  failed-login, user-enumeration or slow tiers. The two or three close lines
  sshd logs for one connection are counted once (same address and
  `sshd_pid`/`src_port` within 2 minutes). `Received disconnect` lines and
  closes of invalid users (already counted by `Invalid user`) are not parsed.
  `preauth_threshold: 0` disables the tier.
