# Contributing

Thanks for considering a contribution to `subtakeover`!

## Adding/updating a fingerprint

Fingerprints live in the `FINGERPRINTS` array near the top of `subtakeover.sh`, one per line:

```
"cname_pattern|body_or_header_fingerprint|service_name"
```

- `cname_pattern` — a regex substring matched against the host's CNAME (case-insensitive)
- `body_or_header_fingerprint` — a regex substring matched against the HTTP response body
- `service_name` — human-readable label shown in output

Please test your addition against a known live example before opening a PR, and link your source (e.g. the relevant entry in the `can-i-take-over-xyz` project) in the PR description.

## Reporting a false positive/negative

Open an issue with:
- The CNAME pattern that misfired (redact the actual hostname if it's a real target)
- What you expected vs. what the script reported
- Your bash/curl/dig versions (`bash --version`, `curl --version`, `dig -v`)

## Code style

Keep it POSIX-ish bash where reasonably possible, and avoid adding heavy external dependencies — the point of this tool is that it runs anywhere with just `bash`, `curl`, and `dig`/`host`.
