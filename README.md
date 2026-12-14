# subtakeover

> A lightweight, dependency-light bash scanner for detecting **subdomain takeover** vulnerabilities — dangling CNAMEs pointing to unclaimed third-party services (GitHub Pages, S3, Heroku, Azure, Netlify, and 25+ more).

[![Bash](https://img.shields.io/badge/Bash-4EAA25?style=flat&logo=gnubash&logoColor=white)](https://www.gnu.org/software/bash/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Made by Rishu Rana](https://img.shields.io/badge/made%20by-Rishu%20Rana-blueviolet)](https://x.com/Rishurana2867)

## What it does

`subtakeover.sh` takes a single domain or a file of subdomains and:

1. Resolves each host's CNAME chain
2. Resolves its A record (to catch fully dangling records)
3. Fetches the HTTP(S) response
4. Matches the CNAME + response body against a fingerprint database of 30 services known to be vulnerable to takeover
5. Flags each host as **VULNERABLE**, **CHECK** (needs manual review), or **OK**

This is a **triage tool**, not a final verdict — always manually confirm a hit (and have authorization to test the target) before reporting it.

## Features

- Single-domain or bulk file scanning
- Parallel scanning via `xargs` (configurable worker count)
- Configurable per-host timeout
- Verbose mode to see every host checked, not just hits
- Save results to file alongside colored terminal output
- Zero exotic dependencies — just `bash`, `curl`, and `dig`/`host`
- Easily extensible fingerprint array

## Installation

```bash
git clone https://github.com/Rishurana2867/subtakeover.git
cd subtakeover
chmod +x subtakeover.sh
```

## Usage

```bash
# Scan a single host
./subtakeover.sh -d test.example.com

# Scan a list of subdomains with 20 parallel workers, verbose output, saved to file
./subtakeover.sh -l subdomains.txt -o results.txt -t 20 -v
```

### Flags

| Flag | Description                                      | Default |
|------|---------------------------------------------------|---------|
| `-d` | Single domain/subdomain to check                   | —       |
| `-l` | File of subdomains (one per line)                  | —       |
| `-o` | Save results to this file                          | —       |
| `-t` | Parallel worker count                              | 10      |
| `-T` | Per-host network timeout (seconds)                 | 8       |
| `-v` | Verbose — show reasoning for every host, not just hits | off |
| `-h` | Show help                                          | —       |

## Example output

```
[VULNERABLE] forgotten.example.com -> CNAME: forgotten.github.io -> matches [GitHub Pages] fingerprint (CNAME + response body). Likely TAKEOVER-ABLE.
[CHECK] staging.example.com -> CNAME: staging.herokuapp.com points to [Heroku] but host does not resolve to an IP. Possible dangling record — verify manually.
```

## Fingerprint coverage

GitHub Pages, Heroku, Amazon S3, Azure (Web Apps / Blob Storage / Traffic Manager / Cloud Service), CloudFront, Fastly, Pantheon, WordPress.com, Tumblr, Shopify, Zendesk, Statuspage.io, Surge.sh, Bitbucket Pages, Ghost, Desk.com, Unbounce, Webflow, Intercom, Help Scout, ReadMe.io, WP Engine, Netlify, Teamwork, UserVoice, Ngrok, and more.

Pull requests adding new/updated fingerprints are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

## Roadmap

- [ ] Optional `nuclei -tags takeover` / `subzy` cross-check fallback
- [ ] Wildcard DNS detection to reduce false positives
- [ ] JSON output format
- [ ] Docker image

## Disclaimer

This tool is intended for authorized security testing only (bug bounty programs you're enrolled in, or systems you own/have explicit permission to test). The author is not responsible for misuse. Always follow the scope and rules of engagement of the program you're testing.

## Contributing

Issues and PRs are welcome — especially new fingerprints, false-positive reports, and performance improvements. Please open an issue first for larger changes. See [CONTRIBUTING.md](CONTRIBUTING.md) for details on adding fingerprints.

## Author

**Rishu Rana** — independent security researcher / bug bounty hunter (HackerOne, Bugcrowd, YesWeHack, Intigriti)

- Twitter/X: [@Rishurana2867](https://x.com/Rishurana2867)
- LinkedIn: [linkedin.com/in/rishurana2867](https://linkedin.com/in/rishurana2867)
- GitHub: [Rishurana2867](https://github.com/Rishurana2867)

## License

MIT — see [LICENSE](LICENSE).
