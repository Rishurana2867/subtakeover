# subtakeover

> A lightweight, dependency-light bash scanner for detecting subdomain takeover vulnerabilities — dangling CNAMEs pointing to unclaimed third-party services.

[![Bash](https://img.shields.io/badge/Bash-4EAA25?style=flat&logo=gnubash&logoColor=white)](https://www.gnu.org/software/bash/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

## What it does

`subtakeover.sh` finds dangling DNS records that point to third-party services (GitHub Pages, S3, Heroku, Azure, Netlify, and 25+ more) which have since been deleted or unclaimed — meaning anyone can claim that service and serve content on your subdomain.

It:

1. Resolves each host's CNAME chain
2. Resolves its A record (to catch fully dangling records)
3. Fetches the HTTP(S) response
4. Matches the CNAME + response body against a fingerprint database of 30 vulnerable services
5. Flags each host as VULNERABLE, CHECK, or NOT VULNERABLE

This is a triage tool, not a final verdict — always manually confirm a VULNERABLE or CHECK hit (and have authorization to test the target) before reporting it.

## Understanding the colored output

Every result is color-coded so you can tell the severity at a glance:

| Color | Label | What it means |
|-------|-------|----------------|
| Red | [VULNERABLE - SUBDOMAIN TAKEOVER] | The CNAME points to a known-vulnerable service AND the HTTP response confirms that service's "not claimed" page. Strongest signal — go verify and report it. |
| Yellow | [CHECK - VERIFY MANUALLY] | The CNAME matches a vulnerable-service pattern, but either the host has no resolving IP at all (a dangling record), or the response body didn't match the expected fingerprint text. Don't ignore this — check it by hand. |
| Green | [NOT VULNERABLE - NO TAKEOVER FOUND] (single-domain mode) / [OK] (file/folder mode, verbose only) | No known takeover fingerprint matched. The target looks clean. |

For a single target, you will always see either a red/yellow hit, or an explicit green "NOT VULNERABLE" line — never a silent/blank result.

For a file or folder scan, only hits (red/yellow) print by default, to avoid flooding your terminal with hundreds of clean lines. Turn on verbose mode if you want every host printed, including clean ones.

## Features

- Interactive mode — just run it, answer a few prompts, no flags to memorize
- Scan a single domain, a file, or an entire folder of .txt files — point it anywhere on disk
- Flag-based mode for scripting / CI pipelines
- Parallel scanning via xargs (configurable worker count)
- Configurable per-host timeout
- Verbose mode to see every host checked, not just hits
- Save results just by typing a file name — saved straight to your home directory
- Built-in self-update (-u)
- Zero exotic dependencies — just bash, curl, and dig/host
- Easily extensible fingerprint array

## Installation

Option A — Install as a global command (recommended). Run this once, and you'll be able to type subtakeover from any folder, forever.

    git clone https://github.com/Rishurana2867/subtakeover.git
    cd subtakeover
    sudo cp subtakeover.sh /usr/local/bin/subtakeover
    sudo chmod +x /usr/local/bin/subtakeover

Then from anywhere:

    subtakeover

Option B — Run it locally without installing.

    git clone https://github.com/Rishurana2867/subtakeover.git
    cd subtakeover
    chmod +x subtakeover.sh
    ./subtakeover.sh

## Usage — interactive mode walkthrough

Just run:

    subtakeover

### Step 1 — Choose what to scan

    What do you want to scan?
      1) A single target (e.g. sub.example.com)
      2) A file of subdomains (give the full path — it can live anywhere on disk)
      3) Every .txt file inside a folder (batch mode)

    Enter choice [1-3]:

Option 1 — Single target. Use this to check one specific subdomain right now. You'll be asked:

    Enter the target domain/subdomain:

Type the hostname (e.g. staging.example.com) and press Enter. This mode always ends with a clear verdict for that one host — either a red/yellow hit, or a green "NOT VULNERABLE" line. No ambiguity.

Option 2 — A file of subdomains. Use this when you already have a list (one subdomain per line, e.g. output from subfinder/amass/assetfinder). You'll be asked:

    Enter the full path to your subdomains file:

Type the path to that file — it can be anywhere on your disk. If you're not sure of the exact path, see "Can't find your file's path?" below.

Option 3 — Every .txt file in a folder (batch mode). Use this when you have multiple subdomain list files in one folder and want to scan them all at once. You'll be asked:

    Enter the folder path to scan (all .txt files inside it):

It combines every .txt file directly inside that folder (not subfolders) into one list and scans all of them together.

### Step 2 — Save results? (optional)

    Just give a plain file name (e.g. results.txt) — it will be saved in your home
    directory (~). If you type a full path instead, that path is used as-is.
    Save results to a file? (file name, or press Enter to skip):

- Type a plain name like results.txt → saved automatically to ~/results.txt (your home directory). No need to figure out a path.
- Type a full path like /home/kali/recon/results.txt → saved exactly there instead.
- Press Enter with nothing typed → results only print to your terminal, nothing is saved to disk.

### Step 3 — Verbose mode? (yes/no)

    y = print every host checked, including clean ones. N = only print hits that need attention.
    Verbose mode? Show every host, not just hits (y/N):

- y (yes) → every host gets a line printed, even the clean ones (green [OK]). Useful for a full audit trail, especially on file/folder scans.
- N (no, the default — just press Enter) → only hosts with something worth looking at (VULNERABLE or CHECK) get printed. Cleaner output on large lists.

Single-target scans always show a verdict regardless of this setting — this prompt mainly matters for file/folder scans.

### Step 4 — Parallel workers (file/folder mode only)

    Parallel workers [default 10]:

Controls how many hosts get checked at the same time. Press Enter to accept the default (10), or type a higher number (e.g. 20) to go faster on a large list — at the cost of hitting targets harder/faster, which can trip rate limiting on strict targets. Lower it (e.g. 5) if you want to be gentler.

## Example outputs

Single target — vulnerable:

    [*] Scanning single host: forgotten.example.com
    [VULNERABLE - SUBDOMAIN TAKEOVER] forgotten.example.com -> CNAME: forgotten.github.io -> matches [GitHub Pages] fingerprint (CNAME + response body). Likely TAKEOVER-ABLE.

Single target — needs manual check:

    [*] Scanning single host: staging.example.com
    [CHECK - VERIFY MANUALLY] staging.example.com -> CNAME: staging.herokuapp.com points to [Heroku] but host does not resolve to an IP. Possible dangling record — verify manually.

Single target — clean:

    [*] Scanning single host: api.example.com
    [NOT VULNERABLE - NO TAKEOVER FOUND] api.example.com -> No dangling CNAME or known takeover fingerprint found. This target does not appear vulnerable to subdomain takeover.

File scan (non-verbose) — only hits shown:

    [*] Loaded 142 hosts from ~/recon/subdomains.txt
    [*] Running with 10 parallel workers (timeout 8s per host)

    [VULNERABLE - SUBDOMAIN TAKEOVER] old.example.com -> CNAME: old.herokuapp.com -> matches [Heroku] fingerprint (CNAME + response body). Likely TAKEOVER-ABLE.
    [CHECK - VERIFY MANUALLY] test.example.com -> CNAME: test.azurewebsites.net matches [Azure Web Apps] pattern but response body didn't confirm. Review manually.

    [*] Scan complete in 38s.

## Can't find your file's path?

If you're not sure where a subdomains file actually lives, search your whole home folder for it:

    find ~ -type f -name "subdomains.txt" 2>/dev/null

This prints the full real path — paste that exact path when the script asks for it. If you give the script a path that doesn't exist, it now prints this exact command automatically, with your filename already filled in.

## Flags (scripting / CI mode)

For automation you can skip the interactive prompts entirely:

| Flag | Description | Default |
|------|---------------------------------------------------|---------|
| -d | Single domain/subdomain to check | — |
| -l | Path to file of subdomains (one per line) | — |
| -o | Save results to this file | — |
| -t | Parallel worker count | 10 |
| -T | Per-host network timeout (seconds) | 8 |
| -v | Verbose — show reasoning for every host, not just hits | off |
| -u | Self-update to the latest version from GitHub | — |
| -V | Show version and exit | — |
| -h | Show help | — |

    subtakeover -d test.example.com
    subtakeover -l ~/recon/targets/subdomains.txt -o results.txt -t 20 -v

## Updating

    sudo subtakeover -u
    ./subtakeover.sh -u

Use the first line if installed globally (sudo needed since /usr/local/bin is root-owned), or the second if running from the cloned repo.

## Fingerprint coverage

GitHub Pages, Heroku, Amazon S3, Azure (Web Apps / Blob Storage / Traffic Manager / Cloud Service), CloudFront, Fastly, Pantheon, WordPress.com, Tumblr, Shopify, Zendesk, Statuspage.io, Surge.sh, Bitbucket Pages, Ghost, Desk.com, Unbounce, Webflow, Intercom, Help Scout, ReadMe.io, WP Engine, Netlify, Teamwork, UserVoice, Ngrok, and more.

Pull requests adding new/updated fingerprints are welcome — see CONTRIBUTING.md.

## Roadmap

- Optional nuclei -tags takeover / subzy cross-check fallback
- Wildcard DNS detection to reduce false positives
- JSON output format
- Docker image
- One-line install script (curl ... | bash)

## Disclaimer

This tool is intended for authorized security testing only (bug bounty programs you're enrolled in, or systems you own/have explicit permission to test). The author is not responsible for misuse. Always follow the scope and rules of engagement of the program you're testing.

## Contributing

Issues and PRs are welcome — especially new fingerprints, false-positive reports, and performance improvements. See CONTRIBUTING.md.

## Author

Rishu Rana — independent security researcher / bug bounty hunter (HackerOne, Bugcrowd, YesWeHack, Intigriti)

- Twitter/X: [@Rishurana2867](https://x.com/Rishurana2867)
- LinkedIn: [linkedin.com/in/rishurana2867](https://linkedin.com/in/rishurana2867)
- GitHub: [Rishurana2867](https://github.com/Rishurana2867)

## License

MIT — see LICENSE.
