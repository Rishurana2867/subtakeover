# subtakeover

> A lightweight, dependency-light bash triage scanner for detecting subdomain takeover candidates — dangling CNAMEs pointing to unclaimed third-party services, and dangling NS records that could expose a whole delegated zone.

[![Bash](https://img.shields.io/badge/Bash-4EAA25?style=flat&logo=gnubash&logoColor=white)](https://www.gnu.org/software/bash/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

## What it does

`subtakeover.sh` finds dangling DNS records that point to third-party services (GitHub Pages, S3, Heroku, Azure, Netlify, and 25+ more) which have since been deleted or unclaimed — meaning anyone can claim that service and serve content on your subdomain. Since v1.4.0 it also checks NS records, where a dangling nameserver can put an entire delegated zone at risk instead of a single name.

It:

1. Resolves each host's CNAME chain
2. Resolves its A record (to catch fully dangling records)
3. Fetches the HTTP(S) response
4. Matches the CNAME + response body against a fingerprint database of 30 vulnerable services
5. Checks every NS record: does the nameserver hostname exist, is its parent domain free to register, and does the server actually answer for the zone
6. Flags each host as CRITICAL, VULNERABLE, CHECK, LOW, or NO KNOWN FINGERPRINT
7. Prints a summary at the end, sorted so the highest-priority findings are at the top

This is a triage tool, not a final verdict. A hit means "go look at this", and a miss means "nothing I know about matched". Always manually confirm a CRITICAL, VULNERABLE, or CHECK hit (and have authorization to test the target) before reporting it.

## Understanding the colored output

Every result is color-coded so you can tell the severity at a glance:

| Color | Label | What it means |
|-------|-------|----------------|
| Red | [CRITICAL - DANGLING NS, PARENT DOMAIN REGISTRABLE] | An NS hostname returns NXDOMAIN and its parent domain is also NXDOMAIN (looks free to register). Registering that domain may let someone take over the whole delegated zone. Top priority — confirm with whois/registrar first. |
| Red | [VULNERABLE - SUBDOMAIN TAKEOVER] | The CNAME points to a known-vulnerable service AND the HTTP response confirms that service's "not claimed" page. Strongest CNAME signal — go verify and report it. |
| Yellow | [CHECK - VERIFY MANUALLY] | The CNAME matches a vulnerable-service pattern, but either the host has no resolving IP at all (a dangling record), or the response body didn't match the expected fingerprint text. Don't ignore this — check it by hand. |
| Dark yellow | [LOW - STALE NS / LAME DELEGATION] | The NS hostname is NXDOMAIN but its parent domain is registered (stale record), or the nameserver resolves but doesn't answer authoritatively for the zone (lame delegation). Often just a leftover or a misconfigured server. Worth a quick look, lowest priority. |
| Blue | [NO KNOWN FINGERPRINT] (single-domain mode) / [OK] (file/folder mode, verbose only) | None of the known fingerprints or NS checks matched. **This is not a clean result.** A service outside the fingerprint list looks exactly the same, so if the CNAME points to a third-party service, verify manually. |

For a single target, you will always see either a hit, or an explicit blue "NO KNOWN FINGERPRINT" line — never a silent/blank result.

For a file or folder scan, only hits print by default, to avoid flooding your terminal with hundreds of clean lines. Turn on verbose mode if you want every host printed, including ones with no match.

When a scan finishes, all findings are printed again in a **priority-sorted summary** (critical first), so you don't have to scroll back through the output.

## Features

- Interactive mode — just run it, answer a few prompts, no flags to memorize
- Scan a single domain, a file, or an entire folder of .txt files — point it anywhere on disk
- Dangling NS detection with a registrable-parent check, plus lame delegation detection
- Priority-sorted summary at the end of every scan
- Honest "no known fingerprint" wording instead of a false "not vulnerable"
- Flag-based mode for scripting / CI pipelines
- Parallel scanning via xargs (configurable worker count)
- Configurable per-host timeout
- Verbose mode to see every host checked, not just hits
- Save results just by typing a file name — saved straight to your home directory
- Built-in self-update (-u)
- Zero exotic dependencies — just bash, curl, and dig (dig is needed for NS checks; host works as a fallback for CNAME checks only)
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

Make sure `dig` is installed (`sudo apt install dnsutils` on Debian/Ubuntu/Kali, `brew install bind` on macOS), otherwise the NS checks are skipped.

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

Type the hostname (e.g. staging.example.com) and press Enter. This mode always ends with a clear result for that one host — either a hit, or a blue "NO KNOWN FINGERPRINT" line. No ambiguity about what the scan did and didn't find.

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

The saved file includes the priority-sorted summary at the bottom.

### Step 3 — Verbose mode? (yes/no)

    y = print every host checked, including clean ones. N = only print hits that need attention.
    Verbose mode? Show every host, not just hits (y/N):

- y (yes) → every host gets a line printed, even the ones with no match (green [OK], with a reminder that no match is not a guarantee of safety). Useful for a full audit trail, especially on file/folder scans.
- N (no, the default — just press Enter) → only hosts with something worth looking at get printed. Cleaner output on large lists.

Single-target scans always show a result regardless of this setting — this prompt mainly matters for file/folder scans.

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

Single target — dangling NS, parent domain looks free:

    [*] Scanning single host: dev.example.com
    [CRITICAL - DANGLING NS, PARENT DOMAIN REGISTRABLE] dev.example.com -> NS ns1.old-vendor-dns.com returns NXDOMAIN and parent domain 'old-vendor-dns.com' is NXDOMAIN too (looks free to register). Registering it may let you take over the whole delegated zone. Confirm with whois/registrar before anything else.

Single target — stale NS / lame delegation:

    [*] Scanning single host: lab.example.com
    [LOW - STALE NS / LAME DELEGATION] lab.example.com -> NS ns2.example-dns.net (203.0.113.10) is not authoritative for the zone (lame delegation). Often a leftover or misconfigured server; check whether the DNS provider lets you claim the zone.

Single target — nothing matched:

    [*] Scanning single host: api.example.com
    [NO KNOWN FINGERPRINT] api.example.com -> None of the 30 known fingerprints or NS checks matched. This does NOT mean the host is safe: a service outside the fingerprint list would look the same. Verify manually if the CNAME points to a third-party service.

File scan (non-verbose) — only hits shown, then the sorted summary:

    [*] Loaded 142 hosts from ~/recon/subdomains.txt
    [*] Running with 10 parallel workers (timeout 8s per host)
    [*] Checks: 30 CNAME/body fingerprints + dangling NS / lame delegation

    [VULNERABLE - SUBDOMAIN TAKEOVER] old.example.com -> CNAME: old.herokuapp.com -> matches [Heroku] fingerprint (CNAME + response body). Likely TAKEOVER-ABLE.
    [CHECK - VERIFY MANUALLY] test.example.com -> CNAME: test.azurewebsites.net matches [Azure Web Apps] pattern but response body didn't confirm. Review manually.
    [CRITICAL - DANGLING NS, PARENT DOMAIN REGISTRABLE] dev.example.com -> NS ns1.old-vendor-dns.com returns NXDOMAIN and parent domain 'old-vendor-dns.com' is NXDOMAIN too (looks free to register). ...

    === Findings sorted by priority (critical first) ===
    CRITICAL  dev.example.com -> NS ns1.old-vendor-dns.com | parent 'old-vendor-dns.com' appears unregistered
    VULNERABLE old.example.com -> old.herokuapp.com [Heroku] (CNAME + body)
    CHECK      test.example.com -> test.azurewebsites.net [Azure Web Apps] (body not confirmed)

    [*] Scan complete in 38s.
    [*] Hosts with no hit are reported as 'no known fingerprint', not as 'safe'.

## Verifying a finding

The tool narrows the list; you still confirm each hit:

- **CNAME hits** — confirm the third-party resource is genuinely unclaimed on that service.
- **CRITICAL NS hits** — confirm the parent domain is actually unregistered with `whois` or a registrar search. NXDOMAIN is a strong signal, not proof of availability. The registrable-domain detection is a heuristic (it handles `co.uk`/`com.au`-style suffixes but isn't a full public suffix list), so check the domain it reports.
- **LOW hits** — a lame delegation is usually a leftover. It only matters if the DNS provider lets someone claim the zone without ownership validation.
- Re-check before reporting. DNS changes, and a finding can disappear between scans.

## Can't find your file's path?

If you're not sure where a subdomains file actually lives, search your whole home folder for it:

    find ~ -type f -name "subdomains.txt" 2>/dev/null

This prints the full real path — paste that exact path when the script asks for it. If you give the script a path that doesn't exist, it prints this exact command automatically, with your filename already filled in.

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

Fingerprints age: services change their error pages, and some stop being claimable. A host that matches none of them is reported as "no known fingerprint", never as safe.

Pull requests adding new/updated fingerprints are welcome — see CONTRIBUTING.md. The format is `cname_pattern|body_fingerprint|Service Name`, and the body fingerprint must not contain a literal `|`.

## Known limitations

- Registrable-domain detection for the NS check is a heuristic, not a full public suffix list.
- NS checks need `dig`. With only `host` installed they are skipped and the script prints a notice.
- A few services use generic error text (e.g. Azure Traffic Manager's `Error 404`), which can produce CHECK results that need a human.
- The body check follows redirects and can be skewed by CDNs, WAFs, or geo-blocking.
- TLS verification is off (`curl -k`) so expired certs on dangling hosts don't hide the response.

## Roadmap

- Full public suffix list for registrable-domain detection
- Optional whois/RDAP lookup to confirm that a parent domain is really available
- Optional nuclei -tags takeover / subzy cross-check fallback
- Wildcard DNS detection to reduce false positives
- JSON output format
- Docker image
- One-line install script (curl ... | bash)

## Changelog

### v1.4.0
- Hosts with no match are now reported as `NO KNOWN FINGERPRINT` instead of a green "NOT VULNERABLE"
- Added dangling NS detection with a registrable-parent check (CRITICAL / LOW), plus lame delegation detection
- Findings are printed in a priority-sorted summary at the end of each scan
- Fixed fingerprints not being applied in file/parallel mode
- Fixed the CloudFront fingerprint

### v1.3.0
- Interactive mode, self-update (-u), folder batch mode

## Disclaimer

This tool is intended for authorized security testing only (bug bounty programs you're enrolled in, or systems you own/have explicit permission to test). The author is not responsible for misuse. Always follow the scope and rules of engagement of the program you're testing. If you find a takeover, report it through the program's channel and don't leave content on a claimed resource beyond a minimal proof.

## Contributing

Issues and PRs are welcome — especially new fingerprints, false-positive reports, and performance improvements. See CONTRIBUTING.md.

## Credits

Thanks to Paulina Januskova for the feedback that shaped v1.4.0: neutral "no known fingerprint" wording, dangling NS coverage, and prioritising NS hits by whether the parent domain is registrable.

## Author

Rishu Rana — independent security researcher / bug bounty hunter (HackerOne, Bugcrowd, YesWeHack, Intigriti)

- Twitter/X: [@Rishurana2867](https://x.com/Rishurana2867)
- LinkedIn: [linkedin.com/in/rishurana2867](https://linkedin.com/in/rishurana2867)
- GitHub: [Rishurana2867](https://github.com/Rishurana2867)

## License

MIT — see LICENSE.
