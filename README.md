# 🕵️ subtakeover

> ⚡ A lightweight, dependency-light bash scanner for detecting **subdomain takeover** vulnerabilities — dangling CNAMEs pointing to unclaimed third-party services.

[![Bash](https://img.shields.io/badge/Bash-4EAA25?style=flat&logo=gnubash&logoColor=white)](https://www.gnu.org/software/bash/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)
[![Made by Rishu Rana](https://img.shields.io/badge/made%20by-Rishu%20Rana-blueviolet)](https://x.com/Rishurana2867)

---

## 🎯 What it does

`subtakeover.sh` finds **dangling DNS records** that point to third-party services (GitHub Pages, S3, Heroku, Azure, Netlify, and 25+ more) which have since been deleted or unclaimed — meaning anyone can claim that service and serve content on your subdomain.

It:

1. 🔎 Resolves each host's CNAME chain
2. 🌐 Resolves its A record (to catch fully dangling records)
3. 📡 Fetches the HTTP(S) response
4. 🧬 Matches the CNAME + response body against a fingerprint database of 30 vulnerable services
5. 🚩 Flags each host as **VULNERABLE**, **CHECK**, or **OK**

> ⚠️ This is a **triage tool**, not a final verdict — always manually confirm a hit (and have authorization to test the target) before reporting it.

---

## ✨ Features

- 🖱️ **Interactive mode** — just run it, answer a few prompts, no flags to memorize
- 📁 **Scan a single domain, a file, or an entire folder of `.txt` files** — point it anywhere on disk, no need to move files around
- ⚙️ Flag-based mode for scripting / CI pipelines
- 🚀 Parallel scanning via `xargs` (configurable worker count)
- ⏱️ Configurable per-host timeout
- 🔬 Verbose mode to see every host checked, not just hits
- 💾 Save results to file alongside colored terminal output
- 🪶 Zero exotic dependencies — just `bash`, `curl`, and `dig`/`host`
- 🧩 Easily extensible fingerprint array

---

## 📦 Installation

```bash
git clone https://github.com/Rishurana2867/subtakeover.git
cd subtakeover
chmod +x subtakeover.sh
```

---

## 🚀 Usage

### Option A — Interactive mode (recommended)

```bash
./subtakeover.sh
```

You'll be walked through it:

```
What do you want to scan?
  1) A single target (e.g. sub.example.com)
  2) A file of subdomains (give the full path — it can live anywhere on disk)
  3) Every .txt file inside a folder (batch mode)

Enter choice [1-3]: 2
Enter the full path to your subdomains file: ~/recon/targets/subdomains.txt
Save results to a file? Enter a path, or press Enter to skip: ~/recon/results.txt
Verbose mode? Show every host, not just hits (y/N): y
Parallel workers [default 10]: 20
```

No need to copy your files into the script's folder — give it any path.

## 🔍 Can't find your file's path?

If you're not sure where `subdomains.txt` (or any file) actually lives, search your whole home folder for it:

```bash
find ~ -type f -name "subdomains.txt" 2>/dev/null
```

This prints the full real path (e.g. `/home/kali/recon/targets/subdomains.txt`) — paste that exact path when the script asks for it. Works for any filename, just swap `subdomains.txt` for whatever you're looking for.

> 💡 If the script can't find a file you gave it, it will now print this exact command for you automatically, with your filename already filled in.


### Option B — Flag mode (for scripting/CI)

```bash
# Scan a single host
./subtakeover.sh -d test.example.com

# Scan a list of subdomains with 20 parallel workers, verbose, saved to file
./subtakeover.sh -l ~/recon/targets/subdomains.txt -o results.txt -t 20 -v
```

### 🏳️ Flags

| Flag | Description                                      | Default |
|------|---------------------------------------------------|---------|
| `-d` | Single domain/subdomain to check                   | —       |
| `-l` | Path to file of subdomains (one per line)          | —       |
| `-o` | Save results to this file                          | —       |
| `-t` | Parallel worker count                              | 10      |
| `-T` | Per-host network timeout (seconds)                 | 8       |
| `-v` | Verbose — show reasoning for every host, not just hits | off |
| `-h` | Show help                                          | —       |

---

## 📋 Example output

```
[VULNERABLE] forgotten.example.com -> CNAME: forgotten.github.io -> matches [GitHub Pages] fingerprint (CNAME + response body). Likely TAKEOVER-ABLE.
[CHECK] staging.example.com -> CNAME: staging.herokuapp.com points to [Heroku] but host does not resolve to an IP. Possible dangling record — verify manually.
[OK] api.example.com -> CNAME: none | IP: 93.184.216.34 | no known takeover fingerprint matched
```

---

## 🧬 Fingerprint coverage

GitHub Pages, Heroku, Amazon S3, Azure (Web Apps / Blob Storage / Traffic Manager / Cloud Service), CloudFront, Fastly, Pantheon, WordPress.com, Tumblr, Shopify, Zendesk, Statuspage.io, Surge.sh, Bitbucket Pages, Ghost, Desk.com, Unbounce, Webflow, Intercom, Help Scout, ReadMe.io, WP Engine, Netlify, Teamwork, UserVoice, Ngrok, and more.

Pull requests adding new/updated fingerprints are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

---

## 🗺️ Roadmap

- [ ] Optional `nuclei -tags takeover` / `subzy` cross-check fallback
- [ ] Wildcard DNS detection to reduce false positives
- [ ] JSON output format
- [ ] Docker image

---

## ⚖️ Disclaimer

This tool is intended for **authorized security testing only** (bug bounty programs you're enrolled in, or systems you own/have explicit permission to test). The author is not responsible for misuse. Always follow the scope and rules of engagement of the program you're testing.

---

## 🤝 Contributing

Issues and PRs are welcome — especially new fingerprints, false-positive reports, and performance improvements. Please open an issue first for larger changes. See [CONTRIBUTING.md](CONTRIBUTING.md) for details on adding fingerprints.

---

## 👤 Author

**Rishu Rana** — independent security researcher / bug bounty hunter (HackerOne, Bugcrowd, YesWeHack, Intigriti)

- 🐦 Twitter/X: [@Rishurana2867](https://x.com/Rishurana2867)
- 💼 LinkedIn: [linkedin.com/in/rishurana2867](https://linkedin.com/in/rishurana2867)
- 🐙 GitHub: [Rishurana2867](https://github.com/Rishurana2867)

---

## 📄 License

MIT — see [LICENSE](LICENSE).
