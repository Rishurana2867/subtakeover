
---

## 🔍 Can't find your file's path?

If you're not sure where a subdomains file actually lives, search your whole home folder for it:

```bash
find ~ -type f -name "subdomains.txt" 2>/dev/null
```

This prints the full real path — paste that exact path when the script asks for it. If you give the script a path that doesn't exist, it now prints this exact command automatically, with your filename already filled in, so you can just copy-paste it.

---

## 🏳️ Flags (scripting / CI mode)

For automation you can skip the interactive prompts entirely:

| Flag | Description                                      | Default |
|------|---------------------------------------------------|---------|
| `-d` | Single domain/subdomain to check                   | —       |
| `-l` | Path to file of subdomains (one per line)          | —       |
| `-o` | Save results to this file                          | —       |
| `-t` | Parallel worker count                              | 10      |
| `-T` | Per-host network timeout (seconds)                 | 8       |
| `-v` | Verbose — show reasoning for every host, not just hits | off |
| `-u` | Self-update to the latest version from GitHub     | —       |
| `-V` | Show version and exit                              | —       |
| `-h` | Show help                                          | —       |

```bash
subtakeover -d test.example.com
subtakeover -l ~/recon/targets/subdomains.txt -o results.txt -t 20 -v
```

---

## 🔄 Updating

```bash
sudo subtakeover -u      # if installed globally (sudo needed — /usr/local/bin is root-owned)
./subtakeover.sh -u      # if running from the cloned repo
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
- [ ] One-line install script (`curl ... | bash`)

---

## ⚖️ Disclaimer

This tool is intended for **authorized security testing only** (bug bounty programs you're enrolled in, or systems you own/have explicit permission to test). The author is not responsible for misuse. Always follow the scope and rules of engagement of the program you're testing.

---

## 🤝 Contributing

Issues and PRs are welcome — especially new fingerprints, false-positive reports, and performance improvements. See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## 👤 Author

**Rishu Rana** — independent security researcher / bug bounty hunter (HackerOne, Bugcrowd, YesWeHack, Intigriti)

- 🐦 Twitter/X: [@Rishurana2867](https://x.com/Rishurana2867)
- 💼 LinkedIn: [linkedin.com/in/rishurana2867](https://linkedin.com/in/rishurana2867)
- 🐙 GitHub: [Rishurana2867](https://github.com/Rishurana2867)

---

## 📄 License

MIT — see [LICENSE](LICENSE).
