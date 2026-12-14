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
5. 🚩 Flags each host as **VULNERABLE**, **CHECK**, or **NOT VULNERABLE**

> ⚠️ This is a **triage tool**, not a final verdict — always manually confirm a `VULNERABLE` or `CHECK` hit (and have authorization to test the target) before reporting it.

---

## 🎨 Understanding the colored output

Every result you see is color-coded so you can tell the severity at a glance:

| Color | Label | What it means |
|-------|-------|----------------|
| 🔴 **Red** | `[VULNERABLE - SUBDOMAIN TAKEOVER]` | The CNAME points to a known-vulnerable service **and** the HTTP response confirms that service's "not claimed" page. This is the strongest automated signal — go verify and report it. |
| 🟡 **Yellow** | `[CHECK - VERIFY MANUALLY]` | The CNAME matches a vulnerable-service pattern, but either (a) the host has no resolving IP at all (a dangling record — often *even more* exploitable, just unconfirmed by this script), or (b) the response body didn't match the expected fingerprint text. Either way: don't ignore this, check it by hand. |
| 🟢 **Green** | `[NOT VULNERABLE - NO TAKEOVER FOUND]` (single-domain mode) / `[OK]` (file/folder mode, verbose only) | No known takeover fingerprint matched. The target looks clean against the current fingerprint database. |

For a **single target**, you will *always* see either a red/yellow hit, or an explicit green "NOT VULNERABLE" line — there's never a silent/blank result.

For a **file or folder scan**, only hits (red/yellow) print by default, to avoid flooding your terminal with hundreds of "clean" lines. Turn on verbose mode (see below) if you want every single host printed, including clean ones.

---

## ✨ Features

- 🖱️ **Interactive mode** — just run it, answer a few prompts, no flags to memorize
- 📁 **Scan a single domain, a file, or an entire folder of `.txt` files** — point it anywhere on disk
- ⚙️ Flag-based mode for scripting / CI pipelines
- 🚀 Parallel scanning via `xargs` (configurable worker count)
- ⏱️ Configurable per-host timeout
- 🔬 Verbose mode to see every host checked, not just hits
- 💾 Save results just by typing a file name — saved straight to your home directory
- 🔄 Built-in self-update (`-u`)
- 🪶 Zero exotic dependencies — just `bash`, `curl`, and `dig`/`host`
- 🧩 Easily extensible fingerprint array

---

## 📦 Installation

### Option A — Install as a global command (recommended)

Run this once, and you'll be able to type `subtakeover` from **any folder**, forever.

```bash
git clone https://github.com/Rishurana2867/subtakeover.git
cd subtakeover
sudo cp subtakeover.sh /usr/local/bin/subtakeover
sudo chmod +x /usr/local/bin/subtakeover
```

Then from anywhere:

```bash
subtakeover
```

### Option B — Run it locally without installing

```bash
git clone https://github.com/Rishurana2867/subtakeover.git
cd subtakeover
chmod +x subtakeover.sh
./subtakeover.sh
```

---

## 🚀 Usage — Interactive mode walkthrough (step by step)

Just run:

```bash
subtakeover
```

### Step 1 — Choose what to scan
