<div align="center">

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="400">

# PHISHING EMAIL HEADER ANALYZER v2.0.2

```
            .----------------------.
            |  \                /  |
            |   \   _______    /   |
            |    \ /       \  /    |
            |     X  DARK   X      |
            |    / \ IBRAHIM/ \    |
            |   /   \_______/   \  |
            |  /                \  |
            '----------------------'
        PHISHING EMAIL HEADER ANALYZER
    ____  __  ___________ __  __
   / __ \/ / / /  _/ ___// / / /
  / /_/ / /_/ // / \__ \/ /_/ /
 / ____/ __  // / ___/ / __  /
/_/   /_/ /_/___//____/_/ /_/
```

**Cyber Security Expert & Bug Hunter**

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-2.0.2-orange)
![Role](https://img.shields.io/badge/Cyber%20Security%20Expert%20%26%20Bug%20Hunter-red)
[![GitHub](https://img.shields.io/badge/GitHub-darkibrahim193--tech-black?logo=github)](https://github.com/darkibrahim193-tech)
[![Website](https://img.shields.io/badge/Website-darkibrahim193--tech.github.io-blue)](https://darkibrahim193-tech.github.io/)
[![Telegram](https://img.shields.io/badge/Telegram-%40Hunter__1B4H14-blue?logo=telegram)](https://t.me/Hunter_1B4H14)

```
Developer : DARK IBRAHIM
Title     : Cyber Security Expert & Bug Hunter
GitHub    : https://github.com/darkibrahim193-tech/dark-phishing-email-header-analyzer
Website   : https://darkibrahim193-tech.github.io/
Telegram  : https://t.me/Hunter_1B4H14
```

</div>

**PHISHING EMAIL HEADER ANALYZER** reads an email's headers — from a `.eml`
file or pasted text — and scores how likely the message is phishing,
**0–100 (grade A+ to F)** with a clear verdict. Read the headers. Catch the
phish — before you click.

## Features

| Area | What it does |
|------|--------------|
| Sender checks | From vs Reply-To / Return-Path domain mismatch, multiple From addresses, From domain with no dot |
| Display-name spoofing | `"PayPal" <attacker@freemail>` and display names that are a different email address |
| Authentication | SPF / DKIM / DMARC results from `Authentication-Results` — pass, fail, missing or weak results |
| Received chain | Missing chain, origin hop as a bare IP, origin hop that does not match the From domain, single-hop mail |
| Lookalike domains | Edit-distance check against well-known brands (paypa1.com, micros0ft.com) and punycode `xn--` homographs |
| Freemail trick | A mail that claims to be a company but comes from Gmail/Yahoo/Outlook and other free mailboxes |
| Message-ID & Date | Message-ID domain mismatch, missing Message-ID, future or unparsable Date |
| Subject | Pressure language — "urgent", "verify your account", "account suspended" |
| Scoring | Overall 0–100 + grade A+ to F, verdict SAFE / SUSPICIOUS / LIKELY PHISHING, every finding explained with what to do |
| Privacy | 100% offline — headers never leave your machine, no network lookups |
| Output | Colour console report, JSON report, JSON file output |
| Exit codes | `0` success — `1` file failure — `2` invalid input |

## Installation

```bash
git clone https://github.com/darkibrahim193-tech/dark-phishing-email-header-analyzer.git
cd dark-phishing-email-header-analyzer
bash install.sh
```

`install.sh` creates a virtual environment (`.venv`) and installs the
dependencies. On modern Kali/Debian, plain `pip install` is refused (PEP 668) —
that is why the installer uses a venv. Never use `--break-system-packages`.

Requires Python 3.9 or newer. Works on Linux (Kali Linux, Kali NetHunter,
Arch Linux), macOS and Windows.

## Usage

```bash
# Interactive menu
bash run.sh

# Analyse one .eml file
bash run.sh message.eml

# JSON report to stdout
bash run.sh message.eml --json

# Save the JSON report to a file
bash run.sh message.eml --output report.json

# Analyse pasted headers
bash run.sh --headers "From: ..."

# Several .eml files from a list (one path per line)
bash run.sh --file list.txt

# Built-in samples
bash run.sh --sample-phish
bash run.sh --sample-good
```

| Option | Description |
|--------|-------------|
| `FILE` | `.eml` file to analyse |
| `--headers TEXT` | Raw headers as one string |
| `--file FILE` | File with one `.eml` path per line |
| `--json` | Print the JSON report to stdout |
| `--output FILE` | Save the JSON report to a file |
| `--sample-phish` | Analyse the built-in phishing sample |
| `--sample-good` | Analyse the built-in legitimate sample |
| `--version` | Print the version (2.0.2) |
| `--help` | Show all options |

### Sample output

```text
╭─────────────────────── PHISHING EMAIL HEADER — RESULT ───────────────────────╮
│ From: "PayPal Security" <support@paypa1-secure.com>                          │
│ Subject: URGENT: Verify your account now - action required                   │
│ Score: 0/100   Grade F                                                       │
│ Verdict: LIKELY PHISHING — do not click or reply                             │
╰──────────────────────────────────────────────────────────────────────────────╯
┏━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity  ┃ Finding                                                          ┃
┡━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ HIGH      │ Reply-To domain (attacker-mail.net) differs from From domain     │
│ HIGH      │ Display name claims Paypal but the mail comes from ...           │
│ HIGH      │ SPF FAILED (fail) — the sender is not authorised ...             │
│ HIGH      │ DKIM FAILED (fail) — the sender is not authorised ...            │
│ HIGH      │ DMARC FAILED (fail) — the sender is not authorised ...           │
└───────────┴──────────────────────────────────────────────────────────────────┘
```

```json
{
  "tool": "DARK IBRAHIM PHISHING EMAIL HEADER ANALYZER",
  "version": "2.0.2",
  "from_domain": "paypa1-secure.com",
  "score": 0,
  "grade": "F",
  "verdict": "LIKELY PHISHING — do not click or reply",
  "auth": {"spf": "fail", "dkim": "fail", "dmarc": "fail"},
  "received_hops": 1
}
```

## How it works

1. The headers are parsed with Python's stdlib `email` parser — no external
   libraries, no network.
2. Each check adds a finding with a severity (CRITICAL −40, HIGH −25,
   MEDIUM −12, LOW −5). The score starts at 100 and only goes down.
3. The score maps to a grade (A+ ≥ 90, A ≥ 80, B ≥ 70, C ≥ 60, D ≥ 50,
   F < 50) and a verdict: **SAFE** (≥ 80), **SUSPICIOUS** (60–79),
   **LIKELY PHISHING** (< 60).
4. Lookalike domains are judged by edit distance (≤ 2 edits from a real
   brand domain) — not by a plain similarity ratio, which false-alarms on
   short domains.

## Limitations

- The tool reads **headers only** — it never opens links, attachments or
  the message body, so a phish hidden in the body alone will not be caught.
- Authentication results come from the `Authentication-Results` header your
  own mail server added; if your provider does not add one, SPF/DKIM/DMARC
  cannot be verified.
- A clean header score does not prove a mail is safe — always verify
  unexpected requests through another channel.
- Tests are automated (pytest) with local, hand-made headers only; no live
  mail server was used.

## License and disclaimer

Released under the [MIT License](LICENSE).

**Only analyse mail you received or are explicitly authorised to test.**
This tool is strictly for educational purposes and authorized penetration
testing only. DARK IBRAHIM is not responsible for any misuse.

---

<div align="center">

Made by **DARK IBRAHIM** - Cyber Security Expert & Bug Hunter - [GitHub](https://github.com/darkibrahim193-tech/dark-phishing-email-header-analyzer) - [Website](https://darkibrahim193-tech.github.io/) - [Telegram](https://t.me/Hunter_1B4H14)

</div>
