# Changelog

All notable changes to the PHISHING EMAIL HEADER ANALYZER are documented here.

## [2.0.2] - 2026-12-02 - Initial release

First public release.

### Added
- Header analysis for `.eml` files and pasted headers (file, stdin-style paste, `--file` lists).
- Checks: From vs Reply-To / Return-Path mismatch, display-name spoofing, SPF / DKIM / DMARC results, Received-chain origin, lookalike and punycode (homograph) domains, freemail sender pretending to be a company, Message-ID mismatch, odd Date, urgency words in Subject, multiple From addresses.
- Risk score 0–100 with grade A+ to F and verdict SAFE / SUSPICIOUS / LIKELY PHISHING.
- Colourful terminal report plus JSON report (`--json`, `--output`).
- Interactive numbered menu (narrow-screen friendly) and CLI mode.
- Built-in phishing and legitimate sample headers (`--sample-phish`, `--sample-good`).
- 100% offline — headers never leave the machine. No network lookups.
- Bash wrappers: `run.sh` and `install.sh` (venv-based, PEP 668 aware).

## Notes
- Version 2.0.2 is a one-time release version chosen by DARK IBRAHIM for this tool.
- Tests are automated (pytest) with mocked/local inputs only.
