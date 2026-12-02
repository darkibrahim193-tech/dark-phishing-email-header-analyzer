#!/usr/bin/env python3
"""
DARK IBRAHIM PHISHING EMAIL HEADER ANALYZER v2.0.2
===================================================
Reads an email's headers (.eml file or pasted text) and scores
how likely the message is phishing — 0-100 (grade A+ to F).

What it checks (all offline — headers never leave your machine):
  * From vs Reply-To / Return-Path domain mismatch
  * Display-name spoofing ("PayPal" <attacker@freemail>)
  * SPF / DKIM / DMARC results in Authentication-Results
  * Received-chain hops (origin hop vs From domain)
  * Lookalike / homograph domains (paypa1.com, micros0ft.com, xn--)
  * Freemail sender pretending to be a company
  * Message-ID domain mismatch, odd Date, multiple From addresses

Usage:
    python3 main.py                        # interactive menu
    python3 main.py message.eml            # analyse one .eml file
    python3 main.py message.eml --json     # JSON report to stdout
    python3 main.py --headers "From: ..." # analyse pasted headers
    python3 main.py --file list.txt        # one .eml path per line
    python3 main.py --sample-phish         # built-in phishing sample
    python3 main.py --sample-good          # built-in legitimate sample
    python3 main.py --version              # print 2.0.2

Only analyse mail you received or are authorised to test. This tool
is strictly for educational purposes and authorized testing only.
"""

__version__ = "2.0.2"
__author__ = "DARK IBRAHIM"

import argparse
import email
import json
import re
import sys
from email import policy
from email.utils import getaddresses, parseaddr, parsedate_to_datetime

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from pyfiglet import figlet_format

console = Console()

MAX_INPUT_BYTES = 1_000_000  # 1 MB of headers is far more than enough

# An envelope — drawn above the big title (max ~69 cols).
ENVELOPE = r"""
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
"""


def show_banner():
    """Beautiful ASCII banner: envelope + big slant title."""
    console.print(f"[bold amber]{ENVELOPE}[/bold amber]")
    console.print(f"[bold cyan]{figlet_format('PHISH', font='slant')}[/bold cyan]")
    console.print("[bold white]  [ EMAIL HEADER ANALYZER ][/bold white]")
    console.print("[cyan]  Read the headers. Catch the phish — before you click.[/cyan]")
    console.print(f"[dim]  v{__version__} by DARK IBRAHIM[/dim]\n")


# ------------------------------------------------------------------ constants

FREEMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "outlook.com",
    "hotmail.com", "live.com", "msn.com", "protonmail.com", "proton.me",
    "mail.com", "mail.ru", "yandex.com", "yandex.ru", "gmx.com", "gmx.net",
    "aol.com", "icloud.com", "zoho.com", "tutanota.com", "fastmail.com",
}

# brand name -> its real domains. Used for lookalike + display-name checks.
BRAND_DOMAINS = {
    "paypal": {"paypal.com"},
    "google": {"google.com", "gmail.com"},
    "microsoft": {"microsoft.com", "outlook.com", "live.com", "hotmail.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.co.uk"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"},
    "chase": {"chase.com", "jpmorganchase.com"},
    "bank of america": {"bankofamerica.com"},
    "wells fargo": {"wellsfargo.com"},
    "hsbc": {"hsbc.com"},
    "barclays": {"barclays.com", "barclays.co.uk"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
}

URGENCY_WORDS = (
    "urgent", "verify your account", "account suspended", "action required",
    "confirm your identity", "password expires", "unusual activity",
    "limited time", "click here to verify", "your account will be closed",
)

SEVERITY_POINTS = {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 12, "LOW": 5}


# ------------------------------------------------------------------ validation

def validate_input_text(raw):
    """Validate pasted/file header text. Returns the stripped text."""
    if raw is None:
        raise ValueError("No headers given.")
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise ValueError("Headers must be plain text (UTF-8) — not binary data.")
    text = raw.strip()
    if not text:
        raise ValueError("No headers given — the input is empty.")
    if len(text.encode("utf-8")) > MAX_INPUT_BYTES:
        raise ValueError("Headers are too large (max 1 MB).")
    if "\x00" in text:
        raise ValueError("Headers contain NUL bytes — not a valid email.")
    return text


def read_file(path):
    """Read a .eml / header file. Returns its text."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_INPUT_BYTES + 1)
    except FileNotFoundError:
        raise ValueError(f"File not found: {path}")
    except IsADirectoryError:
        raise ValueError(f"Not a file: {path}")
    except OSError as exc:
        raise ValueError(f"Cannot read {path}: {exc}")
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError("File is too large (max 1 MB).")
    return validate_input_text(data)


# ------------------------------------------------------------------ parsing

def parse_headers(text):
    """Parse raw header text with the stdlib email parser.

    Returns a dict: lower-cased header name -> list of values (in order).
    """
    text = validate_input_text(text)
    msg = email.message_from_string(text, policy=policy.compat32)
    headers = {}
    for name, value in msg.raw_items():
        headers.setdefault(name.lower(), []).append(str(value))
    return headers


def first(headers, name):
    """First value of a header, or None."""
    values = headers.get(name.lower())
    return values[0] if values else None


def address_domain(addr_text):
    """Domain part of an address header value, or None."""
    if not addr_text:
        return None
    _name, addr = parseaddr(addr_text)
    if "@" not in addr:
        return None
    domain = addr.rsplit("@", 1)[1].strip().lower().rstrip(".")
    return domain or None


def display_name(addr_text):
    """Display name of an address header value, or ''."""
    if not addr_text:
        return ""
    name, _addr = parseaddr(addr_text)
    return (name or "").strip()


def parse_auth_results(headers):
    """Parse Authentication-Results headers.

    Returns {'spf': 'pass'|'fail'|..., 'dkim': ..., 'dmarc': ...}
    with 'missing' when a mechanism is not mentioned at all.
    """
    results = {}
    for raw in headers.get("authentication-results", []):
        low = raw.lower()
        for mech in ("spf", "dkim", "dmarc"):
            if mech in results:
                continue
            match = re.search(rf"\b{mech}\s*=\s*([a-z]+)", low)
            if match:
                results[mech] = match.group(1)
    for mech in ("spf", "dkim", "dmarc"):
        results.setdefault(mech, "missing")
    return results


def received_hops(headers):
    """Parse Received headers into a list of hop dicts (top first).

    Each hop: {'from': host or None, 'by': host or None, 'raw': text}.
    The LAST hop in the list is the origin hop (closest to the sender).
    """
    hops = []
    for raw in headers.get("received", []):
        hop = {"from": None, "by": None, "raw": raw}
        m = re.search(r"\bfrom\s+([^\s\(;]+)", raw, re.IGNORECASE)
        if m:
            hop["from"] = m.group(1).strip("[]").lower()
        m = re.search(r"\bby\s+([^\s\(;]+)", raw, re.IGNORECASE)
        if m:
            hop["by"] = m.group(1).strip("[]").lower()
        hops.append(hop)
    return hops


def origin_host(headers):
    """The host the mail claims to come from (last Received 'from')."""
    hops = received_hops(headers)
    if not hops:
        return None
    return hops[-1]["from"]


def looks_like_ip(host):
    """True if the host is a bare IPv4/IPv6 literal."""
    if not host:
        return False
    host = host.strip("[]")
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host)) or ":" in host


def find_brand(text):
    """Return the brand name found in text (lower-cased), or None."""
    low = (text or "").lower()
    for brand in BRAND_DOMAINS:
        if brand in low:
            return brand
    return None


# ------------------------------------------------------------------ checks

def _finding(severity, code, message, advice=""):
    return {"severity": severity, "code": code, "message": message, "advice": advice}


def check_sender(headers):
    """From / Reply-To / Return-Path consistency checks."""
    findings = []
    from_raw = first(headers, "from")
    if not from_raw:
        findings.append(_finding(
            "CRITICAL", "NO_FROM",
            "No From header at all — a real mail server always sets one.",
            "Do not trust this message; treat it as phishing."))
        return findings, None
    from_domain = address_domain(from_raw)
    if not from_domain:
        findings.append(_finding(
            "CRITICAL", "BAD_FROM",
            f"From header has no usable address: {from_raw[:80]!r}",
            "Do not trust this message; treat it as phishing."))
        return findings, None
    if "." not in from_domain:
        findings.append(_finding(
            "HIGH", "FROM_NO_TLD",
            f"From domain has no dot: {from_domain}",
            "Real senders use a full domain (name@company.com)."))
    # Multiple From addresses = classic spoof trick.
    from_values = headers.get("from", [])
    addrs = [a for _n, a in getaddresses(from_values) if a]
    if len(addrs) > 1:
        findings.append(_finding(
            "HIGH", "MULTI_FROM",
            f"Multiple From addresses ({len(addrs)}) — a spoofing trick.",
            "A legitimate mail has exactly one From address."))
    reply_domain = address_domain(first(headers, "reply-to"))
    if reply_domain and reply_domain != from_domain:
        findings.append(_finding(
            "HIGH", "REPLY_TO_MISMATCH",
            f"Reply-To domain ({reply_domain}) differs from "
            f"From domain ({from_domain}).",
            "Replies would go to the attacker's inbox, not the sender's."))
    return_domain = address_domain(first(headers, "return-path"))
    if return_domain and return_domain != from_domain:
        findings.append(_finding(
            "MEDIUM", "RETURN_PATH_MISMATCH",
            f"Return-Path domain ({return_domain}) differs from "
            f"From domain ({from_domain}).",
            "Bounces would go elsewhere — common in spoofed mail."))
    return findings, from_domain


def check_display_name(headers, from_domain):
    """Display-name spoofing: 'PayPal' <attacker@freemail>."""
    findings = []
    from_raw = first(headers, "from")
    if not from_raw or not from_domain:
        return findings
    name = display_name(from_raw)
    if not name:
        return findings
    _n, addr = parseaddr(from_raw)
    # Display name itself is a different email address.
    if "@" in name and name.lower() != addr.lower():
        findings.append(_finding(
            "HIGH", "DISPLAY_NAME_EMAIL",
            f"Display name looks like a different address: {name!r} "
            f"but the real sender is {addr}.",
            "The name shown is not who sent the mail — check the real address."))
        return findings
    brand = find_brand(name)
    if brand:
        real = BRAND_DOMAINS[brand]
        if from_domain not in real:
            findings.append(_finding(
                "HIGH", "DISPLAY_NAME_SPOOF",
                f"Display name claims {brand.title()} but the mail comes "
                f"from {from_domain}.",
                f"A real {brand.title()} mail comes from "
                f"{sorted(real)[0]}, not {from_domain}."))
    return findings


def check_auth(headers):
    """SPF / DKIM / DMARC results from Authentication-Results."""
    findings = []
    auth = parse_auth_results(headers)
    if "authentication-results" not in headers:
        findings.append(_finding(
            "MEDIUM", "NO_AUTH_RESULTS",
            "No Authentication-Results header — SPF/DKIM/DMARC could not "
            "be verified at all.",
            "Ask the sender's mail provider to publish SPF, DKIM and DMARC."))
        return findings, auth
    for mech in ("spf", "dkim", "dmarc"):
        result = auth[mech]
        if result == "pass":
            findings.append(_finding(
                "OK", f"{mech.upper()}_PASS", f"{mech.upper()} passed."))
        elif result in ("fail", "permerror"):
            findings.append(_finding(
                "HIGH", f"{mech.upper()}_FAIL",
                f"{mech.upper()} FAILED ({result}) — the sender is not "
                "authorised to send for this domain.",
                "A failed authentication check is a strong phishing sign."))
        elif result == "missing":
            findings.append(_finding(
                "MEDIUM", f"{mech.upper()}_MISSING",
                f"No {mech.upper()} result in Authentication-Results.",
                f"Publish/check {mech.upper()} for this domain."))
        else:  # softfail, neutral, temperror, none, policy, etc.
            findings.append(_finding(
                "LOW", f"{mech.upper()}_{result.upper()}",
                f"{mech.upper()} result is {result} — not a clean pass.",
                "Treat with caution; check the other results too."))
    return findings, auth


def check_received(headers, from_domain):
    """Received-chain checks: missing chain, IP origin, origin mismatch."""
    findings = []
    hops = received_hops(headers)
    if not hops:
        findings.append(_finding(
            "MEDIUM", "NO_RECEIVED",
            "No Received headers — the mail's route cannot be traced.",
            "Real mail always carries Received hops from each server."))
        return findings
    origin = hops[-1]["from"]
    if origin:
        if looks_like_ip(origin):
            findings.append(_finding(
                "MEDIUM", "ORIGIN_IS_IP",
                f"Origin hop is a bare IP ({origin}) instead of a hostname.",
                "Legitimate servers introduce themselves by hostname."))
        elif from_domain and origin.endswith(from_domain):
            findings.append(_finding(
                "OK", "ORIGIN_MATCHES",
                f"Origin hop ({origin}) matches the From domain."))
        elif from_domain:
            origin_domain = origin.split(".", 1)[-1] if "." in origin else origin
            if origin_domain != from_domain and not origin.endswith(from_domain):
                findings.append(_finding(
                    "LOW", "ORIGIN_DIFFERS",
                    f"Origin hop ({origin}) is not from the From domain "
                    f"({from_domain}).",
                    "Not proof of phishing alone — relays and providers "
                    "differ — but note it with the other findings."))
    if len(hops) == 1:
        findings.append(_finding(
            "LOW", "SINGLE_HOP",
            "Only one Received hop — mail normally passes more servers.",
            "A single hop can mean the headers were forged."))
    return findings


def levenshtein(a, b):
    """Small edit-distance helper (stdlib only)."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def check_lookalike(from_domain):
    """Lookalike / homograph domain: paypa1.com, micros0ft.com, xn--.

    A domain is a lookalike when it is within 2 edits of a real brand
    domain, or when it contains a brand name with extra characters
    (paypal-secure.com). Plain similarity ratios are NOT used — short
    domains such as example.com score high against apple.com by ratio
    alone, which would be a false positive.
    """
    findings = []
    if not from_domain:
        return findings
    if from_domain.startswith("xn--") or ".xn--" in from_domain:
        findings.append(_finding(
            "HIGH", "PUNYCODE_DOMAIN",
            f"From domain uses punycode (xn--): {from_domain} — a classic "
            "homograph trick that hides lookalike letters.",
            "Copy the address and inspect every character before trusting it."))
        return findings
    for brand, real_domains in BRAND_DOMAINS.items():
        for real in real_domains:
            if from_domain == real:
                return findings  # the real domain — fine
            distance = levenshtein(from_domain, real)
            brand_in_domain = brand.replace(" ", "") in from_domain.replace("-", "")
            if distance <= 2 or (brand_in_domain and from_domain != real):
                findings.append(_finding(
                    "HIGH", "LOOKALIKE_DOMAIN",
                    f"From domain {from_domain} looks like the real "
                    f"{real} (edit distance {distance}).",
                    "Check every letter of the domain — attackers swap "
                    "letters (rn for m, 1 for l, 0 for o)."))
                return findings
    return findings


def check_freemail(headers, from_domain):
    """Freemail sender pretending to be a company."""
    findings = []
    if not from_domain or from_domain not in FREEMAIL_DOMAINS:
        return findings
    name = display_name(first(headers, "from"))
    subject = (first(headers, "subject") or "")
    brand = find_brand(name) or find_brand(subject)
    if brand:
        findings.append(_finding(
            "HIGH", "FREEMAIL_COMPANY",
            f"Mail claims to be {brand.title()} but comes from a free "
            f"mailbox ({from_domain}).",
            f"A real {brand.title()} never mails customers from "
            f"{from_domain}."))
    return findings


def check_message_id(headers, from_domain):
    """Message-ID domain should match the From domain (loosely)."""
    findings = []
    mid = first(headers, "message-id")
    if not mid:
        findings.append(_finding(
            "LOW", "NO_MESSAGE_ID",
            "No Message-ID header — unusual for real mail.",
            "Most mail servers add a Message-ID automatically."))
        return findings
    m = re.search(r"@([^>\s]+)", mid)
    if m:
        mid_domain = m.group(1).lower().rstrip(".")
        if from_domain and mid_domain != from_domain \
                and not mid_domain.endswith("." + from_domain) \
                and not from_domain.endswith("." + mid_domain):
            findings.append(_finding(
                "MEDIUM", "MESSAGE_ID_MISMATCH",
                f"Message-ID domain ({mid_domain}) differs from From "
                f"domain ({from_domain}).",
                "The message may have been created elsewhere and relabelled."))
    return findings


def check_date(headers):
    """Odd Date header: in the future, or unparsable."""
    findings = []
    raw = first(headers, "date")
    if not raw:
        findings.append(_finding(
            "LOW", "NO_DATE", "No Date header.",
            "Real mail always carries a Date."))
        return findings
    try:
        from datetime import datetime, timezone
        dt = parsedate_to_datetime(raw)
        if dt is None:
            raise ValueError("unparsable")
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        if (dt - now).days >= 1:
            findings.append(_finding(
                "MEDIUM", "FUTURE_DATE",
                f"Date is in the future: {raw.strip()[:60]}.",
                "Future-dated mail is a common forgery trick."))
        elif (now - dt).days > 3650:
            findings.append(_finding(
                "LOW", "VERY_OLD_DATE",
                f"Date is over 10 years old: {raw.strip()[:60]}.",
                "Very old dates are unusual — check the mail is genuine."))
    except (ValueError, TypeError, OverflowError):
        findings.append(_finding(
            "LOW", "BAD_DATE",
            f"Date header cannot be parsed: {raw.strip()[:60]!r}.",
            "A forged or broken Date header is a small warning sign."))
    return findings


def check_subject(headers):
    """Urgency / pressure words in the Subject (weak signal only)."""
    findings = []
    subject = (first(headers, "subject") or "").lower()
    hits = [w for w in URGENCY_WORDS if w in subject]
    if hits:
        findings.append(_finding(
            "LOW", "URGENCY_SUBJECT",
            f"Subject uses pressure language: {', '.join(hits)}.",
            "Phishing often rushes you — slow down and verify elsewhere."))
    return findings


# ------------------------------------------------------------------ scoring

def grade_for(score):
    """Grade A+..F for a 0-100 score."""
    if score >= 90:
        return "A+"
    if score >= 80:
        return "A"
    if score >= 70:
        return "B"
    if score >= 60:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def verdict_for(score, findings):
    """Verdict from the score. A CRITICAL finding caps the verdict."""
    has_critical = any(f["severity"] == "CRITICAL" for f in findings)
    if score >= 80 and not has_critical:
        return "SAFE — headers look legitimate"
    if score >= 60:
        return "SUSPICIOUS — verify before trusting"
    return "LIKELY PHISHING — do not click or reply"


def analyze(text):
    """Full analysis. Returns a report dict."""
    headers = parse_headers(text)
    findings = []
    from_domain = None

    sender_findings, from_domain = check_sender(headers)
    findings.extend(sender_findings)
    findings.extend(check_display_name(headers, from_domain))
    auth_findings, auth = check_auth(headers)
    findings.extend(auth_findings)
    findings.extend(check_received(headers, from_domain))
    findings.extend(check_lookalike(from_domain))
    findings.extend(check_freemail(headers, from_domain))
    findings.extend(check_message_id(headers, from_domain))
    findings.extend(check_date(headers))
    findings.extend(check_subject(headers))

    real_findings = [f for f in findings if f["severity"] != "OK"]
    score = 100
    for f in real_findings:
        score -= SEVERITY_POINTS.get(f["severity"], 0)
    score = max(0, score)

    return {
        "tool": "DARK IBRAHIM PHISHING EMAIL HEADER ANALYZER",
        "version": __version__,
        "from_domain": from_domain,
        "from": first(headers, "from"),
        "reply_to": first(headers, "reply-to"),
        "subject": first(headers, "subject"),
        "auth": auth,
        "received_hops": len(received_hops(headers)),
        "score": score,
        "grade": grade_for(score),
        "verdict": verdict_for(score, real_findings),
        "findings": findings,
    }


# ------------------------------------------------------------------ samples

SAMPLE_GOOD = """From: "GitHub" <noreply@github.com>
Reply-To: "GitHub" <noreply@github.com>
Return-Path: <noreply@github.com>
To: user@example.com
Subject: [GitHub] Your security alert
Date: Mon, 01 Dec 2026 10:00:00 +0000
Message-ID: <abc123@mail.github.com>
Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=github.com; dkim=pass header.d=github.com; dmarc=pass header.from=github.com
Received: from mail.github.com (mail.github.com [192.0.2.10]) by mx.example.com with ESMTPS
Received: from out-1.github.com (out-1.github.com [192.0.2.11]) by mail.github.com with ESMTPS
X-Mailer: GitHub Mailer
"""

SAMPLE_PHISH = """From: "PayPal Security" <support@paypa1-secure.com>
Reply-To: "PayPal Support" <helpdesk@attacker-mail.net>
Return-Path: <bounce@attacker-mail.net>
To: victim@example.com
Subject: URGENT: Verify your account now - action required
Date: Tue, 02 Dec 2026 12:00:00 +0000
Message-ID: <xyz999@attacker-mail.net>
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=paypa1-secure.com; dkim=fail header.d=paypa1-secure.com; dmarc=fail header.from=paypa1-secure.com
Received: from attacker-mail.net (attacker-mail.net [203.0.113.77]) by mx.example.com with ESMTPS
X-Mailer: CheapMailer 1.0
"""


# ------------------------------------------------------------------ reporting

SEVERITY_STYLE = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "dim",
    "OK": "green",
}


def show_report(report):
    """Colourful console report (narrow-screen friendly)."""
    show_banner()
    score, grade = report["score"], report["grade"]
    colour = "green" if score >= 80 else "yellow" if score >= 60 else "red"
    console.print(Panel(
        f"[bold white]From:[/bold white] {report['from'] or '—'}\n"
        f"[bold white]Subject:[/bold white] {report['subject'] or '—'}\n"
        f"[bold white]Score:[/bold white] [{colour}]{score}/100   "
        f"Grade {grade}[/{colour}]\n"
        f"[bold white]Verdict:[/bold white] [{colour}]{report['verdict']}[/{colour}]",
        title="[bold]PHISHING EMAIL HEADER — RESULT[/bold]",
        border_style=colour,
    ))
    table = Table(title="Findings", show_lines=False)
    table.add_column("Severity", style="bold", width=9)
    table.add_column("Finding")
    for f in report["findings"]:
        style = SEVERITY_STYLE.get(f["severity"], "")
        table.add_row(f"[{style}]{f['severity']}[/{style}]", f["message"])
    console.print(table)
    console.print("[dim]Only analyse mail you received or are authorised to "
                  "test. Headers stay on your machine.[/dim]\n")


def report_json(report):
    """JSON report (findings without the OK rows, for compactness)."""
    data = dict(report)
    data["findings"] = [f for f in report["findings"] if f["severity"] != "OK"]
    return json.dumps(data, indent=2, ensure_ascii=False)


# ------------------------------------------------------------------ menu / CLI

MENU = """
[01] Analyse a .eml file
[02] Paste headers (end with a blank line)
[03] Sample: phishing mail
[04] Sample: legitimate mail
[05] About this tool
[00] Exit
"""


def menu():
    """Interactive numbered menu (all numbers visible on narrow screens)."""
    while True:
        show_banner()
        console.print(MENU)
        choice = console.input("[bold cyan]Choose [00-05]: [/bold cyan]").strip()
        if choice in ("00", "0", "q", "exit"):
            console.print("[dim]Stay safe. — DARK IBRAHIM[/dim]")
            return
        try:
            if choice == "01":
                path = console.input("Path to .eml file: ").strip()
                run_text(read_file(path))
            elif choice == "02":
                console.print("Paste the headers, then press Enter on an "
                              "empty line:")
                lines = []
                while True:
                    line = input()
                    if line == "":
                        break
                    lines.append(line)
                run_text("\n".join(lines))
            elif choice == "03":
                run_text(SAMPLE_PHISH)
            elif choice == "04":
                run_text(SAMPLE_GOOD)
            elif choice == "05":
                show_about()
            else:
                console.print("[red]Unknown choice — pick 00-05.[/red]")
        except ValueError as exc:
            console.print(f"[red]Error: {exc}[/red]")
        console.input("[dim]Press Enter to continue...[/dim]")


def show_about():
    console.print(Panel(
        f"[bold]PHISHING EMAIL HEADER ANALYZER v{__version__}[/bold]\n"
        "Developer: DARK IBRAHIM — Cyber Security Expert & Bug Hunter\n"
        "GitHub: https://github.com/darkibrahim193-tech/"
        "dark-phishing-email-header-analyzer\n"
        "Website: https://darkibrahim193-tech.github.io/\n"
        "Telegram: https://t.me/Hunter_1B4H14\n\n"
        "Reads only the headers of an email and scores how likely it is\n"
        "phishing. 100% offline — nothing is sent anywhere.\n"
        "For education and authorised testing only.",
        title="About", border_style="cyan",
    ))


def run_text(text, as_json=False, output=None):
    """Analyse text and print the report (or JSON). Returns the report."""
    report = analyze(text)
    if as_json:
        out = report_json(report)
        if output:
            with open(output, "w", encoding="utf-8") as fh:
                fh.write(out + "\n")
            console.print(f"[green]JSON report saved to {output}[/green]")
        else:
            print(out)
    else:
        show_report(report)
        if output:
            with open(output, "w", encoding="utf-8") as fh:
                fh.write(report_json(report) + "\n")
            console.print(f"[green]JSON report saved to {output}[/green]")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="DARK IBRAHIM Phishing Email Header Analyzer v2.0.2 — "
                    "score email headers for phishing signs (offline).")
    parser.add_argument("input", nargs="?", help=".eml file to analyse")
    parser.add_argument("--file", help="file with one .eml path per line")
    parser.add_argument("--headers", help="raw headers as one string")
    parser.add_argument("--json", action="store_true",
                        help="print the JSON report")
    parser.add_argument("--output", help="save the JSON report to a file")
    parser.add_argument("--sample-phish", action="store_true",
                        help="analyse the built-in phishing sample")
    parser.add_argument("--sample-good", action="store_true",
                        help="analyse the built-in legitimate sample")
    parser.add_argument("--version", action="store_true",
                        help="print the version")
    args = parser.parse_args(argv)

    if args.version:
        print(__version__)
        return 0
    try:
        if args.sample_phish:
            run_text(SAMPLE_PHISH, args.json, args.output)
        elif args.sample_good:
            run_text(SAMPLE_GOOD, args.json, args.output)
        elif args.headers:
            run_text(args.headers, args.json, args.output)
        elif args.file:
            paths = [p.strip() for p in read_file(args.file).splitlines()
                     if p.strip()]
            if not paths:
                console.print("[red]Error: --file list is empty.[/red]")
                return 2
            for path in paths:
                run_text(read_file(path), args.json, args.output)
        elif args.input:
            run_text(read_file(args.input), args.json, args.output)
        else:
            menu()
    except ValueError as exc:
        console.print(f"[red]Error: {exc}[/red]")
        return 2
    except KeyboardInterrupt:
        console.print("\n[dim]Interrupted.[/dim]")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
