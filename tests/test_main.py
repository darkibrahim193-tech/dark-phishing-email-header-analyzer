"""Tests for the Phishing Email Header Analyzer v2.0.2.

All tests use local, hand-made header strings — no network, no real mail.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import main as m


def hdr(**kw):
    """Build a minimal header block from keyword args."""
    lines = []
    for key, value in kw.items():
        lines.append(f"{key}: {value}")
    return "\n".join(lines) + "\n"


BASE_GOOD = {
    "From": '"Example Team" <team@example.com>',
    "Reply-To": '"Example Team" <team@example.com>',
    "Return-Path": "<team@example.com>",
    "To": "user@victim.com",
    "Subject": "Your monthly report",
    "Date": "Mon, 01 Dec 2026 10:00:00 +0000",
    "Message-ID": "<abc@example.com>",
    "Authentication-Results": "mx.victim.com; spf=pass smtp.mailfrom=example.com; "
                              "dkim=pass header.d=example.com; "
                              "dmarc=pass header.from=example.com",
    "Received": "from mail.example.com (mail.example.com [192.0.2.10]) "
                "by mx.victim.com with ESMTPS",
}


def codes(report, severity=None):
    out = [f["code"] for f in report["findings"]]
    if severity:
        out = [f["code"] for f in report["findings"]
               if f["severity"] == severity]
    return out


# ---------------------------------------------------------------- parsing

def test_parse_headers_basic():
    h = m.parse_headers(hdr(From="a@example.com", Subject="Hi"))
    assert h["from"] == ["a@example.com"]
    assert h["subject"] == ["Hi"]


def test_parse_headers_received_order():
    h = m.parse_headers("Received: from first\nReceived: from second\n")
    assert h["received"] == ["from first", "from second"]


def test_validate_empty_raises():
    with pytest.raises(ValueError):
        m.validate_input_text("   ")


def test_validate_binary_raises():
    with pytest.raises(ValueError):
        m.validate_input_text(b"\xff\xfe\x00binary")


def test_validate_nul_raises():
    with pytest.raises(ValueError):
        m.validate_input_text("From: a@b.com\x00")


def test_address_domain():
    assert m.address_domain('"Boss" <boss@company.com>') == "company.com"
    assert m.address_domain("plain@EXAMPLE.com") == "example.com"


def test_address_domain_none():
    assert m.address_domain("") is None
    assert m.address_domain("no-at-sign") is None


def test_display_name():
    assert m.display_name('"PayPal" <x@y.com>') == "PayPal"
    assert m.display_name("x@y.com") == ""


def test_parse_auth_all_pass():
    auth = m.parse_auth_results(m.parse_headers(hdr(**BASE_GOOD)))
    assert auth == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}


def test_parse_auth_missing():
    auth = m.parse_auth_results(m.parse_headers(hdr(From="a@b.com")))
    assert auth["spf"] == "missing" and auth["dkim"] == "missing"


def test_parse_auth_fail():
    text = hdr(**{**BASE_GOOD,
                  "Authentication-Results": "mx; spf=fail; dkim=none; dmarc=fail"})
    auth = m.parse_auth_results(m.parse_headers(text))
    assert auth["spf"] == "fail"
    assert auth["dkim"] == "none"
    assert auth["dmarc"] == "fail"


def test_received_hops_origin():
    text = ("Received: from relay.example.net by mx.victim.com\n"
            "Received: from mail.example.com by relay.example.net\n")
    hops = m.received_hops(m.parse_headers(text))
    assert len(hops) == 2
    assert m.origin_host(m.parse_headers(text)) == "mail.example.com"


def test_received_no_hops():
    assert m.received_hops(m.parse_headers(hdr(From="a@b.com"))) == []


# ---------------------------------------------------------------- checks

def test_good_mail_clean():
    report = m.analyze(hdr(**BASE_GOOD))
    assert "HIGH" not in [f["severity"] for f in report["findings"]]
    assert "CRITICAL" not in [f["severity"] for f in report["findings"]]
    assert report["score"] >= 80
    assert report["verdict"].startswith("SAFE")


def test_reply_to_mismatch():
    text = hdr(**{**BASE_GOOD, "Reply-To": "help@evil.net"})
    assert "REPLY_TO_MISMATCH" in codes(m.analyze(text), "HIGH")


def test_no_from_critical():
    text = hdr(Subject="hello", Date="Mon, 01 Dec 2026 10:00:00 +0000")
    report = m.analyze(text)
    assert "NO_FROM" in codes(report, "CRITICAL")
    assert report["score"] <= 60


def test_multi_from():
    text = hdr(**BASE_GOOD) + "From: second@evil.net\n"
    assert "MULTI_FROM" in codes(m.analyze(text), "HIGH")


def test_display_name_spoof():
    text = hdr(**{**BASE_GOOD,
                  "From": '"PayPal" <support@evil.net>',
                  "Reply-To": '"PayPal" <support@evil.net>',
                  "Return-Path": "<support@evil.net>"})
    assert "DISPLAY_NAME_SPOOF" in codes(m.analyze(text), "HIGH")


def test_display_name_email():
    text = hdr(**{**BASE_GOOD,
                  "From": '"admin@paypal.com" <support@evil.net>',
                  "Reply-To": '"x" <support@evil.net>',
                  "Return-Path": "<support@evil.net>"})
    assert "DISPLAY_NAME_EMAIL" in codes(m.analyze(text), "HIGH")


def test_auth_fail_high():
    text = hdr(**{**BASE_GOOD,
                  "Authentication-Results": "mx; spf=fail; dkim=fail; dmarc=fail"})
    report = m.analyze(text)
    assert "SPF_FAIL" in codes(report, "HIGH")
    assert "DKIM_FAIL" in codes(report, "HIGH")
    assert "DMARC_FAIL" in codes(report, "HIGH")


def test_no_auth_results_medium():
    data = {k: v for k, v in BASE_GOOD.items()
            if k != "Authentication-Results"}
    assert "NO_AUTH_RESULTS" in codes(m.analyze(hdr(**data)), "MEDIUM")


def test_lookalike_paypal():
    text = hdr(**{**BASE_GOOD, "From": '"PayPal" <noreply@paypa1.com>'})
    assert "LOOKALIKE_DOMAIN" in codes(m.analyze(text), "HIGH")


def test_lookalike_punycode():
    text = hdr(**{**BASE_GOOD, "From": '"Apple" <noreply@xn--pple-43d.com>'})
    assert "PUNYCODE_DOMAIN" in codes(m.analyze(text), "HIGH")


def test_lookalike_clean():
    assert m.check_lookalike("paypal.com") == []
    assert m.check_lookalike("example.com") == []


def test_freemail_company():
    text = hdr(**{**BASE_GOOD,
                  "From": '"Microsoft Support" <helpdesk@gmail.com>',
                  "Reply-To": '"x" <helpdesk@gmail.com>',
                  "Return-Path": "<helpdesk@gmail.com>"})
    assert "FREEMAIL_COMPANY" in codes(m.analyze(text), "HIGH")


def test_message_id_mismatch():
    text = hdr(**{**BASE_GOOD, "Message-ID": "<abc@evil.net>"})
    assert "MESSAGE_ID_MISMATCH" in codes(m.analyze(text), "MEDIUM")


def test_message_id_missing():
    data = {k: v for k, v in BASE_GOOD.items() if k != "Message-ID"}
    assert "NO_MESSAGE_ID" in codes(m.analyze(hdr(**data)), "LOW")


def test_future_date():
    text = hdr(**{**BASE_GOOD, "Date": "Mon, 01 Dec 2031 10:00:00 +0000"})
    assert "FUTURE_DATE" in codes(m.analyze(text), "MEDIUM")


def test_bad_date():
    text = hdr(**{**BASE_GOOD, "Date": "not a date at all"})
    assert "BAD_DATE" in codes(m.analyze(text), "LOW")


def test_urgency_subject():
    text = hdr(**{**BASE_GOOD,
                  "Subject": "URGENT: your account will be closed"})
    assert "URGENCY_SUBJECT" in codes(m.analyze(text), "LOW")


def test_origin_ip():
    text = hdr(**{**BASE_GOOD,
                  "Received": "from [203.0.113.5] by mx.victim.com"})
    assert "ORIGIN_IS_IP" in codes(m.analyze(text), "MEDIUM")


def test_single_hop_low():
    assert "SINGLE_HOP" in codes(m.analyze(hdr(**BASE_GOOD)), "LOW")


def test_no_received_medium():
    data = {k: v for k, v in BASE_GOOD.items() if k != "Received"}
    assert "NO_RECEIVED" in codes(m.analyze(hdr(**data)), "MEDIUM")


# ---------------------------------------------------------------- scoring

def test_grade_boundaries():
    assert m.grade_for(95) == "A+"
    assert m.grade_for(85) == "A"
    assert m.grade_for(75) == "B"
    assert m.grade_for(65) == "C"
    assert m.grade_for(55) == "D"
    assert m.grade_for(10) == "F"


def test_verdicts():
    assert m.verdict_for(90, []).startswith("SAFE")
    assert m.verdict_for(70, []).startswith("SUSPICIOUS")
    assert m.verdict_for(30, []).startswith("LIKELY PHISHING")
    critical = [{"severity": "CRITICAL"}]
    assert not m.verdict_for(95, critical).startswith("SAFE")


def test_analyze_good_sample():
    report = m.analyze(m.SAMPLE_GOOD)
    assert report["score"] == 100
    assert report["grade"] == "A+"
    assert report["verdict"].startswith("SAFE")


def test_analyze_phish_sample():
    report = m.analyze(m.SAMPLE_PHISH)
    assert report["score"] < 60
    assert report["grade"] == "F"
    assert report["verdict"].startswith("LIKELY PHISHING")


def test_score_floor_zero():
    text = hdr(**{**BASE_GOOD,
                  "From": '"PayPal" <x@xn--pple-43d.com>',
                  "Reply-To": "y@evil.net",
                  "Return-Path": "<y@evil.net>",
                  "Authentication-Results": "mx; spf=fail; dkim=fail; dmarc=fail"})
    assert m.analyze(text)["score"] == 0


# ---------------------------------------------------------------- CLI / files

def test_read_file_missing():
    with pytest.raises(ValueError, match="not found"):
        m.read_file("/tmp/does-not-exist-12345.eml")


def test_main_version(capsys):
    assert m.main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == "2.0.2"


def test_main_missing_file_returns_2(capsys):
    assert m.main(["/tmp/does-not-exist-12345.eml"]) == 2


def test_main_sample_phish_json(tmp_path):
    out = tmp_path / "report.json"
    assert m.main(["--sample-phish", "--json", "--output", str(out)]) == 0
    data = __import__("json").loads(out.read_text())
    assert data["verdict"].startswith("LIKELY PHISHING")
    assert data["version"] == "2.0.2"


def test_main_file_input(tmp_path):
    eml = tmp_path / "good.eml"
    eml.write_text(m.SAMPLE_GOOD)
    assert m.main([str(eml), "--json"]) == 0


def test_main_headers_arg():
    assert m.main(["--headers", hdr(**BASE_GOOD), "--json"]) == 0


def test_main_file_list(tmp_path):
    eml = tmp_path / "good.eml"
    eml.write_text(m.SAMPLE_GOOD)
    lst = tmp_path / "list.txt"
    lst.write_text(str(eml) + "\n")
    assert m.main(["--file", str(lst), "--json"]) == 0
