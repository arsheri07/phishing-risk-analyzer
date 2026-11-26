"""
Display-name impersonation and risky attachments.

Both are things SPF/DKIM/DMARC cannot see: authentication vouches for the
sending domain, not for the name shown in the inbox or the file attached.
"""

from auth_checks import AuthResult
from email_parser import parse_email
from scoring import (analyze_email, attachment_risk, score_attachments,
                     score_display_name)


def _msg(from_header, body="Hello, see attached.", attachments=()):
    """Build a raw multipart message with the given attachment file names."""
    if not attachments:
        return (f"From: {from_header}\nSubject: Test\nContent-Type: text/plain\n\n{body}\n")
    parts = [f"--B\nContent-Type: text/plain\n\n{body}\n"]
    for name, ctype in attachments:
        parts.append(f"--B\nContent-Type: {ctype}\n"
                     f'Content-Disposition: attachment; filename="{name}"\n'
                     f"Content-Transfer-Encoding: base64\n\nAAAA\n")
    return (f"From: {from_header}\nSubject: Test\nMIME-Version: 1.0\n"
            f'Content-Type: multipart/mixed; boundary="B"\n\n' + "".join(parts) + "--B--\n")


def _reasons(from_header):
    return score_display_name(parse_email(_msg(from_header)))


# ---------- display name ----------

def test_brand_display_name_on_unrelated_domain_is_flagged():
    r = _reasons("PayPal Security <alerts@totally-random.biz>")
    assert len(r) == 1 and r[0].points == 25
    assert "paypal.com" in r[0].reason and "totally-random.biz" in r[0].reason


def test_multi_word_brand_names_match():
    assert _reasons("Bank of America Alerts <notice@secure-msg.net>")
    assert _reasons("Wells Fargo <help@wf-online-help.com>")


def test_real_brand_domain_and_subdomain_are_not_flagged():
    assert _reasons("PayPal <service@paypal.com>") == []
    assert _reasons("Google <no-reply@accounts.google.com>") == []


def test_known_alternate_sending_domain_is_not_flagged():
    assert _reasons("Facebook <security@facebookmail.com>") == []


def test_brand_inside_a_longer_word_is_not_flagged():
    # 'ups' in Groups, 'chase' in Purchase, 'irs' in First
    assert _reasons("Google Groups Digest <digest@lists.example.org>") != []  # Google is a real hit
    assert _reasons("Study Groups <hello@club.example.org>") == []
    assert _reasons("Purchase Receipts <orders@shop.example.com>") == []
    assert _reasons("First Street Cafe <hi@cafe.example.com>") == []


def test_lookalike_letters_in_display_name_still_match_the_brand():
    # Cyrillic Р, а, у: renders as 'PayPal'
    assert _reasons("РауPal Support <x@mailer.example.net>")


def test_display_name_that_is_a_different_address_scores_highest():
    r = _reasons('"service@paypal.com" <x@evil.example>')
    assert len(r) == 1 and r[0].points == 30 and "service@paypal.com" in r[0].reason


def test_display_name_matching_the_real_address_is_fine():
    assert _reasons('"jo@example.com" <jo@example.com>') == []


def test_plain_person_name_is_fine():
    assert _reasons("Jordan Lee <jordan@example.com>") == []


# ---------- attachments ----------

def test_parser_lists_attachments_without_treating_them_as_body():
    p = parse_email(_msg("a@example.com", body="Body here.",
                         attachments=[("report.pdf", "application/pdf")]))
    assert p.attachments == [{"filename": "report.pdf", "content_type": "application/pdf"}]
    assert "Body here." in p.body_text


def test_double_extension_is_flagged():
    r = attachment_risk("invoice.pdf.exe")
    assert r.points == 40 and "double extension" in r.reason


def test_padded_double_extension_is_flagged():
    assert attachment_risk("invoice.pdf          .exe").points == 40


def test_right_to_left_override_is_flagged():
    r = attachment_risk("invoice‮fdp.exe")   # displays as 'invoiceexe.pdf'
    assert r.points == 40 and "right-to-left" in r.reason
    assert "‮" not in r.reason


def test_each_risky_type_scores():
    assert attachment_risk("setup.exe").points == 35
    assert attachment_risk("Payment.iso").points == 25
    assert attachment_risk("Budget.xlsm").points == 25
    assert attachment_risk("Secure_Message.html").points == 20


def test_ordinary_attachments_are_fine():
    for name in ("report.pdf", "photo.JPG", "notes.docx", "data.csv", "README"):
        assert attachment_risk(name) is None, name


def test_attachment_total_is_capped():
    many = [{"filename": f"a{i}.exe"} for i in range(5)]
    assert sum(r.points for r in score_attachments(many)) == 50


def test_full_email_with_passing_auth_still_flags_lure():
    """Authentication passes because the attacker owns the domain. The name
    and the attachment are what give it away."""
    raw = _msg("Microsoft 365 <it-desk@m365-helpdesk.example>",
               body="Your mailbox is full. Open the attached file to keep your email.",
               attachments=[("Mailbox_Restore.pdf.exe", "application/octet-stream")])
    parsed = parse_email(raw)
    auth = AuthResult(spf="pass", dkim="pass", dmarc="pass", source="header", details=[])
    result = analyze_email(parsed, auth, [])
    assert result.verdict == "DANGEROUS", [r.reason for r in result.reasons]
