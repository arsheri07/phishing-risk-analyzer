"""
parser.py
---------
Parses raw email source (.eml content or pasted raw headers+body) into
a structured object the rest of the analyzer can work with.

Uses Python's built-in `email` package - no external dependency needed
for this part, which keeps parsing reliable and fast.
"""

from dataclasses import dataclass, field
from email import message_from_string
from email.message import Message
from email.utils import parseaddr, getaddresses


@dataclass
class ParsedEmail:
    raw_source: str
    from_address: str
    from_display_name: str
    reply_to: str
    subject: str
    date: str
    received_headers: list
    authentication_results: str
    dkim_signature_present: bool
    body_text: str
    body_html: str
    all_headers: dict
    # [{"filename": ..., "content_type": ...}] - names only, never contents
    attachments: list = field(default_factory=list)


def _get_attachments(msg: Message) -> list:
    """Name and declared type of every attached file.

    Only metadata: the analyzer never opens, decodes, or stores the file
    itself. A name like 'invoice.pdf.exe' is enough to be dangerous, and
    reading untrusted file contents would make this tool an attack surface.
    """
    found = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = str(part.get("Content-Disposition", "")).lower()
        if not filename and "attachment" not in disposition:
            continue
        found.append({
            "filename": str(filename or "(unnamed)"),
            "content_type": part.get_content_type(),
        })
    return found


def _get_body(msg: Message) -> tuple[str, str]:
    """Walk a (possibly multipart) email and extract plain text and
    HTML bodies separately, since phishing emails often hide their
    real payload in the HTML part while the plain-text part looks
    innocuous."""
    text_body = ""
    html_body = ""

    def _decode(part):
        """Body text of one MIME part.

        When a pasted message has no transfer encoding (7bit/8bit/none), the
        payload is already text. get_payload(decode=True) would re-encode any
        non-ASCII characters as raw-unicode-escape, turning a Cyrillic 'а'
        into the literal six characters '\\u0430' - which hides exactly the
        lookalike letters homograph detection needs to see.
        """
        cte = str(part.get("Content-Transfer-Encoding", "")).lower().strip()
        raw = part.get_payload(decode=False)
        if isinstance(raw, str) and cte in ("", "7bit", "8bit", "binary"):
            return raw
        payload = part.get_payload(decode=True)
        if payload is None:
            return None
        return payload.decode(part.get_content_charset() or "utf-8", errors="replace")

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            disposition = str(part.get("Content-Disposition", ""))
            if "attachment" in disposition or part.get_filename():
                continue  # attachments are listed by _get_attachments, not read as body

            if part.is_multipart():
                continue
            try:
                decoded = _decode(part)
                if decoded is None:
                    continue
            except Exception:
                continue

            if content_type == "text/plain" and not text_body:
                text_body = decoded
            elif content_type == "text/html" and not html_body:
                html_body = decoded
    else:
        content_type = msg.get_content_type()
        try:
            decoded = _decode(msg) or ""
        except Exception:
            decoded = str(msg.get_payload())

        if content_type == "text/html":
            html_body = decoded
        else:
            text_body = decoded

    return text_body, html_body


def parse_email(raw_source: str) -> ParsedEmail:
    """Takes raw email source (the full text you'd get from 'View
    Original' / 'Show Source' in Gmail or Outlook) and returns a
    structured ParsedEmail."""

    msg = message_from_string(raw_source)

    from_header = msg.get("From", "")
    display_name, from_address = parseaddr(from_header)

    reply_to_header = msg.get("Reply-To", "")
    _, reply_to_address = parseaddr(reply_to_header)

    received_headers = msg.get_all("Received", []) or []

    auth_results = msg.get("Authentication-Results", "") or ""

    dkim_present = msg.get("DKIM-Signature") is not None

    text_body, html_body = _get_body(msg)

    all_headers = {k: v for k, v in msg.items()}

    return ParsedEmail(
        raw_source=raw_source,
        from_address=from_address,
        from_display_name=display_name,
        reply_to=reply_to_address,
        subject=msg.get("Subject", "(no subject)"),
        date=msg.get("Date", ""),
        received_headers=received_headers,
        authentication_results=auth_results,
        dkim_signature_present=dkim_present,
        body_text=text_body,
        body_html=html_body,
        all_headers=all_headers,
        attachments=_get_attachments(msg) if msg.is_multipart() else [],
    )


def get_sender_domain(email_address: str) -> str:
    """Extracts the domain from an email address, e.g.
    'alerts@paypa1-security.com' -> 'paypa1-security.com'"""
    if "@" not in email_address:
        return ""
    return email_address.split("@")[-1].strip().lower()
