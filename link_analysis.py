"""
link_analysis.py
-----------------
Extracts URLs from an email body and analyzes the domains they point
to - most notably, typosquatting detection: catching lookalike domains
like 'paypa1.com' or 'micros0ft-support.com' that are visually close
to a well-known brand but aren't actually that brand's domain.

This is done with Levenshtein (edit) distance against a curated list
of commonly-impersonated brand domains, rather than just checking
against a keyword blocklist - which means it catches variations that
haven't been seen before, not just known-bad exact matches.
"""

import re
import ipaddress
from dataclasses import dataclass
from urllib.parse import urlparse

# Commonly impersonated brands in phishing campaigns. This list is
# intentionally small and curated rather than exhaustive - the goal is
# catching the highest-value targets, not building a universal
# database (that's what commercial threat-intel feeds are for).
KNOWN_BRAND_DOMAINS = [
    "paypal.com", "google.com", "microsoft.com", "apple.com", "amazon.com",
    "netflix.com", "bankofamerica.com", "wellsfargo.com", "chase.com",
    "americanexpress.com", "facebook.com", "instagram.com", "linkedin.com",
    "dropbox.com", "docusign.com", "irs.gov", "usps.com", "fedex.com",
    "ups.com", "coinbase.com", "venmo.com", "zelle.com",
]

URL_PATTERN = re.compile(r'https?://[^\s<>"\']+', re.IGNORECASE)


@dataclass
class LinkFinding:
    url: str
    domain: str
    is_typosquat: bool
    typosquat_target: str  # which brand it resembles, if any
    edit_distance: int
    is_combosquat: bool
    combosquat_target: str
    is_ip_address: bool
    uses_url_shortener: bool
    # IDN homograph: a domain that renders like a brand using non-Latin letters
    is_homograph: bool = False
    homograph_target: str = ""
    unicode_domain: str = ""      # what the user actually sees in the address bar
    is_mixed_script: bool = False  # Latin + Cyrillic/Greek in one label
    # Deceptive anchor: visible text names one domain, the href opens another
    display_domain: str = ""


# ---------------------------------------------------------------------------
# IDN homograph detection
#
# Internationalized domain names let a registrar sell 'аpple.com' where the
# first letter is CYRILLIC SMALL LETTER A (U+0430), not Latin 'a'. In most
# fonts the two are pixel-identical. On the wire the domain travels as
# punycode ('xn--pple-43d.com'), which looks nothing like a brand, so neither
# edit distance nor substring matching catches it - an all-Cyrillic 'аррӏе'
# is five edits from 'apple'.
#
# The fix is the same one browsers use (Unicode TR39 "confusable skeletons"):
# map every lookalike character to the Latin letter it imitates, then compare
# the skeleton to the brand list exactly. This table covers the Cyrillic and
# Greek letters that are realistic substitutes in domain names.
# ---------------------------------------------------------------------------
CONFUSABLES = {
    # Cyrillic
    "а": "a", "в": "b", "с": "c", "ԁ": "d", "е": "e", "ё": "e", "һ": "h",
    "і": "i", "ї": "i", "ј": "j", "к": "k", "ӏ": "l", "м": "m", "н": "h",
    "о": "o", "р": "p", "ԛ": "q", "ѕ": "s", "т": "t", "ц": "u", "ѵ": "v",
    "ԝ": "w", "х": "x", "у": "y", "з": "3", "ɡ": "g",
    # Greek
    "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v",
    "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "γ": "y", "ϲ": "c",
    # Latin lookalikes outside ASCII
    "ı": "i", "ɩ": "i", "ł": "l", "ø": "o", "ɑ": "a", "ʋ": "v",
}


def to_unicode(domain: str) -> str:
    """Decode any punycode labels ('xn--...') to what the user sees."""
    labels = []
    for label in domain.lower().split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                pass  # malformed punycode: leave as-is
        labels.append(label)
    return ".".join(labels)


def _script_of(ch: str) -> str:
    cp = ord(ch)
    if ch.isascii():
        return "latin" if ch.isalpha() else ""
    if 0x0400 <= cp <= 0x052F:
        return "cyrillic"
    if 0x0370 <= cp <= 0x03FF:
        return "greek"
    if 0x00C0 <= cp <= 0x024F or 0x0250 <= cp <= 0x02AF:
        return "latin"
    return "other"


def skeleton(text: str) -> str:
    return "".join(CONFUSABLES.get(ch, ch) for ch in text)


def check_homograph(domain: str) -> tuple:
    """
    Returns (is_homograph, brand_target, unicode_domain, is_mixed_script).

    is_homograph is True when the domain contains non-ASCII letters AND its
    confusable skeleton is a known brand (or a token of it is). Pure-ASCII
    domains are never homographs - those are the typosquat checker's job.
    """
    unicode_domain = to_unicode(domain)
    if unicode_domain.isascii():
        return False, "", "", False

    mixed = any(
        len({s for s in map(_script_of, label) if s}) > 1
        for label in unicode_domain.split(".")
    )

    skel = skeleton(unicode_domain)
    if _is_legitimate_subdomain(skel):
        # e.g. 'www.pаypal.com' skeletons to 'www.paypal.com'
        target = next(b for b in KNOWN_BRAND_DOMAINS
                      if skel == b or skel.endswith("." + b))
        return True, target, unicode_domain, mixed

    tokens = _domain_tokens(skel)
    for brand in KNOWN_BRAND_DOMAINS:
        if brand.split(".")[0] in tokens:
            return True, brand, unicode_domain, mixed

    return False, "", unicode_domain, mixed


# ---------------------------------------------------------------------------
# Deceptive link text
#
# <a href="https://evil.example/login">www.paypal.com</a> shows the reader
# PayPal and sends them somewhere else. When the visible text of a link is
# itself a domain or URL, it should agree with the href.
# ---------------------------------------------------------------------------
ANCHOR_PATTERN = re.compile(r'<a\b[^>]*?href=["\']([^"\']+)["\'][^>]*>(.*?)</a\s*>',
                            re.IGNORECASE | re.DOTALL)
TAG_PATTERN = re.compile(r"<[^>]+>")
DOMAIN_TEXT_PATTERN = re.compile(
    r"^(?:https?://)?((?:[\w-]+\.)+[a-z¡-￿]{2,})(?:[/:?#]\S*)?$", re.IGNORECASE)


def _base_domain(domain: str) -> str:
    """Last two labels: 'login.paypal.com' -> 'paypal.com'. Approximate on
    purpose (it treats 'co.uk' as a domain); a public-suffix list would be
    exact but adds a dependency for little gain on these inputs."""
    parts = domain.lower().rstrip(".").split(".")
    return ".".join(parts[-2:])


def find_deceptive_anchors(html: str) -> dict:
    """Map of href -> the different domain its visible text claims."""
    mismatches = {}
    for href, inner in ANCHOR_PATTERN.findall(html or ""):
        if not href.lower().startswith("http"):
            continue
        text = TAG_PATTERN.sub("", inner).strip()
        m = DOMAIN_TEXT_PATTERN.match(text)
        if not m:
            continue  # "Click here" etc. - nothing to compare against
        shown = m.group(1).lower()
        try:
            actual = (urlparse(href).hostname or "").rstrip(".").lower()
        except ValueError:
            continue
        if actual and _base_domain(to_unicode(shown)) != _base_domain(to_unicode(actual)):
            mismatches[href] = shown
    return mismatches


URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
                   "is.gd", "buff.ly", "rebrand.ly", "shorturl.at"}


def _is_ip_address(domain: str) -> bool:
    """Recognize valid IPv4 and IPv6 literals without treating 999.1.1.1 as one."""
    try:
        ipaddress.ip_address(domain)
        return True
    except ValueError:
        return False


def _levenshtein(a: str, b: str) -> int:
    """Standard edit-distance calculation: minimum number of
    single-character insertions, deletions, or substitutions needed
    to turn string a into string b."""
    if len(a) < len(b):
        return _levenshtein(b, a)
    if len(b) == 0:
        return len(a)

    previous_row = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        current_row = [i + 1]
        for j, cb in enumerate(b):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (ca != cb)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def extract_urls(text: str, html: str = "") -> list:
    """Pulls URLs out of both the plain-text and HTML bodies. HTML
    bodies matter because a phishing email's visible link text can say
    'paypal.com' while the actual href underneath points somewhere
    else entirely - so we specifically also look inside href attributes."""
    urls = {url.rstrip(".,;:!?") for url in URL_PATTERN.findall(text or "")}

    if html:
        href_pattern = re.compile(r'href=["\']([^"\']+)["\']', re.IGNORECASE)
        for href in href_pattern.findall(html):
            if href.startswith("http"):
                urls.add(href)

    return list(urls)


def _is_legitimate_subdomain(domain: str) -> bool:
    """Returns True if domain IS a known brand, or is a legitimate
    subdomain of one (e.g. 'www.paypal.com' or 'mail.google.com').
    This must be checked BEFORE any typosquat/combosquat logic, or
    real brand domains get false-flagged just for having a subdomain
    prefix."""
    domain = domain.lower().strip()
    for brand in KNOWN_BRAND_DOMAINS:
        if domain == brand or domain.endswith("." + brand):
            return True
    return False


def _domain_tokens(domain: str) -> list:
    """Splits a domain's SLD into word-like tokens so we can catch
    brand names/lookalikes embedded alongside other words, e.g.
    'paypa1-security.com' -> ['paypa1', 'security']. Without this, a
    hyphenated domain's overall edit distance to the real brand domain
    is huge (extra words inflate the distance) even though one token
    is clearly a one-character-off lookalike."""
    sld = domain.split(".")[0] if "." in domain else domain
    return [t for t in re.split(r"[-_.]", sld) if t]


# Edit distance alone is too loose for short brand names: "irs" is two edits
# from "acs", "ads" and "1rx", and "ups" from "aps" and "ap". Benchmarking
# against the Tranco top 10,000 sites showed short brands caused most false
# positives. So the allowed distance scales with the brand's length, and
# 3-4 letter brands only match visual swaps ("1rs", "up5", "u5ps").
VISUAL_SWAPS = {"0": "o", "3": "e", "4": "a", "5": "s", "8": "b", "rn": "m", "vv": "w"}


def _max_edits(brand_name: str) -> int:
    n = len(brand_name)
    if n <= 4:
        return 0          # visual swaps only
    if n <= 6:
        return 1
    return 2


def _visual_forms(token: str) -> set:
    """Token with lookalike digits/letter pairs mapped back ('1' can be l or i)."""
    base = token
    for fake, real in VISUAL_SWAPS.items():
        base = base.replace(fake, real)
    forms = {base}
    if "1" in base:
        forms = {base.replace("1", "l"), base.replace("1", "i")}
    return forms


def _osa(a: str, b: str) -> int:
    """Damerau-Levenshtein (optimal string alignment): a swap of two
    neighboring letters ('paypla') counts as one edit, not two."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def check_typosquat(domain: str, threshold: int = 2) -> tuple:
    """Checks each token of a domain against known brand names using
    edit distance. Catches both 'paypa1.com' (whole SLD is off by one)
    and 'paypa1-security.com' (one token is off by one, plus extra
    words) - character-substitution lookalikes in either form.

    The allowed distance depends on the brand's length (see _max_edits);
    `threshold` caps it."""
    domain = domain.lower().strip()

    if _is_legitimate_subdomain(domain):
        return False, "", 0

    tokens = _domain_tokens(domain)
    best_match = ""
    best_distance = 999

    for brand in KNOWN_BRAND_DOMAINS:
        brand_name = brand.split(".")[0]
        allowed = min(threshold, _max_edits(brand_name))
        for token in tokens:
            if token == brand_name:
                continue  # same name on another TLD is not a typo
            if abs(len(token) - len(brand_name)) > max(allowed, 1):
                continue
            distance = _osa(token, brand_name)
            if allowed == 0:
                hit = brand_name in _visual_forms(token)
            else:
                hit = distance <= allowed or brand_name in _visual_forms(token)
            if hit and distance < best_distance:
                best_distance = distance
                best_match = brand

    is_typosquat = bool(best_match)
    return is_typosquat, best_match, (best_distance if is_typosquat else 0)


# Words phishing domains pair with a brand name. A brand name next to a
# neutral word is usually the brand's own infrastructure
# (google-analytics.com, amazon-adsystem.com, dropboxusercontent.com);
# next to one of these it is usually bait (paypal-secure-login.com).
LURE_WORDS = ("login", "logon", "signin", "sign-in", "secure", "security", "verify",
              "verification", "account", "update", "support", "billing", "alert",
              "help", "service", "wallet", "confirm", "recover", "unlock", "auth",
              "password", "payment", "refund", "invoice", "prize", "reward", "gift",
              "bonus", "claim", "suspend", "locked", "limited", "notice", "customer",
              "online", "portal", "official", "member", "access", "validate", "case")


def check_combosquat(domain: str) -> tuple:
    """Catches a different, arguably more common pattern than
    character-substitution typosquats: a brand name embedded inside a
    longer domain together with a lure word, e.g.
    'paypal-security-verify.com' or 'amazon-account-update.net'. Edit
    distance alone misses these because the domains are a very different
    LENGTH from the real brand domain."""
    domain = domain.lower().strip()

    if _is_legitimate_subdomain(domain):
        return False, ""

    sld = domain.split(".")[0] if "." in domain else domain

    for brand in KNOWN_BRAND_DOMAINS:
        brand_name = brand.split(".")[0]  # "paypal" from "paypal.com"
        if len(brand_name) < 4:
            continue  # skip very short brand names, too many false positives
        if brand_name in sld and sld != brand_name:
            rest = sld.replace(brand_name, " ")
            if any(word in rest for word in LURE_WORDS):
                return True, brand

    return False, ""


def analyze_links(text_body: str, html_body: str = "") -> list:
    """Main entry point: extracts every URL and runs the full analysis
    pipeline on each one's domain."""
    urls = extract_urls(text_body, html_body)
    deceptive = find_deceptive_anchors(html_body)
    findings = []

    for url in urls:
        try:
            parsed = urlparse(url)
            # hostname handles userinfo and ports correctly and avoids treating
            # a trailing root-domain dot as a different domain.
            domain = (parsed.hostname or "").rstrip(".").lower()
        except Exception:
            continue

        if not domain:
            continue

        is_ip = _is_ip_address(domain)
        is_shortener = domain in URL_SHORTENERS

        is_homo, homo_target, uni, mixed = (False, "", "", False) if is_ip \
            else check_homograph(domain)

        if is_ip or is_homo:
            # A homograph is the more specific finding; scoring it again as a
            # one-letter typosquat would double-count the same trick.
            is_typo, target, distance = False, "", 0
            is_combo, combo_target = False, ""
        else:
            is_typo, target, distance = check_typosquat(domain)
            is_combo, combo_target = check_combosquat(domain)

        findings.append(LinkFinding(
            url=url,
            domain=domain,
            is_typosquat=is_typo,
            typosquat_target=target,
            edit_distance=distance,
            is_combosquat=is_combo,
            combosquat_target=combo_target,
            is_ip_address=is_ip,
            uses_url_shortener=is_shortener,
            is_homograph=is_homo,
            homograph_target=homo_target,
            unicode_domain=uni,
            is_mixed_script=mixed,
            display_domain=deceptive.get(url, ""),
        ))

    return findings
