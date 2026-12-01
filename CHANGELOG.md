# Changelog

## 2026-12-01

### Changed
- **Lookalike-domain false positives cut 98%.** Benchmarked against the Tranco top 10,000 sites: 735 real domains (7.2%) were flagged before, 12 (0.12%) after. Typosquat distance now scales with brand length (3–4 letters: visual swaps only; 5–6: one edit; 7+: two), uses Damerau distance (a neighbor swap is one edit), and ignores the brand's own name on another TLD. Combosquats now require a lure word next to the brand.

### Added
- `bench/benchmark.py` + `bench/legit_domains.txt`: 1,034 generated attacks (96.1% caught, 100% of IDN homographs) and 10,266 benign domains.
- 3 regression tests (121 total).


## 2026-11-26

### Added
- **Display-name impersonation** (`scoring.score_display_name`). A From display name that names a brand from the impersonation list while the address is on another domain scores 25; a display name that is itself a different email address scores 30. Whole-word matching (no "UPS" in "Groups"), run on the confusable skeleton so Cyrillic lookalikes still match. Known alternate sending domains (`facebookmail.com`, `aexp.com`, `icloud.com`) are allowed.
- **Risky attachments** (`scoring.attachment_risk`). File names only, never contents: right-to-left override (40), double extension such as `.pdf.exe` (40), programs and scripts (35), disk images (25), macro-enabled Office files (25), HTML/SVG pages (20). Capped at 50 per message.
- `email_parser` lists attachments (`ParsedEmail.attachments`: file name and content type) instead of skipping them silently.
- API: email results include `attachments` with a per-file `risk` explanation. The Sender card lists them.
- "attachment lure" sample: passes SPF/DKIM/DMARC and still scores DANGEROUS.
- 17 tests (118 total) in `test_sender_and_attachments.py`.

## 2026-11-20

### Added
- **IDN homograph detection** (`link_analysis.check_homograph`). Punycode labels are decoded, Cyrillic/Greek lookalike letters are mapped to a Latin confusable skeleton (Unicode TR39 idea), and the skeleton is matched exactly against the brand list. Scores 40 in the Email, Text Message and Website modules; a domain that only mixes alphabets scores 15.
- **Deceptive link text** (`link_analysis.find_deceptive_anchors`). Flags `<a>` tags whose visible text names one domain while the href opens another (25 points).
- **Case log.** Every analysis in the session is listed with time, type, subject, verdict and score; click to reopen. Stored in `sessionStorage` only, subject lines only (see `SECURITY.md`).
- **Copy report.** Plain-text verdict and findings for an IT ticket or a reply to whoever forwarded the message.
- API: link objects include `is_homograph`, `homograph_target`, `unicode_domain`, `is_mixed_script`, `display_domain`.
- 17 tests (101 total) in `test_homograph.py`.

### Changed
- Project named **Phishing Risk Analyzer** everywhere (formerly Scam Shield): app header, repo `arsheri07/phishing-risk-analyzer`, live demo https://phishing-risk-analyzer-suk0.onrender.com.
- A homograph link is not also scored as a one-letter typosquat (no double counting).

### Fixed
- `email_parser` turned non-ASCII body text into literal `\uXXXX` escapes for 7bit/8bit messages, hiding lookalike letters from detection. 7bit/8bit bodies are now read as text directly.
