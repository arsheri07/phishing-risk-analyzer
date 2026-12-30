# Phishing Risk Analyzer

[![CI](https://github.com/arsheri07/phishing-risk-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/arsheri07/phishing-risk-analyzer/actions/workflows/ci.yml)

![Result for a sample email: 65 out of 100, dangerous, with SPF, DKIM and DMARC all passing](docs/result.png)

*Real output on a built-in sample. The email passes SPF, DKIM, and DMARC, but the disguised attachment and fake sender name still get it flagged.*

A unified scam-detection platform. Paste an email, link, text message,
call transcript, or app listing — get an instant, fully-explained risk
assessment. Five analysis modules share one scoring engine:

- **Email** — SPF/DKIM/DMARC signals from mail-provider headers, with
  optional DNS and cryptographic DKIM deep checks; lookalike-domain and
  IDN homograph detection on every link; links whose visible text lies
  about where they go; brand names faked in the sender's display name;
  dangerous attachments (`invoice.pdf.exe`, hidden extensions, disk
  images, macro documents); urgency-language scoring
- **Website** — domain age, SSL certificate validity, redirect chain
  length, scam-payment-language, optional Google Safe Browsing lookup,
  plus the same lookalike-domain detection reused from email
- **Text Message** — smishing phrase detection, OTP-forwarding-request
  detection (a specific, high-confidence scam pattern), shared link analysis
- **Phone Call** — works from a typed transcript (no audio/API
  dependency required): agency-impersonation language, remote-access
  software requests, scam payment demands
- **App Listing** — unrealistic financial claims, permission requests
  that don't match the app's own stated purpose, generic
  auto-generated developer names

Every check you run lands in a **case log** for the session, so you can
compare the email, the link inside it, and the text that came with it side
by side, and **copy report** turns any verdict into plain text you can paste
into a ticket to IT or send to whoever forwarded you the message.

A companion browser extension lets you check the current tab's URL
without leaving your browser.

**Try it:** the [interactive phishing score demo](https://arsheri.vercel.app/demos.html#phish) on my site runs in your browser. To use the full app, run it locally with the steps below.

## Why I built this

This started as Email Forensics, a phishing-email analyzer. A scam
link doesn't stop being a scam link because it arrived via text
instead of email, and a scam script doesn't stop being manipulative
because it's spoken over the phone instead of written down. The
explainable, additive scoring engine — every point traceable to a
specific reason — turned out to generalize cleanly across all five of
these very different input types. That reuse is the part of this
project I'm most glad I got right early on, since it's what made
adding four more modules take a fraction of the time the first one did.

## What each module checks

**Email:** SPF, DKIM, and DMARC results from the message's
`Authentication-Results` header; optional deep checking of DNS records and
the DKIM cryptographic signature; typosquatting/combosquatting on every link; IDN homograph links;
deceptive link text (the anchor says `paypal.com`, the href goes elsewhere);
Reply-To/From mismatch; display-name impersonation; risky attachments;
urgency/pressure language.

## What authentication can't see

SPF, DKIM and DMARC answer one question: did this message really come from
the domain in the address? An attacker who registers `m365-helpdesk.example`
passes all three. Two things they don't cover are where most of these lures
live:

**The display name.** Most mail apps show `Microsoft 365` and hide
`<it-desk@m365-helpdesk.example>`. The display name is free text that nothing
verifies. If it names a brand from the impersonation list and the address
isn't on that brand's domain (or a known sending domain like
`facebookmail.com`), that's 25 points. A display name that is itself a
*different* email address (`"service@paypal.com" <x@evil.example>`) is 30.
Brand matching is whole-word, so "Study Groups" doesn't trip UPS and
"Purchase Receipts" doesn't trip Chase, and it runs on the confusable
skeleton, so a display name spelled with Cyrillic letters still matches.

**The attachment.** Judged by file name and declared type only; the file
is never opened, decoded, or stored.

| Attachment | Points | Why |
|---|---|---|
| Right-to-left override in the name (`invoice[U+202E]fdp.exe` shows as `invoiceexe.pdf`) | 40 | The visible extension is fake |
| Double extension (`Mailbox_Restore.pdf.exe`, also with padding spaces) | 40 | Looks like a document, is a program |
| Program or script (`.exe`, `.js`, `.vbs`, `.ps1`, `.lnk`, `.hta`, ...) | 35 | Legitimate senders almost never email these |
| Disk image (`.iso`, `.img`, `.vhd`) | 25 | Common way past the "downloaded from the internet" warning |
| Macro-enabled Office file (`.docm`, `.xlsm`, ...) | 25 | Enabling content runs code |
| Web page (`.html`, `.htm`, `.svg`) | 20 | A fake sign-in form that works offline, where link checks can't reach |

Attachments together are capped at 50: five bad files aren't five times as
bad as one. The "attachment lure" sample in the app shows the case this was
built for: SPF, DKIM and DMARC all pass, and it still scores DANGEROUS (65).

**Website:** domain age via WHOIS, SSL certificate presence, redirect
chain length, scam-payment language, optional Google Safe Browsing
threat lookup, typosquat/combosquat and IDN homograph detection.

**Text Message:** smishing phrases ("your package is on hold," "claim
your prize"), OTP-forwarding requests specifically (the core mechanism
of one-time-code interception scams), shared link analysis.

**Phone Call:** government/company impersonation phrases, remote-access
software requests (AnyDesk, TeamViewer, etc. - a hallmark of
tech-support scams), scam payment demands, urgency language.
Caller numbers are optional and can be entered with or without spaces,
parentheses, or dashes.

**App Listing:** too-good-to-be-true financial claims ("guaranteed
profit," "100% guaranteed"), permission requests mismatched against
the app's own stated purpose (a flashlight app asking for contacts and
SMS access), generic/auto-generated developer names.

## Catching lookalike letters (IDN homographs)

Edit distance catches `paypa1.com`. It can't catch `pаypal.com`, where
the `а` is Cyrillic (U+0430): it renders identically, travels as punycode
(`xn--pypal-4ve.com`), and an all-Cyrillic fake like `аррӏе.com` is five edits
away from `apple`.

So every link domain is decoded from punycode and reduced to a
**confusable skeleton**, the same idea browsers use (Unicode TR39): each
Cyrillic or Greek lookalike is mapped to the Latin letter it imitates, and
the skeleton is matched exactly against the brand list. A match scores 40 and
says plainly what happened; a name that merely mixes alphabets scores 15. A
genuine single-script domain like `пример.рф` stays quiet.

Building this exposed a real bug upstream. Python's `email` package
re-encodes non-ASCII body text as `\uXXXX` escapes when a pasted message has
no transfer encoding, so the Cyrillic letter never reached the detector at
all. The parser now reads 7bit/8bit bodies as text directly, and a
regression test pins it. An email with a homograph link and *passing*
SPF/DKIM/DMARC went from SAFE to DANGEROUS (65).

## Optional: Google Safe Browsing integration

The Website module can optionally check URLs against Google's threat
database. This requires a free API key that **you provide yourself** -
see `SECURITY.md` for exactly how this is handled.
Without a key configured, the app works fully - it just skips this one
extra signal.

## Tech stack

Python 3, Flask, `dnspython`, `dkimpy`, `python-whois`, `requests`,
vanilla HTML/CSS/JS frontend, `pytest`, `gunicorn`.

## How to run locally

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 app.py
```
Open `http://localhost:5000`. Every tab has a "load a sample" button.

## Testing

```bash
python3 -m pytest -v
```
121 tests total, covering all five modules, homograph and deceptive-link
detection, display-name impersonation (including the words that must
*not* match), attachment names, plus the Safe Browsing integration. Network-dependent logic (DNS, DKIM, WHOIS, Safe Browsing)
is tested against mocked responses rather than live calls - this keeps
the suite fast, reliable, and independent of network conditions,
while still proving the actual scoring logic is correct.

## An honest limitation worth stating directly

The Website module's domain-age (WHOIS) and SSL checks depend on live
network calls to whatever site you paste in. On a normal internet
connection this works as designed. In restrictive network environments
(locked-down corporate networks, some sandboxes/CI environments with
intercepting proxies), these specific live checks may report
inaccurate results - the tool is built to fail closed in that case
(treating an unreachable/unverifiable signal as a reason for caution,
not as automatically safe), but it's worth knowing the
live-network-dependent checks are only as reliable as the network
they're running on. The Phone Call module works from a typed
transcript rather than live audio specifically to avoid a similar
dependency on a paid, unreliable third-party transcription service.

The Website module intentionally accepts only publicly reachable HTTP(S) URLs.
Private, loopback, and internal-network addresses are blocked, including after
redirects, so the service cannot be used to probe internal systems.

For email, header-based authentication results are useful evidence from the
receiving mail provider, not independent proof on their own. The optional deep
scan independently verifies a DKIM signature when one is present and checks
for SPF/DMARC DNS records. SPF record lookup does not fully evaluate whether a
specific sending IP is authorized, because the raw message may not include a
reliable connecting IP.

## Security

See `SECURITY.md` for the full breakdown of how API keys are handled,
what data this app does and doesn't store, and how the test suite
directly verifies secrets never leak into logs or error messages.

## Deployment

This is a standard Flask app, already configured to run via
`gunicorn` in production (see `Procfile`) rather than Flask's
development server, so it deploys cleanly to any platform that
supports Python web services.

**Deploying on Render (free tier):**

1. Go to [render.com](https://render.com) and sign in with your GitHub account
2. **New +** → **Web Service** → select this repo
3. Settings:
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn app:app`
   - **Instance Type:** Free
4. **Create Web Service** and wait for "Your service is live" (2-5 minutes)

Note: Render's free tier spins down after ~15 minutes of inactivity
and takes 30-60 seconds to wake back up on the next visit - expected
behavior, not a bug, if it feels slow on a cold start.

## What I'd add next

- Live audio transcription for the Phone Call module (once/if a
  reliable free-tier speech-to-text option is available)
- Full APK static analysis for the App Listing module, beyond listing
  text alone
- Publish the browser extension to the Chrome Web Store

---
*Built by Akshithreddy Sheri — [github.com/arsheri07](https://github.com/arsheri07)*

## Benchmark

`python3 bench/benchmark.py` generates lookalike domains for all 22 protected brands and checks a benign set of **10,266 real domains** (the Tranco top 10,000 most-visited sites, list `N2V3W`, plus employer career sites).

| | Caught |
|---|---|
| IDN homographs (318, sent as punycode) | **100%** |
| Typosquats (496: dropped, doubled, swapped, digit-for-letter) | 96.0% |
| Combosquats (220: brand + lure word) | 90.9% |
| **All attacks (1,034)** | **96.1%** |
| **Real domains wrongly flagged** | **12 / 10,266 = 0.12%** |

The first run flagged **735 real domains (7.2%)**: a flat two-edit threshold made `irs` and `ups` match `acs.org`, `ads-twitter.com` and `aps.com`, and the brand-in-name rule flagged the brands' own infrastructure (`google-analytics.com`, `amazon.ca`). Fixes: the allowed edit distance now scales with brand length (3–4 letter brands only match visual swaps like `1rs`), neighbor swaps count as one edit, and a combosquat needs a lure word (`login`, `verify`, `secure`…). False positives fell **98%** (735 → 12) for a 1.9-point drop in catches, all of them typos of the three-letter `irs`.
