"""Reproducible benchmark for the lookalike-domain checks.

Attack set (generated, seeded) for every brand in KNOWN_BRAND_DOMAINS:
  * IDN homographs: one Latin letter swapped for a Cyrillic/Greek lookalike,
    sent the way it travels on the wire (punycode, 'xn--...')
  * typosquats: one character dropped, doubled, swapped with its neighbor,
    or replaced by a lookalike digit (o->0, l->1, i->1, e->3, s->5)
  * combosquats: brand + a scam word ('paypal-secure-login.com')
Benign set: bench/legit_domains.txt (Tranco top 10,000 + employer domains).

A domain counts as flagged if check_homograph, check_typosquat or
check_combosquat flags it.

Run:  python3 bench/benchmark.py
"""

import random
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from link_analysis import (KNOWN_BRAND_DOMAINS, CONFUSABLES, check_combosquat,  # noqa: E402
                           check_homograph, check_typosquat)

SEED = 2026
rng = random.Random(SEED)
LATIN_TO_LOOKALIKES = {}
for fake, real in CONFUSABLES.items():
    if real.isalpha() and real.isascii():
        LATIN_TO_LOOKALIKES.setdefault(real, []).append(fake)
DIGIT_SWAP = {"o": "0", "l": "1", "i": "1", "e": "3", "s": "5", "a": "4"}
SCAM_WORDS = ["login", "secure", "verify", "account", "support", "update", "billing", "alert", "help", "signin"]
TLDS = [".com", ".net", ".info", ".co", ".org"]


def flagged(domain):
    return (check_homograph(domain)[0] or check_typosquat(domain)[0]
            or check_combosquat(domain)[0])


def to_wire(unicode_domain):
    return ".".join("xn--" + lbl.encode("punycode").decode() if not lbl.isascii() else lbl
                    for lbl in unicode_domain.split("."))


def homographs(brand):
    name, tld = brand.split(".", 1)
    out = []
    for i, ch in enumerate(name):
        for fake in LATIN_TO_LOOKALIKES.get(ch, []):
            out.append(to_wire(name[:i] + fake + name[i + 1:] + "." + tld))
    return out


def typosquats(brand):
    name, tld = brand.split(".", 1)
    out = set()
    for i in range(len(name)):
        out.add(name[:i] + name[i + 1:])                    # drop
        out.add(name[:i] + name[i] + name[i:])              # double
        if i + 1 < len(name):
            out.add(name[:i] + name[i + 1] + name[i] + name[i + 2:])  # swap
        if name[i] in DIGIT_SWAP:
            out.add(name[:i] + DIGIT_SWAP[name[i]] + name[i + 1:])
    out.discard(name)
    real = {b.split(".", 1)[0] for b in KNOWN_BRAND_DOMAINS}
    return [t + "." + tld for t in sorted(out) if len(t) >= 3 and t not in real]


def combosquats(brand):
    name = brand.split(".", 1)[0]
    out = []
    for _ in range(10):
        w = rng.sample(SCAM_WORDS, 2)
        out.append(rng.choice([f"{name}-{w[0]}", f"{w[0]}-{name}", f"{name}-{w[0]}-{w[1]}"]) + rng.choice(TLDS))
    return out


def main():
    families = {"IDN homographs": [], "typosquats": [], "combosquats": []}
    for b in KNOWN_BRAND_DOMAINS:
        families["IDN homographs"] += homographs(b)
        families["typosquats"] += typosquats(b)
        families["combosquats"] += combosquats(b)

    print(f"Lookalike-domain benchmark (seed {SEED}, {len(KNOWN_BRAND_DOMAINS)} protected brands)\n")
    tot = hit = 0
    for fam, doms in families.items():
        h = [d for d in doms if flagged(d)]
        tot += len(doms)
        hit += len(h)
        missed = [d for d in doms if d not in set(h)]
        print(f"  {fam:15s} caught {len(h)}/{len(doms)} = {100 * len(h) / len(doms):.1f}%"
              + (f"   e.g. missed: {', '.join(missed[:4])}" if missed else ""))
    print(f"  {'all attacks':15s} caught {hit}/{tot} = {100 * hit / tot:.1f}%\n")

    legit = [l.strip() for l in (ROOT / "bench" / "legit_domains.txt").read_text().splitlines()
             if l.strip() and not l.startswith("#")]
    t0 = time.perf_counter()
    fps = [d for d in legit if flagged(d)]
    dt = time.perf_counter() - t0
    brands_ok = [b for b in KNOWN_BRAND_DOMAINS for d in (b, "www." + b, "mail." + b) if flagged(d)]
    print(f"Benign: {len(legit):,} real domains (Tranco top 10k + employer sites)")
    print(f"  flagged: {len(fps)} = {100 * len(fps) / len(legit):.2f}%   ({len(legit) / dt:,.0f} domains/s)")
    for d in fps[:25]:
        why = ("homograph" if check_homograph(d)[0] else
               f"typosquat of {check_typosquat(d)[1]}" if check_typosquat(d)[0] else
               f"combosquat of {check_combosquat(d)[1]}")
        print(f"    {d}  ({why})")
    print(f"  real brand domains and their subdomains flagged: {len(brands_ok)}")


if __name__ == "__main__":
    main()
