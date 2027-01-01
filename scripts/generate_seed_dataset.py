"""Deterministic generator for the synthetic starter phishing/benign URL dataset.

Clearly labeled as starter training data so the application boots with a working
explainable classifier until retrained on live threat feeds and console labels.

Important design invariant (fixes v1.0.0 digit/TLD shortcut bias):
  - Phishing URLs include BOTH digit-free AND digit-bearing examples across
    standard TLDs (.com, .net, .org, .in, .co), risky TLDs (.top, .xyz, etc.),
    and plain HTTP / HTTPS — never hardcoding the user's held-out .invalid demo URLs.
  - Benign URLs include ordinary digits (years, versions, studio numbers),
    single-keyword login paths over HTTPS, benign IDNs, and neutral RFC 2606
    .invalid/.test documentation examples so the model learns real phishing cues
    rather than TLD or digit-ratio shortcuts.
"""

from __future__ import annotations

import csv
from pathlib import Path
import random
import string

OUTPUT_PATH = Path(__file__).resolve().parent / "seed_data" / "starter_urls.csv"

_ADJECTIVES = (
    "north", "oak", "harbor", "river", "cedar", "meadow", "silver", "summit",
    "maple", "bridge", "bright", "clear", "west", "blue", "pine", "green",
    "stone", "craft", "amber", "crest", "pacific", "atlas", "metro", "valley",
    "prime", "civic", "delta", "spring", "beacon", "horizon", "granite", "coastal",
)
_NOUNS = (
    "accounting", "legal", "dental", "clinic", "studio", "logistics", "bakery",
    "consulting", "partners", "analytics", "design", "health", "supply", "travel",
    "systems", "archive", "press", "works", "foods", "energy", "motors", "optics",
    "media", "books", "garden", "finance", "builder", "marine", "coffee", "vet",
    "freight", "pharma", "solar", "textile", "timber", "retail", "hotels", "tours",
)
_BENIGN_TLDS = ("com", "org", "net", "co.uk", "io", "de", "ca", "com.au", "co.in", "biz", "us", "info")
_STD_PHISH_TLDS = ("com", "net", "org", "info", "co", "in", "biz", "us")
_BENIGN_PATHS = (
    "/", "/about", "/contact", "/pricing", "/docs/getting-started", "/blog/2026/release-notes",
    "/products/overview", "/careers", "/resources/whitepaper.pdf", "/faq", "/team",
    "/help/articles/billing-overview", "/search?q=quarterly+report&page=2",
    "/events?region=us&sort=date", "/account/settings", "/login", "/dashboard",
)
_OFFICIAL_BRAND_URLS = (
    "https://login.microsoftonline.com/common/oauth2/authorize",
    "https://outlook.office.com/mail/",
    "https://www.microsoft.com/",
    "https://www.microsoft.com/en-us/microsoft-365",
    "https://portal.azure.com/",
    "https://accounts.google.com/signin/v2/identifier",
    "https://mail.google.com/mail/u/0/",
    "https://drive.google.com/drive/my-drive",
    "https://www.google.com/",
    "https://www.google.com/search?q=phishing+awareness",
    "https://www.paypal.com/signin",
    "https://www.paypal.com/us/home",
    "https://signin.aws.amazon.com/console",
    "https://www.amazon.com/gp/css/order-history",
    "https://www.amazon.in/",
    "https://appleid.apple.com/sign-in",
    "https://www.icloud.com/",
    "https://github.com/login",
    "https://github.com/features/security",
    "https://www.dropbox.com/login",
    "https://account.docusign.com/",
    "https://app.slack.com/client",
    "https://zoom.us/signin",
    "https://www.linkedin.com/feed/",
    "https://www.adobe.com/products/acrobat.html",
    "https://login.salesforce.com/",
    "https://quickbooks.intuit.com/login/",
    "https://dashboard.stripe.com/login",
    "https://www.chase.com/",
    "https://www.bankofamerica.com/",
    "https://www.wellsfargo.com/",
    "https://www.fedex.com/en-us/tracking.html",
    "https://www.ups.com/track",
    "https://www.dhl.com/global-en/home.html",
    "https://tools.usps.com/go/TrackConfirmAction",
    "https://www.cloudflare.com/",
    "https://www.atlassian.com/software/jira",
    "https://www.shopify.com/login",
    "https://www.netflix.com/browse",
    "https://www.coinbase.com/signin",
    "https://login.yahoo.com/",
    "https://www.facebook.com/",
    "https://www.instagram.com/",
    "https://www.hsbc.co.uk/",
    "https://www.citi.com/",
    "https://www.okta.com/",
    "https://www.sbi.co.in/",
    "https://www.axisbank.com/",
    "https://www.hdfcbank.com/",
    "https://www.icicibank.com/",
    "https://www.kotak.com/",
    "https://paytm.com/",
    "https://www.phonepe.com/",
)

_TYPOSQUAT_BRANDS = (
    ("paypa1", "paypal"), ("payapl", "paypal"), ("pаypal", "paypal"), ("paypal-secure", "paypal"),
    ("rnicrosoft", "microsoft"), ("micros0ft", "microsoft"), ("microsft", "microsoft"),
    ("m1crosoft", "microsoft"), ("microsоft", "microsoft"), ("0ffice365", "microsoft"),
    ("g00gle", "google"), ("gogle", "google"), ("goоgle", "google"), ("goog1e-login", "google"),
    ("аррӏе", "apple"), ("app1e", "apple"), ("appl3-id", "apple"), ("icl0ud", "apple"),
    ("arnazon", "amazon"), ("amaz0n", "amazon"), ("amzon-prime", "amazon"),
    ("dr0pbox", "dropbox"), ("docus1gn", "docusign"), ("d0cusign", "docusign"),
    ("faceb00k", "meta"), ("linked1n", "linkedin"), ("netfl1x", "netflix"),
    ("wellsfarg0", "wellsfargo"), ("chas3-bank", "chase"), ("c0inbase", "coinbase"),
    ("quickb00ks", "quickbooks"), ("str1pe", "stripe"), ("sl4ck", "slack"),
    ("fed3x", "fedex"), ("dh1-parcel", "dhl"), ("atlass1an", "atlassian"),
    ("0kta-sso", "okta"), ("g1thub", "github"), ("yah00-mail", "yahoo"),
)
_REAL_BRAND_WORDS = (
    "paypal", "microsoft", "google", "gmail", "apple", "amazon", "dropbox", "docusign",
    "office365", "outlook", "onedrive", "chase", "wellsfargo", "citibank", "hdfcbank",
    "icicibank", "kotakbank", "paytm", "phonepe", "sbi", "axisbank", "fedex", "dhl",
    "ups", "netflix", "linkedin", "coinbase", "stripe", "okta", "quickbooks", "adobe",
    "slack", "zoom", "salesforce", "hsbc",
)
_RISKY_TLDS = (
    "top", "xyz", "tk", "ml", "ga", "cf", "gq", "buzz", "click", "icu",
    "rest", "cam", "work", "support", "zip", "mov", "sbs", "cfd", "shop", "vip",
)
_PHISH_WORDS = (
    "login", "signin", "verify", "verification", "secure", "account", "update",
    "auth", "sso", "mfa", "otp", "password", "unlock", "suspended", "billing",
    "invoice", "confirm", "wallet", "helpdesk", "kyc", "recovery", "session",
    "expired", "delivery", "fee", "payment", "refund", "customer", "card",
    "reactivate", "blocked", "alert", "portal",
)
_GENERIC_LURE_PREFIXES = (
    "otp", "kyc", "mfa", "account", "secure", "billing", "card", "parcel",
    "banking", "password", "wallet", "webmail", "signin", "support",
)
_GENERIC_LURE_SUFFIXES = (
    "verification", "verify", "update", "confirm", "expired", "reset", "unlock",
    "payment", "refund", "alert", "recovery", "login", "check", "suspended",
)
_SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "ow.ly", "rb.gy", "is.gd", "cutt.ly", "shorturl.at", "t.ly")
_REDIRECT_KEYS = ("next", "redirect", "url", "dest", "continue", "return_to", "goto", "target")
_INTL_BENIGN = (
    "münchen-tourismus", "büro-schmidt", "café-lumière", "zürich-kunst", "köln-beratung",
    "malmö-design", "düsseldorf-archiv", "saõ-paulo-books", "naïve-music", "über-haus",
)


def _rand_slug(rng: random.Random, min_len: int = 8, max_len: int = 16) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(min_len, max_len)))


def _rand_alpha_word(rng: random.Random, min_len: int = 4, max_len: int = 8) -> str:
    return "".join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(min_len, max_len)))


def _generate_benign(rng: random.Random, count: int) -> list[tuple[str, int, str]]:
    rows: list[tuple[str, int, str]] = []
    seen: set[str] = set()

    def add(url: str, cat: str) -> None:
        if len(rows) < count and url not in seen:
            seen.add(url)
            rows.append((url, 0, cat))

    for u in _OFFICIAL_BRAND_URLS:
        add(u, "official_brand")

    idx = 0
    while len(rows) < count:
        idx += 1
        choice = idx % 12
        adj = rng.choice(_ADJECTIVES)
        noun = rng.choice(_NOUNS)
        tld = rng.choice(_BENIGN_TLDS)
        path = rng.choice(_BENIGN_PATHS)

        if choice in (0, 1):
            # Clean digit-free small-firm sites (counterbalances digit-free phishing).
            tag = _rand_alpha_word(rng, 3, 6)
            dom = f"{adj}{noun}{tag}.{tld}" if idx % 2 == 0 else f"{adj}-{noun}-{tag}.{tld}"
            add(f"https://www.{dom}{path}", "small_firm_alpha")
        elif choice in (2, 3):
            # Benign sites WITH digits (counterbalances digit_ratio shortcut).
            dom = f"{adj}{noun}{rng.randint(10, 9999)}.{tld}"
            add(f"https://{dom}/catalog/item/{rng.randint(100, 99999)}?v={rng.randint(1, 9)}", "small_firm_digits")
        elif choice == 4:
            dom = f"{adj}{noun}{idx}.{tld}"
            add(f"https://docs.{dom}/guides/v{rng.randint(1, 4)}/setup?lang=en&tab=win", "benign_subdomain")
        elif choice == 5:
            # Ordinary HTTPS single-word login/signin pages on non-brand domains (both plain & hyphenated).
            tag = _rand_alpha_word(rng, 2, 5)
            dom = f"{adj}-{noun}.{tld}" if idx % 3 == 0 else (f"{adj}-{noun}-{tag}.{tld}" if idx % 3 == 1 else f"{adj}{noun}{tag}.{tld}")
            lpath = rng.choice(("/login", "/signin", "/account/settings", "/portal"))
            add(f"https://{dom}{lpath}", "benign_login")
        elif choice == 6:
            dom = f"{noun}{adj}{idx}.{tld}"
            add(f"https://{dom}/news/2026/{rng.randint(1, 12):02d}/annual-compliance-summary-and-checklist", "benign_long_path")
        elif choice == 7:
            base = rng.choice(_INTL_BENIGN)
            add(f"https://{base}-{idx}.de{rng.choice(('/info', '/kontakt', '/preise'))}", "benign_idn")
        elif choice == 8:
            rare_tld = rng.choice(("xyz", "shop", "work", "dev", "app", "co"))
            dom = f"{adj}{noun}{idx}.{rare_tld}"
            add(f"https://{dom}/catalog/{rng.choice(('shirts', 'prints', 'books', 'lamps'))}", "benign_rare_tld")
        elif choice == 9:
            word = rng.choice(("maple", "phase", "room", "beta", "city", "chaser", "appleseed", "amazement"))
            add(f"https://{word}-{noun}{idx}.{tld}{rng.choice(('/', '/about', '/products'))}", "benign_lookalike_word")
        elif choice == 10:
            # Neutral reserved .invalid / .test documentation URLs (learn .invalid alone != phishing).
            dom = f"{adj}-{noun}-{_rand_alpha_word(rng, 3, 5)}.{rng.choice(('invalid', 'test'))}"
            add(f"https://{dom}{rng.choice(('/about', '/docs', '/contact', '/'))}", "benign_reserved_tld")
        else:
            dom = f"{adj}{noun}{rng.randint(1, 999)}.{tld}"
            scheme = "https" if rng.random() > 0.1 else "http"
            add(f"{scheme}://{dom}/", "benign_simple")

    return rows


def _generate_phishing(rng: random.Random, count: int) -> list[tuple[str, int, str]]:
    rows: list[tuple[str, int, str]] = []
    seen: set[str] = set()

    def add(url: str, cat: str) -> None:
        if len(rows) < count and url not in seen:
            seen.add(url)
            rows.append((url, 1, cat))

    idx = 0
    while len(rows) < count:
        idx += 1
        choice = idx % 15
        word1 = rng.choice(_PHISH_WORDS)
        word2 = rng.choice(_PHISH_WORDS)
        rtld = rng.choice(_RISKY_TLDS)
        stld = rng.choice(_STD_PHISH_TLDS)
        mixed_tld = stld if rng.random() < 0.5 else rtld
        brand = rng.choice(_REAL_BRAND_WORDS)
        typo, _orig = rng.choice(_TYPOSQUAT_BRANDS)
        alpha_pad = _rand_alpha_word(rng, 3, 7)

        if choice == 0:
            # Typosquat / homoglyph brand impersonation (mixed TLDs, with or without digits).
            add(f"https://{typo}-{word1}.{mixed_tld}/{word2}/session?ref={alpha_pad}", "brand_typosquat_clean")
        elif choice == 1:
            # Digit-free brand + auth keywords on standard TLD (fixes digit/TLD shortcut bias!).
            scheme = "http" if rng.random() < 0.65 else "https"
            add(f"{scheme}://{brand}-{word1}-{alpha_pad}.{stld}/{word2}", "brand_hyphen_no_digits")
        elif choice == 2:
            # Digit-free generic credential lure (no brand name, plain HTTP + multi auth keywords).
            p1 = rng.choice(_GENERIC_LURE_PREFIXES)
            p2 = rng.choice(_GENERIC_LURE_SUFFIXES)
            add(f"http://{p1}-{p2}-{alpha_pad}.{stld}/{word1}", "generic_lure_no_digits")
        elif choice == 3:
            # Digit-free brand lookalike with common domain (.com/.net/.org).
            add(f"https://{typo}.{stld}/{word1}", "short_typosquat_std_tld")
        elif choice == 4:
            # Brand name in subdomain of attacker domain.
            add(f"https://{brand}.{word1}-{word2}-{alpha_pad}.{mixed_tld}/{word1}", "brand_subdomain")
        elif choice == 5:
            # High-entropy random host + auth path.
            rand_host = _rand_slug(rng, 10, 18)
            add(f"http://{rand_host}.{mixed_tld}/{brand}/{word1}?token={_rand_slug(rng, 12, 20)}", "random_host")
        elif choice == 6:
            # Raw IPv4 (public RFC 5737 / varied octets).
            o1 = rng.choice((198, 203, 185, 91, 45, 104, 159))
            o2, o3, o4 = rng.randint(1, 254), rng.randint(1, 254), rng.randint(1, 254)
            port = rng.choice(("", ":8080", ":8443", ":8000", ":3000"))
            add(f"{rng.choice(('http', 'https'))}://{o1}.{o2}.{o3}.{o4}{port}/{brand}/{word1}", "raw_ipv4")
        elif choice == 7:
            # Obfuscated IP (decimal, hex, octal).
            ob, oc, od = rng.randint(1, 250), rng.randint(1, 250), rng.randint(1, 250)
            if idx % 3 == 0:
                host = str((185 << 24) | (ob << 16) | (oc << 8) | od)
            elif idx % 3 == 1:
                host = f"0x{185:02x}{ob:02x}{oc:02x}{od:02x}"
            else:
                host = f"0{185:o}.0{ob:o}.{oc}.{od}"
            add(f"http://{host}/{word1}/{brand}", "obfuscated_ip")
        elif choice == 8:
            # Userinfo '@' trick.
            add(f"https://www.{brand}.com@{word1}-{alpha_pad}.{mixed_tld}/{word2}", "at_userinfo")
        elif choice == 9:
            # Redirect parameter wrapping another destination.
            rkey = rng.choice(_REDIRECT_KEYS)
            add(
                f"https://{word1}-{alpha_pad}.{mixed_tld}/auth?{rkey}=https%3A%2F%2F{brand}-{word2}.{mixed_tld}%2Flogin",
                "redirect_param",
            )
        elif choice == 10:
            # Deep nested subdomains + hyphens.
            sub = f"{brand}.{word1}.{word2}.secure-portal"
            add(f"https://{sub}.{_rand_alpha_word(rng, 6, 10)}.{mixed_tld}/verify", "deep_subdomain")
        elif choice == 11:
            # URL shortener phishing sample.
            add(f"https://{rng.choice(_SHORTENERS)}/{_rand_slug(rng, 6, 8)}{idx}", "shortener_phish")
        elif choice == 12:
            # Plain HTTP with non-standard port or scheme mismatch + login path.
            port = rng.choice((8080, 8443, 8888, 9000, 443))
            add(f"http://{word1}-{brand}-{idx}.{stld}:{port}/login/verify", "http_auth_port")
        elif choice == 13:
            # Double slash + heavy percent encoding.
            add(
                f"https://{word1}-{idx}.{mixed_tld}//{brand}/%6C%6F%67%69%6E/%76%65%72%69%66%79?e=user%40firm.com",
                "obfuscated_path",
            )
        else:
            # Mixed-script / punycode homoglyph domain.
            mixed_labels = (
                f"p\u0430yp\u0430l-{alpha_pad}",
                f"micr\u043es\u043eft-{alpha_pad}",
                f"\u0430pple-id-{alpha_pad}",
                f"g\u043e\u043egle-{alpha_pad}",
                f"dr\u043epbox-{alpha_pad}",
                f"am\u0430zon-{alpha_pad}",
            )
            add(f"https://{rng.choice(mixed_labels)}.{mixed_tld}/{word1}", "idn_homoglyph")

    return rows


def generate_dataset(output_path: Path = OUTPUT_PATH, per_class: int = 1800, seed: int = 42) -> Path:
    rng = random.Random(seed)
    benign = _generate_benign(rng, per_class)
    phishing = _generate_phishing(rng, per_class)
    combined = benign + phishing
    rng.shuffle(combined)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["url", "label", "category"])
        writer.writerows(combined)
    return output_path


if __name__ == "__main__":
    out = generate_dataset()
    print(f"Wrote synthetic starter dataset to {out}")
