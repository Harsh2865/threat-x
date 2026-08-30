"""Character n-gram scoring for domain labels.

An algorithmically generated label like ``xkqjwmzpvb`` is improbable under a
model fitted to real domain names, while ``cloudflare`` is not. Scoring is
per-character so long and short names stay comparable.

The bundled corpus is small on purpose: it ships with the code so an air-gapped
enclave has a working model out of the box, and it is replaced by a proper
Tranco-fitted model when one is available. Both paths use the same class, so
swapping the corpus does not change any calling code.
"""

from __future__ import annotations

import math
from collections import defaultdict

#: Common domain labels, enough to fit a usable bigram and trigram model.
BUNDLED_LABELS = [
    "google",
    "youtube",
    "facebook",
    "twitter",
    "instagram",
    "linkedin",
    "microsoft",
    "windows",
    "office",
    "outlook",
    "live",
    "bing",
    "azure",
    "amazon",
    "amazonaws",
    "cloudfront",
    "apple",
    "icloud",
    "netflix",
    "wikipedia",
    "wikimedia",
    "reddit",
    "github",
    "gitlab",
    "stackoverflow",
    "medium",
    "wordpress",
    "cloudflare",
    "fastly",
    "akamai",
    "akamaiedge",
    "digitalocean",
    "heroku",
    "vercel",
    "netlify",
    "zoom",
    "slack",
    "dropbox",
    "spotify",
    "adobe",
    "oracle",
    "salesforce",
    "sap",
    "ibm",
    "intel",
    "nvidia",
    "paypal",
    "visa",
    "mastercard",
    "stripe",
    "shopify",
    "ebay",
    "alibaba",
    "aliexpress",
    "flipkart",
    "gov",
    "india",
    "nic",
    "irctc",
    "sbi",
    "hdfc",
    "icici",
    "axisbank",
    "paytm",
    "phonepe",
    "zomato",
    "swiggy",
    "ndtv",
    "timesofindia",
    "hindustantimes",
    "indianexpress",
    "thehindu",
    "bbc",
    "cnn",
    "reuters",
    "mail",
    "email",
    "webmail",
    "smtp",
    "imap",
    "pop",
    "server",
    "host",
    "node",
    "cluster",
    "proxy",
    "gateway",
    "router",
    "switch",
    "firewall",
    "backup",
    "archive",
    "storage",
    "database",
    "sql",
    "redis",
    "kafka",
    "update",
    "updates",
    "download",
    "downloads",
    "static",
    "assets",
    "media",
    "images",
    "video",
    "audio",
    "content",
    "delivery",
    "network",
    "service",
    "api",
    "rest",
    "graph",
    "auth",
    "login",
    "secure",
    "portal",
    "admin",
    "dashboard",
    "console",
    "monitor",
    "metrics",
    "telemetry",
    "analytics",
    "tracking",
    "support",
    "help",
    "docs",
    "documentation",
    "wiki",
    "blog",
    "news",
    "forum",
    "community",
    "shop",
    "store",
    "payment",
    "checkout",
    "account",
    "profile",
    "settings",
    "search",
    "query",
    "index",
    "cache",
    "edge",
    "north",
    "south",
    "east",
    "west",
    "central",
    "region",
    "zone",
    "datacenter",
    "primary",
    "secondary",
    "production",
    "staging",
    "development",
    "testing",
    "sandbox",
    "preview",
    "beta",
    "alpha",
    "stable",
]


class CharNGramModel:
    """Add-one smoothed character n-gram model over domain labels."""

    def __init__(self, n: int = 2) -> None:
        if n < 2:
            raise ValueError("n must be at least 2")
        self.n = n
        self._counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self._context_totals: dict[str, int] = defaultdict(int)
        self._alphabet: set[str] = set()
        self.fitted = False

    def fit(self, labels: list[str]) -> CharNGramModel:
        for label in labels:
            text = f"^{label.lower()}$"
            self._alphabet.update(text)
            for i in range(len(text) - self.n + 1):
                context = text[i : i + self.n - 1]
                nxt = text[i + self.n - 1]
                self._counts[context][nxt] += 1
                self._context_totals[context] += 1
        self.fitted = True
        return self

    def log_likelihood(self, label: str) -> float:
        """Mean log2 probability per character. Higher means more name-like."""
        if not self.fitted or not label:
            return 0.0
        vocab = max(len(self._alphabet), 1)
        text = f"^{label.lower()}$"
        total = 0.0
        steps = 0
        for i in range(len(text) - self.n + 1):
            context = text[i : i + self.n - 1]
            nxt = text[i + self.n - 1]
            count = self._counts.get(context, {}).get(nxt, 0)
            denom = self._context_totals.get(context, 0)
            total += math.log2((count + 1) / (denom + vocab))
            steps += 1
        return total / steps if steps else 0.0


_bigram: CharNGramModel | None = None
_trigram: CharNGramModel | None = None


def bigram_model() -> CharNGramModel:
    global _bigram
    if _bigram is None:
        _bigram = CharNGramModel(2).fit(BUNDLED_LABELS)
    return _bigram


def trigram_model() -> CharNGramModel:
    global _trigram
    if _trigram is None:
        _trigram = CharNGramModel(3).fit(BUNDLED_LABELS)
    return _trigram
