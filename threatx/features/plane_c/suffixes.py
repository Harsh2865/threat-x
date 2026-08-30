"""Bundled public-suffix list.

tldextract, the usual choice, fetches the list over the network on first use.
The enclave has no route out, so that would either fail or quietly fall back to
a stale snapshot. A static list ships instead.

Only multi-part suffixes need to be listed; anything else falls back to the last
label. Getting eTLD+1 wrong wrecks the tunnelling features, because a tunnel is
defined by many subdomains under *one* registered domain.
"""

from __future__ import annotations

MULTI_PART_SUFFIXES: frozenset[str] = frozenset(
    {
        # India, which is what a critical-infrastructure deployment here sees most
        "co.in",
        "net.in",
        "org.in",
        "gen.in",
        "firm.in",
        "ind.in",
        "gov.in",
        "nic.in",
        "ac.in",
        "edu.in",
        "res.in",
        "mil.in",
        # United Kingdom
        "co.uk",
        "org.uk",
        "me.uk",
        "ltd.uk",
        "plc.uk",
        "net.uk",
        "sch.uk",
        "ac.uk",
        "gov.uk",
        "nhs.uk",
        "police.uk",
        "mod.uk",
        # Australia / New Zealand
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "gov.au",
        "asn.au",
        "id.au",
        "co.nz",
        "net.nz",
        "org.nz",
        "govt.nz",
        "ac.nz",
        # Other common two-part ccTLDs
        "com.br",
        "net.br",
        "org.br",
        "gov.br",
        "com.cn",
        "net.cn",
        "org.cn",
        "gov.cn",
        "ac.cn",
        "com.hk",
        "org.hk",
        "com.sg",
        "com.my",
        "com.tw",
        "co.jp",
        "or.jp",
        "ne.jp",
        "ac.jp",
        "go.jp",
        "co.kr",
        "or.kr",
        "com.mx",
        "com.ar",
        "com.co",
        "com.tr",
        "com.sa",
        "com.eg",
        "co.za",
        "org.za",
        "gov.za",
        "co.il",
        "org.il",
        "ac.il",
        "gov.il",
        "com.ua",
        "com.pl",
        "com.ru",
        "org.ru",
        "net.ru",
        "com.es",
        "com.pt",
        "com.gr",
        "com.vn",
        "com.ph",
        "co.th",
        "or.th",
        # Hosting suffixes where each label is a separate owner, which is the
        # case that matters: treating them as one domain would merge unrelated
        # sites into a single entity.
        "github.io",
        "gitlab.io",
        "netlify.app",
        "vercel.app",
        "pages.dev",
        "workers.dev",
        "herokuapp.com",
        "azurewebsites.net",
        "cloudapp.net",
        "appspot.com",
        "firebaseapp.com",
        "web.app",
        "blogspot.com",
        "s3.amazonaws.com",
        "cloudfront.net",
        "elb.amazonaws.com",
    }
)


def split_domain(qname: str) -> tuple[str, str, str]:
    """Return (subdomain, registered_domain, suffix).

    ``a.b.example.co.uk`` -> ``("a.b", "example.co.uk", "co.uk")``.
    """
    name = qname.strip(".").lower()
    if not name:
        return "", "", ""
    parts = name.split(".")
    if len(parts) == 1:
        return "", name, name

    for depth in (3, 2):
        if len(parts) > depth:
            candidate = ".".join(parts[-depth:])
            if candidate in MULTI_PART_SUFFIXES:
                registered = ".".join(parts[-(depth + 1) :])
                return ".".join(parts[: -(depth + 1)]), registered, candidate

    suffix = parts[-1]
    registered = ".".join(parts[-2:])
    return ".".join(parts[:-2]), registered, suffix
