"""Analyse heuristique d'une URL pour détecter des signes de phishing."""

import ipaddress
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "work"}
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly"}


def parse_url(url):
    """Parse l'URL, même si l'utilisateur n'a pas écrit le schéma (http/https)."""
    url = url.strip()
    if "://" not in url:
        url = "//" + url
    return urlparse(url)


# Chaque vérification renvoie (points, raison) si elle détecte quelque chose, sinon None.

def check_ip_address(host):
    try:
        ipaddress.ip_address(host)
        return 30, "Le domaine est une adresse IP"
    except ValueError:
        return None


def check_at_symbol(parsed):
    if "@" in parsed.netloc:
        return 25, "Présence de '@' (le vrai domaine est caché après le @)"
    return None


def check_no_https(parsed):
    if parsed.scheme == "http":
        return 10, "Connexion non chiffrée (HTTP au lieu de HTTPS)"
    return None


def check_length(url):
    if len(url) > 75:
        return 10, "URL anormalement longue"
    return None


def check_subdomains(host):
    if host.count(".") >= 4:
        return 15, "Trop de sous-domaines"
    return None


def check_hyphens(host):
    if host.replace("xn--", "").count("-") >= 2:
        return 10, "Plusieurs tirets dans le nom de domaine"
    return None


def check_suspicious_tld(host):
    if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
        return 15, "Extension de domaine souvent utilisée pour le phishing"
    return None


def check_shortener(host):
    if host in URL_SHORTENERS:
        return 15, "Raccourcisseur d'URL (destination cachée)"
    return None


def check_punycode(host):
    if "xn--" in host:
        return 20, "Domaine en punycode (risque de caractères imitant d'autres lettres)"
    return None


def analyze_url(url):
    """Lance toutes les vérifications et renvoie le score et les raisons."""
    parsed = parse_url(url)
    host = parsed.hostname or ""

    results = [
        check_ip_address(host),
        check_at_symbol(parsed),
        check_no_https(parsed),
        check_length(url),
        check_subdomains(host),
        check_hyphens(host),
        check_suspicious_tld(host),
        check_shortener(host),
        check_punycode(host),
        check_brand_impersonation(host),
    ]
    findings = [r for r in results if r is not None]

    score = min(sum(points for points, _ in findings), 100)
    reasons = [reason for _, reason in findings]
    return {"url": url, "score": score, "reasons": reasons}


def get_verdict(score):
    """Transforme le score en verdict lisible."""
    if score >= 60:
        return "DANGEREUX"
    if score >= 30:
        return "SUSPECT"
    return "SÛR"


# --- Détection d'imitation de marque (typosquatting) ---

# marque -> domaines officiels (tu pourras ajouter les tiens, par exemple des banques)
BRANDS = {
    "paypal": {"paypal.com"},
    "google": {"google.com", "google.fr", "google.dz"},
    "microsoft": {"microsoft.com", "live.com", "office.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.fr"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"},
    "github": {"github.com", "github.io"},
    "whatsapp": {"whatsapp.com"},
}

LEET_L = str.maketrans("01345", "oleas")  # 1 -> l
LEET_I = str.maketrans("01345", "oieas")  # 1 -> i


def registered_domain(host):
    """Renvoie les deux derniers labels (limite : ne gère pas les .co.uk)."""
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def edit_distance(a, b):
    """Distance de Levenshtein : nombre minimal de modifications entre a et b."""
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = curr
    return prev[-1]


def _variants(label):
    """Le label tel quel, plus ses versions 'dé-leetspeakées'."""
    variants = {label}
    for table in (LEET_L, LEET_I):
        variants.add(label.translate(table))
    for v in list(variants):
        variants.add(v.replace("rn", "m").replace("vv", "w"))
    return variants


def check_brand_impersonation(host):
    reg = registered_domain(host)
    if any(reg in legit for legit in BRANDS.values()):
        return None  # site officiel

    label = reg.split(".")[0]
    for brand in BRANDS:
        for v in _variants(label):
            if v == brand or (len(brand) >= 5 and edit_distance(v, brand) == 1):
                return 35, f"Domaine imitant la marque « {brand} » (typosquatting)"

    for brand in BRANDS:
        if brand in host:
            return 20, f"Nom de marque « {brand} » dans un domaine qui n'est pas le site officiel"
    return None
