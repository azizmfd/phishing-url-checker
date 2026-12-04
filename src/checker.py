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
