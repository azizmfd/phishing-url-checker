from src.checker import analyze_url, edit_distance, get_verdict


def test_legit_url_has_zero_score():
    result = analyze_url("https://github.com")
    assert result["score"] == 0
    assert result["reasons"] == []


def test_url_without_scheme_is_handled():
    assert analyze_url("github.com")["score"] == 0


def test_ip_address_and_at_symbol():
    result = analyze_url("http://paypal.com@192.168.1.5/login")
    assert result["score"] == 65
    assert len(result["reasons"]) == 3


def test_suspicious_tld_hyphens_and_http():
    result = analyze_url("http://secure-login-bank-update.xyz")
    assert result["score"] == 35


def test_url_shortener():
    assert analyze_url("https://bit.ly/abc123")["score"] == 15


def test_punycode_domain():
    assert analyze_url("https://xn--pple-43d.com")["score"] == 20


def test_long_url():
    assert analyze_url("https://example.com/" + "a" * 80)["score"] == 10


def test_many_subdomains():
    assert analyze_url("https://a.b.c.d.example.com")["score"] == 15


def test_verdict_thresholds():
    assert get_verdict(0) == "SÛR"
    assert get_verdict(29) == "SÛR"
    assert get_verdict(30) == "SUSPECT"
    assert get_verdict(59) == "SUSPECT"
    assert get_verdict(60) == "DANGEREUX"


# --- Typosquatting / imitation de marque ---

def test_official_domains_are_not_flagged():
    assert analyze_url("https://paypal.com")["score"] == 0
    assert analyze_url("https://support.google.com")["score"] == 0
    assert analyze_url("https://google.dz")["score"] == 0
    assert analyze_url("https://pages.github.io")["score"] == 0


def test_unrelated_domain_is_not_flagged():
    assert analyze_url("https://example.com")["score"] == 0


def test_digit_substitution():
    assert analyze_url("https://paypa1.com")["score"] == 35
    assert analyze_url("https://goog1e.com")["score"] == 35
    assert analyze_url("https://amaz0n.com")["score"] == 35


def test_rn_looks_like_m():
    assert analyze_url("https://rnicrosoft.com")["score"] == 35


def test_one_letter_typo():
    assert analyze_url("https://paypall.com")["score"] == 35


def test_brand_with_suspicious_tld():
    # imitation de marque (35) + extension suspecte (15)
    assert analyze_url("https://paypal.xyz")["score"] == 50


def test_brand_inside_fake_domain():
    # plusieurs tirets (10) + marque dans un domaine non officiel (20)
    assert analyze_url("https://paypal-secure-login.com")["score"] == 30
    assert analyze_url("https://mygithub.com")["score"] == 20


def test_edit_distance():
    assert edit_distance("abc", "abc") == 0
    assert edit_distance("paypal", "paypa1") == 1
    assert edit_distance("kitten", "sitting") == 3
