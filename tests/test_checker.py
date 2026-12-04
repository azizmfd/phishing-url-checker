from src.checker import analyze_url, get_verdict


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
