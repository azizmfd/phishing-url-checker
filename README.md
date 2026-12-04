# Phishing URL Checker

A lightweight command-line tool that analyzes URLs and flags common phishing indicators using heuristic checks. It outputs a risk score (0-100), a verdict, and the exact reasons behind it.

> Educational project: it is a heuristic tool, not a replacement for professional threat-intelligence services.

## Features

- Risk score from 0 to 100 with a clear verdict: **SAFE**, **SUSPICIOUS** or **DANGEROUS**
- Explains every detection, so the result is never a black box
- Detects brand impersonation (typosquatting) with look-alike character and one-typo tolerance
- Analyzes several URLs in a single command
- Handles URLs written without a scheme (`example.com`)
- Unit-tested with pytest

## Detection rules

| Check | Points | Why it matters |
|-------|--------|----------------|
| Brand impersonation (typosquatting, e.g. `paypa1.com`) | 35 | Mimics a well-known brand using look-alike characters or a typo |
| Domain is an IP address | 30 | Legitimate sites rarely use raw IPs |
| `@` in the URL | 25 | Hides the real destination after the `@` |
| Punycode domain (`xn--`) | 20 | Can imitate other characters (homograph attacks) |
| Brand name inside an unofficial domain | 20 | e.g. `paypal-secure-login.com` tries to look trustworthy |
| Too many subdomains | 15 | Used to fake a trusted brand name |
| Suspicious TLD | 15 | Cheap TLDs often abused by attackers |
| URL shortener | 15 | Hides the final destination |
| No HTTPS | 10 | Unencrypted connection |
| Very long URL | 10 | Used to hide malicious parts |
| Multiple hyphens in domain | 10 | Typical of fake "secure-login-bank" domains |

Verdict thresholds: `0-29` safe, `30-59` suspicious, `60-100` dangerous.

## Installation

```bash
git clone https://github.com/azizmfd/phishing-url-checker.git
cd phishing-url-checker
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python3 -m src.main https://github.com "http://paypal.com@192.168.1.5/login"
```

Example output:

```
URL     : http://paypal.com@192.168.1.5/login
Score   : 65/100
Verdict : DANGEROUS
Reasons :
  - Domain is an IP address
  - '@' symbol in URL
  - Unencrypted connection (HTTP)
```

## Tests

```bash
python3 -m pytest -v
```

## Limitations and roadmap

- Heuristics only: no reputation database yet, so false positives and false negatives are possible
- Small built-in brand list; the domain parsing ignores multi-part TLDs such as `.co.uk`
- [x] Typosquatting detection against a list of popular brands
- [ ] Domain age lookup (WHOIS)
- [ ] SSL certificate inspection
- [ ] VirusTotal / Google Safe Browsing integration
- [ ] JSON output option

## Author

Aziz Mahfoud, cybersecurity Master's student.
