"""Interface en ligne de commande du Phishing URL Checker."""

import argparse

from src.checker import analyze_url, get_verdict


def main():
    parser = argparse.ArgumentParser(
        description="Analyse une ou plusieurs URL pour détecter des signes de phishing."
    )
    parser.add_argument("urls", nargs="+", help="URL(s) à analyser")
    args = parser.parse_args()

    for url in args.urls:
        result = analyze_url(url)
        verdict = get_verdict(result["score"])

        print(f"\nURL     : {result['url']}")
        print(f"Score   : {result['score']}/100")
        print(f"Verdict : {verdict}")
        if result["reasons"]:
            print("Raisons :")
            for reason in result["reasons"]:
                print(f"  - {reason}")


if __name__ == "__main__":
    main()
