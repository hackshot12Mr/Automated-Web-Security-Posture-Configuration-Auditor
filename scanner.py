import argparse
from datetime import datetime
import requests
import urllib3

from checks import (
    check_cookies,
    check_security_headers,
    check_security_txt,
    check_ssl_certificate,
)
from reporter import export_html, export_json, print_console_report


def calculate_grade(findings):
    penalties = {
        "Critical": 30,
        "High": 15,
        "Medium": 8,
        "Low": 3,
        "Info": 0
    }
    score = 100
    for item in findings:
        score -= penalties.get(item["severity"], 0)
    score = max(0, score)

    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"

    return score, grade


def normalize_url(raw_url):
    raw_url = raw_url.strip()
    if not raw_url.startswith(("http://", "https://")):
        return f"https://{raw_url}"
    return raw_url


def main():
    parser = argparse.ArgumentParser(
        description="Automated Web Security Posture & Configuration Auditor"
    )
    parser.add_argument("-u", "--url", required=True, help="URL du site web à auditer (ex: https://example.com)")
    parser.add_argument("-o", "--output", help="Nom du fichier de rapport à exporter (.json ou .html)")
    parser.add_argument("--timeout", type=int, default=10, help="Délai d'attente en secondes (par défaut: 10)")

    args = parser.parse_args()
    target_url = normalize_url(args.url)

    print(f"scanning {target_url} ...")

    response = None
    try:
        response = requests.get(
            target_url,
            timeout=args.timeout,
            headers={"User-Agent": "WebSecurityAuditor/1.0"}
        )
    except requests.exceptions.SSLError:
        print("⚠️ Erreur SSL détectée : poursuite du scan sans vérification TLS pour analyser les en-têtes...")
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        try:
            response = requests.get(
                target_url,
                timeout=args.timeout,
                headers={"User-Agent": "WebSecurityAuditor/1.0"},
                verify=False
            )
        except requests.RequestException as e:
            print(f"impossible d'accéder au site: {e}")
            return
    except requests.RequestException as e:
        print(f"impossible d'accéder au site: {e}")
        return

    findings = []
    findings.extend(check_ssl_certificate(target_url))
    findings.extend(check_security_headers(response.headers))
    findings.extend(check_cookies(response))
    findings.extend(check_security_txt(target_url, timeout=args.timeout))

    score, grade = calculate_grade(findings)
    severity_summary = {
        "Critical": sum(1 for f in findings if f["severity"] == "Critical"),
        "High": sum(1 for f in findings if f["severity"] == "High"),
        "Medium": sum(1 for f in findings if f["severity"] == "Medium"),
        "Low": sum(1 for f in findings if f["severity"] == "Low"),
        "Info": sum(1 for f in findings if f["severity"] == "Info"),
    }

    report = {
        "target_url": target_url,
        "status_code": response.status_code,
        "scan_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "score": score,
        "grade": grade,
        "severity_summary": severity_summary,
        "findings": findings,
    }

    print_console_report(report)

    if args.output:
        if args.output.lower().endswith(".json"):
            export_json(report, args.output)
        elif args.output.lower().endswith(".html"):
            export_html(report, args.output)
        else:
            print("⚠️ Format du rapport non supporté. Veuillez utiliser l'extension .json ou .html")


if __name__ == "__main__":
    main()