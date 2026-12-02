import argparse
from datetime import datetime
import os
import re
from urllib.parse import urlparse
import requests
import urllib3

from checks import (
    check_cookies,
    check_dns_security,
    check_https_redirect,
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


def sanitize_filename(url):
    host = urlparse(url).hostname or "target"
    return re.sub(r"[^a-zA-Z0-9.-]", "_", host)


def audit_target(raw_url, timeout):
    target_url = normalize_url(raw_url)
    print(f"\nAnalyse en cours pour : {target_url} ...")

    response = None
    try:
        response = requests.get(
            target_url,
            timeout=timeout,
            headers={"User-Agent": "WebSecurityAuditor/2.0"}
        )
    except requests.exceptions.SSLError:
        print("⚠️ Erreur SSL détectée : poursuite de l'analyse sans vérification TLS pour inspecter les en-têtes...")
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        try:
            response = requests.get(
                target_url,
                timeout=timeout,
                headers={"User-Agent": "WebSecurityAuditor/2.0"},
                verify=False
            )
        except requests.RequestException as e:
            print(f"❌ Impossible d'accéder au site {target_url} : {e}")
            return None
    except requests.RequestException as e:
        print(f"❌ Impossible d'accéder au site {target_url} : {e}")
        return None

    findings = []
    findings.extend(check_ssl_certificate(target_url))
    findings.extend(check_https_redirect(target_url, timeout=timeout))
    findings.extend(check_security_headers(response.headers))
    findings.extend(check_cookies(response))
    findings.extend(check_dns_security(target_url))
    findings.extend(check_security_txt(target_url, timeout=timeout))

    score, grade = calculate_grade(findings)
    severity_summary = {
        "Critical": sum(1 for f in findings if f["severity"] == "Critical"),
        "High": sum(1 for f in findings if f["severity"] == "High"),
        "Medium": sum(1 for f in findings if f["severity"] == "Medium"),
        "Low": sum(1 for f in findings if f["severity"] == "Low"),
        "Info": sum(1 for f in findings if f["severity"] == "Info"),
    }

    return {
        "target_url": target_url,
        "status_code": response.status_code,
        "scan_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "score": score,
        "grade": grade,
        "severity_summary": severity_summary,
        "findings": findings,
    }


def load_urls_from_file(file_path):
    if not os.path.isfile(file_path):
        print(f"❌ Fichier introuvable : {file_path}")
        return []
    urls = []
    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            clean = line.strip()
            if clean and not clean.startswith("#"):
                urls.append(clean)
    return urls


def main():
    parser = argparse.ArgumentParser(
        description="Automated Web Security Posture & Configuration Auditor (v2.0)"
    )
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument("-u", "--url", help="URL unique du site web à auditer (ex: https://example.com)")
    target_group.add_argument("-f", "--file", help="Fichier texte contenant une liste d'URLs à auditer (une par ligne)")
    parser.add_argument("-o", "--output", help="Fichier de rapport à exporter (.json ou .html)")
    parser.add_argument("--timeout", type=int, default=10, help="Délai d'attente en secondes (par défaut: 10)")

    args = parser.parse_args()

    # Mode cible unique
    if args.url:
        report = audit_target(args.url, args.timeout)
        if not report:
            return
        print_console_report(report)

        if args.output:
            if args.output.lower().endswith(".json"):
                export_json(report, args.output)
            elif args.output.lower().endswith(".html"):
                export_html(report, args.output)
            else:
                print("⚠️ Format du rapport non supporté. Veuillez utiliser l'extension .json ou .html")
        return

    # Mode liste de cibles (-f urls.txt)
    urls = load_urls_from_file(args.file)
    if not urls:
        print("⚠️ Aucune URL valide trouvée dans le fichier.")
        return

    print(f"📋 {len(urls)} cible(s) chargée(s) depuis {args.file}")
    all_reports = []

    for url in urls:
        report = audit_target(url, args.timeout)
        if report:
            print_console_report(report)
            all_reports.append(report)

    if args.output and all_reports:
        if args.output.lower().endswith(".json"):
            export_json(all_reports, args.output)
        elif args.output.lower().endswith(".html"):
            base, ext = os.path.splitext(args.output)
            for rep in all_reports:
                safe_name = sanitize_filename(rep["target_url"])
                out_file = f"{base}_{safe_name}{ext}"
                export_html(rep, out_file)
        else:
            print("⚠️ Format du rapport non supporté. Veuillez utiliser l'extension .json ou .html")


if __name__ == "__main__":
    main()
