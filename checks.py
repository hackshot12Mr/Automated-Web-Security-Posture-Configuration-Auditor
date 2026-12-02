import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse
import requests
import sns.resolver


def check_https_redirect(url, timeout=10):
    find = []
    parsed = urlparse(url)
    hostn = parsed.hostname
    if not hostn:
        return find

    http_url = f"http://{hostn}"
    try:
        res = requests.get(
            http_url,
            timeout=timeout,
            allow_redirects=False,
            headers={"User-Agent": "WebSecurityAuditor/2.0"}
        )
        location = res.headers.get("Location", "")
        if res.status_code in (301, 302, 307, 308) and location.lower().startswith("https://"):
            find.append({
                "category": "Transport Security",
                "severity": "Info",
                "title": "Redirection automatique HTTP vers HTTPS activée",
                "detail": f"Le trafic HTTP ({http_url}) est redirigé vers {location} (code {res.status_code}).",
                "remediation": "Aucune action requise."
            })
        else:
            find.append({
                "category": "Transport Security",
                "severity": "Medium",
                "title": "Absence de redirection automatique HTTP vers HTTPS",
                "detail": f"L'accès via {http_url} ne redirige pas automatiquement vers HTTPS (code {res.status_code}).",
                "remediation": "Configurez une redirection permanente (301) de HTTP vers HTTPS sur votre serveur web."
            })
    except requests.RequestException:
        find.append({
            "category": "Transport Security",
            "severity": "Info",
            "title": "Port HTTP (80) inaccessible ou fermé",
            "detail": f"Aucune réponse sur {http_url}, le site semble n'accepter que le trafic chiffré ou filtre le port 80.",
            "remediation": "Aucune action requise si le service est uniquement exposé en HTTPS."
        })

    return find


def check_dns_security(url):
    find = []
    parsed = urlparse(url)
    hostn = parsed.hostname
    if not hostn:
        return find

    # Nettoyage du préfixe www. pour interroger le domaine principal
    domain = hostn[4:] if hostn.startswith("www.") else hostn

    # 1. Vérification SPF
    spf_found = False
    spf_record = ""
    try:
        answers = dns.resolver.resolve(domain, "TXT", lifetime=5)
        for rdata in answers:
            txt_value = "".join(part.decode("utf-8", errors="ignore") for part in rdata.strings)
            if txt_value.lower().startswith("v=spf1"):
                spf_found = True
                spf_record = txt_value
                break
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
        pass
    except Exception:
        pass

    if spf_found:
        find.append({
            "category": "DNS Security",
            "severity": "Info",
            "title": "Enregistrement DNS SPF présent",
            "detail": f"Politique SPF détectée pour {domain} : {spf_record}",
            "remediation": "Aucune action requise."
        })
    else:
        find.append({
            "category": "DNS Security",
            "severity": "Medium",
            "title": "Enregistrement DNS SPF absent",
            "detail": f"Aucun enregistrement TXT SPF (v=spf1) n'a été trouvé pour {domain}, ce qui facilite l'usurpation d'e-mails (Spoofing).",
            "remediation": "Ajoutez un enregistrement DNS TXT SPF autorisant uniquement vos serveurs d'envoi légitimes."
        })

    # 2. Vérification DMARC
    dmarc_domain = f"_dmarc.{domain}"
    dmarc_found = False
    dmarc_record = ""
    try:
        answers = dns.resolver.resolve(dmarc_domain, "TXT", lifetime=5)
        for rdata in answers:
            txt_value = "".join(part.decode("utf-8", errors="ignore") for part in rdata.strings)
            if txt_value.lower().startswith("v=dmarc1"):
                dmarc_found = True
                dmarc_record = txt_value
                break
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
        pass
    except Exception:
        pass

    if dmarc_found:
        find.append({
            "category": "DNS Security",
            "severity": "Info",
            "title": "Enregistrement DNS DMARC présent",
            "detail": f"Politique DMARC détectée sur {dmarc_domain} : {dmarc_record}",
            "remediation": "Aucune action requise."
        })
    else:
        find.append({
            "category": "DNS Security",
            "severity": "Medium",
            "title": "Enregistrement DNS DMARC absent",
            "detail": f"Aucun enregistrement TXT DMARC n'a été trouvé sur {dmarc_domain}, réduisant la protection contre le phishing.",
            "remediation": "Configurez un enregistrement TXT sur _dmarc.<domaine> (ex : v=DMARC1; p=quarantine; rua=mailto:dmarc@domaine.com)."
        })

    return find
