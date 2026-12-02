import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse
import requests


def check_ssl_certificate(url):
    find = []
    parsed = urlparse(url)
    hostn = parsed.hostname
    port = parsed.port or 443

    if parsed.scheme != "https":
        find.append({
            "category": "SSL/TLS",
            "severity": "High",
            "title": "Le site web n'utilise pas le protocole HTTPS",
            "detail": f"L'URL utilisée ({url}) n'est pas chiffrée via TLS.",
            "remediation": "Activez un certificat SSL/TLS et redirigez tout le trafic HTTP vers HTTPS."
        })
        return find

    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostn, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostn) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()

                not_after_str = cert.get("notAfter")
                expiry_date = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (expiry_date - datetime.now(timezone.utc)).days

                issuer = dict(x[0] for x in cert.get("issuer", []))
                issuer_name = issuer.get("organizationName", "Unknown")

                if days_left < 0:
                    find.append({
                        "category": "SSL/TLS",
                        "severity": "Critical",
                        "title": "Certificat SSL expiré",
                        "detail": f"Expiré depuis {abs(days_left)} jours ({tls_version} - {issuer_name}).",
                        "remediation": "Renouvelez immédiatement le certificat SSL/TLS."
                    })
                elif days_left < 30:
                    find.append({
                        "category": "SSL/TLS",
                        "severity": "Medium",
                        "title": "Certificat SSL proche de l'expiration",
                        "detail": f"Il reste {days_left} jours avant expiration ({tls_version} - {issuer_name}).",
                        "remediation": "Mettez à jour le certificat avant l'interruption du service."
                    })
                else:
                    find.append({
                        "category": "SSL/TLS",
                        "severity": "Info",
                        "title": "Certificat SSL valide et activé",
                        "detail": f"Protocole : {tls_version} | Émetteur : {issuer_name} | Valable pour {days_left} jours.",
                        "remediation": "Aucune action requise."
                    })
    except ssl.SSLCertVerificationError as e:
        find.append({
            "category": "SSL/TLS",
            "severity": "Critical",
            "title": "Échec de validation du certificat SSL",
            "detail": str(e),
            "remediation": "Assurez-vous que la chaîne de certificats (Certificate Chain) est correctement installée et correspond au domaine."
        })
    except Exception as e:
        find.append({
            "category": "SSL/TLS",
            "severity": "High",
            "title": "Impossible d'établir la connexion TLS",
            "detail": str(e),
            "remediation": "Vérifiez que le port 443 est ouvert et supporte HTTPS."
        })

    return find


def check_security_headers(head):
    find = []
    header_lower = {k.lower(): v for k, v in head.items()}

    required_headers = [
        ("strict-transport-security", "High", "En-tête HSTS absent (Strict-Transport-Security)",
         "Le navigateur n'est pas forcé à utiliser HTTPS, ce qui facilite les attaques Downgrade.",
         "Ajoutez l'en-tête : Strict-Transport-Security: max-age=31536000; includeSubDomains"),
        ("content-security-policy", "High", "En-tête CSP absent (Content-Security-Policy)",
         "L'absence de CSP augmente le risque d'attaques XSS et d'injection de scripts.",
         "Configurez une politique Content-Security-Policy limitant les sources autorisées."),
        ("x-frame-options", "Medium", "En-tête X-Frame-Options absent",
         "Le site web est vulnérable aux attaques de type Clickjacking via les iframes.",
         "Ajoutez : X-Frame-Options: DENY ou SAMEORIGIN."),
        ("x-content-type-options", "Medium", "En-tête X-Content-Type-Options absent",
         "Le navigateur pourrait deviner le type de contenu (MIME Sniffing).",
         "Ajoutez : X-Content-Type-Options: nosniff"),
        ("referrer-policy", "Low", "En-tête Referrer-Policy absent",
         "Des liens internes sensibles peuvent être divulgués lors de la navigation vers des sites externes.",
         "Ajoutez : Referrer-Policy: strict-origin-when-cross-origin"),
        ("permissions-policy", "Low", "En-tête Permissions-Policy absent",
         "Les autorisations du navigateur (caméra, microphone, localisation) ne sont pas restreintes.",
         "Ajoutez Permissions-Policy pour restreindre les fonctionnalités non utilisées.")
    ]

    for header_key, severity, title, detail, remediation in required_headers:
        if header_key not in header_lower:
            find.append({
                "category": "Security Headers",
                "severity": severity,
                "title": title,
                "detail": detail,
                "remediation": remediation
            })

    for leak_header in ["server", "x-powered-by", "x-aspnet-version"]:
        if leak_header in header_lower:
            find.append({
                "category": "Information Disclosure",
                "severity": "Low",
                "title": f"Révélation d'informations techniques via l'en-tête ({leak_header})",
                "detail": f"Valeur exposée : {header_lower[leak_header]}",
                "remediation": f"Masquez ou retirez l'en-tête {leak_header} de la configuration du serveur."
            })

    return find


def check_cookies(response):
    find = []
    if not response.cookies:
        return find

    for cookie in response.cookies:
        rest_lower = {k.lower(): v for k, v in cookie._rest.items()}

        if not cookie.secure:
            find.append({
                "category": "Cookie Security",
                "severity": "High",
                "title": f"Cookie '{cookie.name}' sans attribut Secure",
                "detail": f"Le cookie '{cookie.name}' peut être envoyé via HTTP non sécurisé.",
                "remediation": f"Activez l'attribut Secure sur '{cookie.name}' pour le transmettre uniquement via HTTPS."
            })

        if "httponly" not in rest_lower:
            find.append({
                "category": "Cookie Security",
                "severity": "Medium",
                "title": f"Cookie '{cookie.name}' sans attribut HttpOnly",
                "detail": "Le cookie est accessible via JavaScript côté client (risque XSS).",
                "remediation": f"Activez l'attribut HttpOnly sur '{cookie.name}' pour bloquer l'accès via document.cookie."
            })

        if "samesite" not in rest_lower:
            find.append({
                "category": "Cookie Security",
                "severity": "Low",
                "title": f"Cookie '{cookie.name}' sans attribut SameSite",
                "detail": "Le cookie peut être envoyé lors de requêtes cross-site (risque CSRF).",
                "remediation": f"Définissez SameSite=Lax ou SameSite=Strict sur '{cookie.name}'."
            })

    return find


def check_security_txt(base_url, timeout=10):
    parsed = urlparse(base_url)
    root_url = f"{parsed.scheme}://{parsed.netloc}/.well-known/security.txt"
    try:
        res = requests.get(root_url, timeout=timeout, allow_redirects=True)
        if res.status_code == 200 and "contact:" in res.text.lower():
            return [{
                "category": "Recon & Policy",
                "severity": "Info",
                "title": "Fichier security.txt présent",
                "detail": f"La politique de sécurité est disponible à l'adresse {root_url}",
                "remediation": "Aucune action requise."
            }]
    except requests.RequestException:
        pass

    return [{
        "category": "Recon & Policy",
        "severity": "Info",
        "title": "Fichier security.txt absent",
        "detail": "Le fichier /.well-known/security.txt n'est pas disponible pour faciliter le contact des chercheurs en sécurité.",
        "remediation": "Il est recommandé d'ajouter un fichier security.txt contenant un contact sécurisé."
    }]