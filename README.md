# 🛡️ Web Security Auditor (v2.0)

Outil d'audit automatisé en ligne de commande (CLI) développé en Python permettant d'évaluer la posture de sécurité et la configuration d'un ou plusieurs sites web, avec génération de rapports détaillés en **console**, **JSON** et **HTML**.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Version](https://img.shields.io/badge/Version-2.0-green)
![Focus](https://img.shields.io/badge/Focus-Defensive%20Security-informational)

---

## ✨ Fonctionnalités (v2.0)

* **Analyse SSL/TLS :** Vérification de la validité, de l'émetteur, du protocole TLS et de la date d'expiration du certificat.
* **Redirection HTTPS :** Détection de la redirection automatique du trafic HTTP (port 80) vers HTTPS.
* **En-têtes de sécurité HTTP :** Audit des en-têtes essentiels (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`) et détection des fuites d'informations serveur (`Server`, `X-Powered-By`, `X-AspNet-Version`).
* **Sécurité des Cookies :** Contrôle des attributs `Secure`, `HttpOnly` et `SameSite`.
* **Sécurité DNS (Anti-Spoofing) :** Vérification de la présence des enregistrements TXT **SPF** et **DMARC**.
* **Politique de divulgation :** Recherche du fichier standard `/.well-known/security.txt`.
* **Mode Multi-Cibles :** Analyse en lot à partir d'un fichier texte (`urls.txt`).
* **Notation & Reporting :** Attribution d'un score sur 100 (note de **A** à **F**) avec affichage console et export en **JSON** ou **HTML** (thème sombre).

---

## 📂 Structure du projet

```text
web-security-auditor/
├── scanner.py         # Point d'entrée CLI, gestion mono/multi-cibles et calcul du score
├── checks.py          # Modules d'audit (SSL, HTTPS, Headers, Cookies, DNS, security.txt)
├── reporter.py        # Affichage console et exportation des rapports (JSON / HTML)
├── requirements.txt   # Dépendances Python
├── .gitignore         # Fichiers exclus du dépôt Git
└── README.md          # Documentation du projet
```

---

## ⚙️ Installation

1. **Cloner le dépôt :**
```bash
git clone https://github.com/hackshot12Mr/Automated-Web-Security-Posture-Configuration-Auditor.git
cd web-security-auditor
```

2. **Installer les dépendances :**
```bash
python -m pip install -r requirements.txt
```

---

## 🚀 Utilisation

### 1. Auditer un seul site web
```bash
python scanner.py -u [https://example.com](https://example.com)
```

### 2. Exporter le rapport en HTML ou JSON
```bash
python scanner.py -u [https://example.com](https://example.com) -o rapport.html
python scanner.py -u [https://example.com](https://example.com) -o rapport.json
```

### 3. Auditer plusieurs sites depuis un fichier (`urls.txt`)
Créez un fichier `urls.txt` contenant une URL par ligne (les lignes commençant par `#` sont ignorées) :
```text
[https://www.google.com](https://www.google.com)
[https://example.com](https://example.com)
[https://github.com](https://github.com)
```

Puis lancez l'analyse en lot :
```bash
python scanner.py -f urls.txt -o rapport.html
```
> *En mode multi-cibles avec export HTML, un rapport distinct est généré pour chaque domaine (ex. `rapport_example.com.html`). En export JSON, tous les résultats sont regroupés dans un seul fichier.*

### Options disponibles

| Option | Description |
| :--- | :--- |
| `-u`, `--url` | URL unique à analyser |
| `-f`, `--file` | Fichier texte contenant une liste d'URLs (une par ligne) |
| `-o`, `--output` | Chemin du rapport à exporter (`.html` ou `.json`) |
| `--timeout` | Délai d'attente maximal par requête en secondes (défaut : `10`) |

---

## 📊 Système de notation

Chaque analyse démarre avec un score de **100 points**, ajusté selon la sévérité des problèmes détectés :

### Barème des pénalités

| Sévérité | Pénalité |
| :--- | :--- |
| **Critical** | -30 pts |
| **High** | -15 pts |
| **Medium** | -8 pts |
| **Low** | -3 pts |
| **Info** | 0 pt |

### Échelle des notes

| Note finale | Plage de score |
| :--- | :--- |
| **A** | 90 – 100 |
| **B** | 80 – 89 |
| **C** | 65 – 79 |
| **D** | 50 – 64 |
| **F** | 0 – 49 |

---

## ⚠️ Avertissement

Cet outil effectue uniquement des vérifications passives et non intrusives de configuration publique. Il est conçu à des fins éducatives et d'audit défensif. Utilisez-le uniquement sur des domaines que vous possédez ou pour lesquels vous disposez d'une autorisation explicite.

---

## 👤 Auteur

**Fedi Abdelmalak** — Projet Cybersécurité (2026)
