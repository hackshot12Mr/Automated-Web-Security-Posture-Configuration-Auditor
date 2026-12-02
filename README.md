# 🛡️ Automated Web Security Posture & Configuration Auditor

A lightweight Python CLI tool that audits the security posture of web applications by inspecting TLS/SSL certificates, HTTP security headers, cookie flags, and security disclosure policies (`security.txt`). It calculates a weighted security score (**0–100**, Grade **A–F**) and exports clean **HTML** (dark-mode) and **JSON** reports.

## ✨ Features

- **SSL/TLS Verification:** Checks HTTPS usage, certificate validity, expiration dates, and untrusted chains.
- **HTTP Security Headers:** Audits `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`, plus detects information leaks (`Server`, `X-Powered-By`).
- **Cookie Security Analysis:** Flags cookies missing `Secure`, `HttpOnly`, or `SameSite` attributes.
- **Vulnerability Disclosure Check:** Verifies the presence of `/.well-known/security.txt`.
- **Scoring & Reporting:** Computes a severity-based grade (`A` to `F`) with console output, JSON export, and a dark-mode HTML dashboard.

## 📁 Project Structure

```text
web-security-auditor/
├── scanner.py         # CLI entry point, request handling, and grading logic
├── checks.py          # Modular security checks (SSL, headers, cookies, security.txt)
├── reporter.py        # Console, JSON, and HTML report generators
├── requirements.txt   # Python dependencies
└── README.md
```
🚀 Installation
git clone https://github.com/hackshot12Mr/Automated-Web-Security-Posture-Configuration-Auditor.git
cd web-security-auditor
pip install -r requirements.txt

💻 Usage
Run a basic console scan:
python scanner.py -u [https://example.com](https://example.com)

Export an HTML report:
python scanner.py -u [https://example.com](https://example.com) -o report.html

Export a JSON report with a custom timeout:
python scanner.py -u [https://example.com](https://example.com) --timeout 15 -o report.json

⚠️ Legal Disclaimer
This tool is intended strictly for educational purposes and authorized security assessments. Do not scan targets without explicit permission from the owner.
