import html
import json


def print_console_report(report):
    print("\n" + "=" * 70)
    print(f"Rapport de sécurité pour : {report['target_url']}")
    print(f"Date : {report['scan_date']} | Évaluation générale : [{report['grade']}] ({report['score']}/100)")
    print("=" * 70)

    summary = report["severity_summary"]
    print(
        f"Résumé -> Critical: {summary['Critical']} | High: {summary['High']} | "
        f"Medium: {summary['Medium']} | Low: {summary['Low']} | Info: {summary['Info']}"
    )
    print("-" * 70)

    for idx, item in enumerate(report["findings"], start=1):
        print(f"{idx}. [{item['severity'].upper()}] ({item['category']}) - {item['title']}")
        print(f"   Détail   : {item['detail']}")
        if item["severity"] != "Info":
            print(f"   Solution : {item['remediation']}")
        print()


def export_json(report, output_path):
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4, ensure_ascii=False)
    print(f"Le rapport JSON a été enregistré dans : {output_path}")


def export_html(report, output_path):
    badge_colors = {
        "Critical": "#dc2626",
        "High": "#ea580c",
        "Medium": "#d97706",
        "Low": "#2563eb",
        "Info": "#4b5563"
    }

    rows_html = ""
    for item in report["findings"]:
        color = badge_colors.get(item["severity"], "#4b5563")
        rows_html += f"""
        <tr>
            <td><span class="badge" style="background:{color};">{html.escape(item['severity'])}</span></td>
            <td>{html.escape(item['category'])}</td>
            <td><strong>{html.escape(item['title'])}</strong><br><small>{html.escape(item['detail'])}</small></td>
            <td>{html.escape(item['remediation'])}</td>
        </tr>
        """

    html_content = f"""<!DOCTYPE html>
<html lang="fr" dir="ltr">
<head>
<meta charset="UTF-8">
<title>Web Security Audit Report - {html.escape(report['target_url'])}</title>
<style>
    body {{ font-family: Tahoma, Arial, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 30px; }}
    .container {{ max-width: 1100px; margin: auto; background: #1e293b; padding: 25px; border-radius: 12px; box-shadow: 0 10px 25px rgba(0,0,0,0.4); }}
    h1 {{ color: #38bdf8; margin-top: 0; }}
    .meta {{ display: flex; justify-content: space-between; background: #0f172a; padding: 15px 20px; border-radius: 8px; margin-bottom: 20px; }}
    .grade {{ font-size: 28px; font-weight: bold; color: #22c55e; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 15px; }}
    th, td {{ padding: 12px 15px; border-bottom: 1px solid #334155; text-align: left; vertical-align: top; }}
    th {{ background: #0f172a; color: #94a3b8; }}
    .badge {{ padding: 4px 10px; border-radius: 6px; color: #fff; font-weight: bold; font-size: 12px; display: inline-block; }}
    small {{ color: #94a3b8; }}
</style>
</head>
<body>
<div class="container">
    <h1>🛡️ Web Security Posture Audit Report</h1>
    <div class="meta">
        <div>
            <p><strong>Cible :</strong> {html.escape(report['target_url'])}</p>
            <p><strong>Date du scan :</strong> {html.escape(report['scan_date'])}</p>
        </div>
        <div style="text-align:center;">
            <div>Évaluation de sécurité</div>
            <div class="grade">{html.escape(report['grade'])} ({report['score']}/100)</div>
        </div>
    </div>
    <table>
        <thead>
            <tr>
                <th>Sévérité</th>
                <th>Domaine</th>
                <th>Observations et détails</th>
                <th>Recommandations</th>
            </tr>
        </thead>
        <tbody>
            {rows_html}
        </tbody>
    </table>
</div>
</body>
</html>
"""
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_content)
    print(f"Le fichier HTML a été généré : {output_path}")