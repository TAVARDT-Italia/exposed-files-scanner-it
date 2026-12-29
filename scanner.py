#!/usr/bin/env python3
import json
import re
import sys
import urllib.request
from urllib.parse import urlparse

TOOL_URL = "https://tools.tavardt.com/it/scansione-file-esposti/"
PORTAL_URL = "https://ag.tavardt.com/it/"
STR = {
    "usage": "Utilizzo: python scanner.py <URL> [--json] [--markdown] [--strict]",
    "title": "TAVARDT: Scanner File Esposti & {norm_short}",
    "target": "Obiettivo",
    "score": "Punteggio",
    "grade": "Voto",
    "status": "Stato",
    "ok": "SICURO (>= 80)",
    "fail": "CRITICO: ESPOSIZIONE CREDENZIALI (< 80)",
    "routes_lbl": "Percorsi Ispezionati",
    "exposed_lbl": "Esposizioni Confermate",
    "rec_ok": "Nessuna esposizione pubblica rilevata sui percorsi monitorati.",
    "rec_fail": "Rimuovere immediatamente i file esposti, ruotare le credenziali e bloccare l’accesso tramite web server o WAF.",
    "web_lbl": "Verifica completa online",
    "support_lbl": "Supporto aziendale e risposta agli incidenti",
    "md_title": "Audit File Esposti & {norm_short}",
    "col_path": "Percorso",
    "col_sev": "Severità",
    "col_detail": "Descrizione",
    "gen_by": "Generato da",
    "act_target": "URL base di produzione o staging da ispezionare",
    "act_strict": "Interrompi il workflow se viene rilevato un file sensibile esposto",
    "act_fmt": "Formato di output: scorecard, markdown o json",
    "act_rep": "Report generato dall'audit",
    "r_h1": "Auditor File Esposti & {norm_short}",
    "r_s1": "1. Percorsi Critici e Filtro Anti-Falsi-Positivi",
    "r_s1_p": "A differenza degli scanner che controllano solo HTTP 200, questo auditor verifica le firme del contenuto (`.env`, `.git/HEAD`, `.sql`, `.json`, `.aws/credentials`) e scarta le pagine HTML soft-404.",
    "r_s2": "2. Avvio Rapido (CLI Zero Dipendenze)",
    "r_s3": "3. Automazione GitHub Actions (CI/CD)",
    "r_s4": "4. Test Automatizzati",
    "r_s5": "5. Domande Frequenti (FAQ Legale e Tecnica)",
    "r_links": "Link Utili",
    "r_l_tool": "Scanner Web Gratuito",
    "r_l_portal": "Portale Aziendale",
    "r_l_contact": "Contatto Tecnico",
    "r_lic": "Licenza",
    "r_lic_p": "Distribuito con Licenza MIT. Vedi [LICENSE](LICENSE).",
    "badge_lbl": "Diagnostica Web",
    "badge_url": "Diagnostica%20Web",
    "placeholder": "https://tuo-sito.it",
    "sev_crit": "CRITICO",
    "sev_high": "ALTO",
    "sev_med": "MEDIO",
    "paths": {
        "/.env": "Variabili d’ambiente e segreti API",
        "/.env.local": "Variabili d’ambiente locali",
        "/.env.production": "Segreti dell’ambiente di produzione",
        "/.git/HEAD": "Metadati HEAD del repository Git",
        "/.git/config": "Configurazione e remote del repository Git",
        "/backup.sql": "Dump SQL del database",
        "/dump.sql": "File di esportazione del database",
        "/database.sql": "Dump grezzo dello schema SQL",
        "/docker-compose.yml": "Configurazione di orchestrazione container",
        "/phpinfo.php": "Esposizione configurazione ambiente PHP",
        "/config.json": "File di configurazione applicativa",
        "/.aws/credentials": "Chiavi di accesso provider cloud"
    }
}
SENSITIVE_PATHS = [
    {
        "path": "/.env",
        "severity": "CRITICO",
        "weight": 30,
        "kind": "env",
        "description": "Variabili d’ambiente e segreti API"
    },
    {
        "path": "/.env.local",
        "severity": "CRITICO",
        "weight": 30,
        "kind": "env",
        "description": "Variabili d’ambiente locali"
    },
    {
        "path": "/.env.production",
        "severity": "CRITICO",
        "weight": 30,
        "kind": "env",
        "description": "Segreti dell’ambiente di produzione"
    },
    {
        "path": "/.git/HEAD",
        "severity": "CRITICO",
        "weight": 30,
        "kind": "git_head",
        "description": "Metadati HEAD del repository Git"
    },
    {
        "path": "/.git/config",
        "severity": "CRITICO",
        "weight": 25,
        "kind": "git_cfg",
        "description": "Configurazione e remote del repository Git"
    },
    {
        "path": "/backup.sql",
        "severity": "CRITICO",
        "weight": 30,
        "kind": "sql",
        "description": "Dump SQL del database"
    },
    {
        "path": "/dump.sql",
        "severity": "CRITICO",
        "weight": 30,
        "kind": "sql",
        "description": "File di esportazione del database"
    },
    {
        "path": "/database.sql",
        "severity": "CRITICO",
        "weight": 30,
        "kind": "sql",
        "description": "Dump grezzo dello schema SQL"
    },
    {
        "path": "/docker-compose.yml",
        "severity": "ALTO",
        "weight": 20,
        "kind": "yaml",
        "description": "Configurazione di orchestrazione container"
    },
    {
        "path": "/phpinfo.php",
        "severity": "MEDIO",
        "weight": 15,
        "kind": "phpinfo",
        "description": "Esposizione configurazione ambiente PHP"
    },
    {
        "path": "/config.json",
        "severity": "ALTO",
        "weight": 20,
        "kind": "json",
        "description": "File di configurazione applicativa"
    },
    {
        "path": "/.aws/credentials",
        "severity": "CRITICO",
        "weight": 35,
        "kind": "aws",
        "description": "Chiavi di accesso provider cloud"
    }
]


def grade_from_score(score):
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 50:
        return "C"
    if score >= 30:
        return "D"
    return "F"


def is_html_soft_404(body, content_type):
    ct = (content_type or "").lower()
    head = (body or "")[:500].lstrip().lower()
    if "text/html" in ct:
        return True
    if head.startswith("<!doctype html") or head.startswith("<html"):
        return True
    return False


def matches_signature(kind, body, content_type=""):
    text = body or ""
    if kind == "phpinfo":
        return "php version" in text.lower() or "phpinfo()" in text.lower()
    if is_html_soft_404(text, content_type):
        return False
    if kind == "env":
        return bool(re.search(r"^[A-Z0-9_]{2,}\s*=\s*.+", text, re.M))
    if kind == "git_head":
        return text.lstrip().startswith("ref:") or bool(re.match(r"^[0-9a-f]{40}\s*$", text.strip()))
    if kind == "git_cfg":
        return "[core]" in text or "[remote " in text
    if kind == "sql":
        return bool(re.search(r"\b(CREATE TABLE|INSERT INTO|DROP TABLE|LOCK TABLES)\b", text, re.I))
    if kind == "yaml":
        return "services:" in text or "version:" in text
    if kind == "json":
        try:
            parsed = json.loads(text)
            return isinstance(parsed, (dict, list))
        except Exception:
            return False
    if kind == "aws":
        return "aws_access_key_id" in text.lower() or "[default]" in text
    return False


def build_report(target, detected):
    penalty = sum(d["weight"] for d in detected)
    score = max(0, 100 - penalty)
    compliant = len(detected) == 0
    return {
        "target": target,
        "score": score,
        "grade": grade_from_score(score),
        "compliant": compliant,
        "status": STR["ok"] if compliant else STR["fail"],
        "inspected_routes": len(SENSITIVE_PATHS),
        "exposed_count": len(detected),
        "exposed_files": detected,
        "recommendation": STR["rec_ok"] if compliant else STR["rec_fail"],
    }


def scan_target(target_url, timeout=4):
    base = target_url.strip()
    if not urlparse(base).scheme:
        base = "https://" + base
    base = base.rstrip("/")

    detected = []
    for item in SENSITIVE_PATHS:
        url = base + item["path"]
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "TAVARDT-ExposedFiles-Audit/2.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.getcode() == 200:
                    ct = resp.headers.get("Content-Type", "")
                    body = resp.read(65536).decode("utf-8", errors="ignore")
                    if matches_signature(item["kind"], body, ct):
                        detected.append({
                            "path": item["path"],
                            "url": url,
                            "status_code": 200,
                            "severity": item["severity"],
                            "weight": item["weight"],
                            "description": item["description"],
                        })
        except Exception:
            pass
    return build_report(base, detected)


def format_markdown(report):
    lines = [
        f"### Audit File Esposti & GDPR Art. 33 & Garante: {report['target']}",
        "",
        f"**{STR['score']}:** `{report['score']}/100` (**{STR['grade']} {report['grade']}**) | **{STR['status']}:** `{report['status']}`",
        "",
    ]
    if report["exposed_files"]:
        lines.extend([
            f"| {STR['col_path']} | {STR['col_sev']} | {STR['col_detail']} |",
            "| :--- | :---: | :--- |",
        ])
        for d in report["exposed_files"]:
            lines.append(f"| `{d['path']}` | `{d['severity']}` | {d['description']} |")
    else:
        lines.append(STR["rec_ok"])
    lines.append("")
    lines.append(f"> {STR['gen_by']} `https://github.com/TAVARDT-Italia/scansione-file-esposti-garante` | {STR['web_lbl']}: {TOOL_URL}")
    return "\n".join(lines)


def print_scorecard(report):
    filled = round(report["score"] / 5)
    bar = "#" * filled + "-" * (20 - filled)
    print("")
    print("============================================================================")
    print("  TAVARDT: Scanner File Esposti & GDPR Art. 33 & Garante")
    print("============================================================================")
    print(f"  {STR['target']}: {report['target']}")
    print(f"  {STR['score']}:  [{bar}] {report['score']}/100 ({STR['grade']} {report['grade']})")
    print(f"  {STR['status']}: {report['status']}")
    print(f"  {STR['routes_lbl']}: {report['inspected_routes']} | {STR['exposed_lbl']}: {report['exposed_count']}")
    print("----------------------------------------------------------------------------")
    if report["exposed_files"]:
        for d in report["exposed_files"]:
            print(f"  [{d['severity']}] {d['path']} (HTTP 200) - {d['description']}")
        print("----------------------------------------------------------------------------")
    print(f"  {report['recommendation']}")
    print(f"  {STR['web_lbl']}: {TOOL_URL}")
    print(f"  {STR['support_lbl']}: {PORTAL_URL}")
    print("============================================================================")
    print("")


def main():
    args = sys.argv[1:]
    if not args or "-h" in args or "--help" in args:
        print(STR["usage"])
        sys.exit(0)

    target = next((a for a in args if not a.startswith("-")), None)
    if not target:
        print(STR["usage"])
        sys.exit(1)

    report = scan_target(target)
    if "--json" in args:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif "--markdown" in args:
        print(format_markdown(report))
    else:
        print_scorecard(report)

    if "--strict" in args and not report["compliant"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
