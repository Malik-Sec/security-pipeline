#!/usr/bin/env python3
"""
aggregate.py — Agrégation des résultats de scan de sécurité.

Parse les sorties hétérogènes des outils de reconnaissance et de scan de
vulnérabilités (XML, JSON, texte brut), les normalise dans une structure
unifiée, calcule un score de sévérité par finding, puis exporte le tout
en Markdown (pour Pandoc) et en JSON (pour le tab Security / SARIF).

Usage:
    python3 aggregate.py --input-dir ./scan-results --output-dir ./report \
        --target example.com --scan-type full

Structure attendue du dossier d'entrée (chaque fichier est optionnel,
le script saute proprement ce qui est absent) :
    scan-results/
        nmap.xml
        whois.txt
        dns.txt
        subfinder.txt
        shodan.json
        nikto.json
        zap.json
        trivy.json
        sqlmap.log
"""

import argparse
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


# --------------------------------------------------------------------------
# Modèle de données unifié
# --------------------------------------------------------------------------

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]

# Mapping simplifié sévérité textuelle -> score CVSS approximatif.
# NB: ce n'est pas un calcul CVSS vectoriel complet (AV:N/AC:L/...), c'est une
# estimation à partir de la sévérité déclarée par l'outil source, utile pour
# trier et donner un ordre de grandeur dans le rapport.
SEVERITY_TO_SCORE = {
    "critical": 9.5,
    "high": 7.5,
    "medium": 5.0,
    "low": 2.5,
    "info": 0.5,
    "unknown": 0.0,
}


@dataclass
class Finding:
    source_tool: str
    title: str
    severity: str = "unknown"
    cvss_score: float = 0.0
    cve: Optional[str] = None
    description: str = ""
    target: str = ""
    evidence: str = ""

    def normalize(self):
        sev = (self.severity or "unknown").strip().lower()
        if sev not in SEVERITY_TO_SCORE:
            sev = "unknown"
        self.severity = sev
        if not self.cvss_score:
            self.cvss_score = SEVERITY_TO_SCORE[sev]
        return self


@dataclass
class ReconItem:
    source_tool: str
    label: str
    value: str


@dataclass
class AggregatedReport:
    target: str
    scan_type: str
    generated_at: str
    recon: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    tool_errors: list = field(default_factory=list)

    def summary_counts(self):
        counts = {s: 0 for s in SEVERITY_ORDER}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts


# --------------------------------------------------------------------------
# Parsers — un par outil. Chacun est défensif : un fichier absent ou
# mal formé ne doit jamais faire planter l'agrégation globale.
# --------------------------------------------------------------------------

def _read_text(path: Path) -> Optional[str]:
    try:
        return path.read_text(errors="replace")
    except FileNotFoundError:
        return None


def parse_nmap(path: Path, report: AggregatedReport):
    if not path.exists():
        return
    try:
        tree = ET.parse(path)
        root = tree.getroot()
        for host in root.findall("host"):
            addr_el = host.find("address")
            addr = addr_el.get("addr") if addr_el is not None else "?"
            for port in host.findall("./ports/port"):
                portid = port.get("portid")
                proto = port.get("protocol")
                state = port.find("state")
                service = port.find("service")
                state_str = state.get("state") if state is not None else "?"
                if state_str != "open":
                    continue
                svc_name = service.get("name") if service is not None else "unknown"
                svc_product = service.get("product", "") if service is not None else ""
                svc_version = service.get("version", "") if service is not None else ""
                report.recon.append(ReconItem(
                    source_tool="nmap",
                    label=f"{addr}:{portid}/{proto}",
                    value=f"{svc_name} {svc_product} {svc_version}".strip(),
                ))
                # Détection de scripts NSE (souvent porteurs de vulns connues)
                for script in port.findall("./script"):
                    script_id = script.get("id", "")
                    output = script.get("output", "")
                    if "vuln" in script_id.lower() or "VULNERABLE" in output:
                        report.findings.append(Finding(
                            source_tool="nmap",
                            title=f"NSE script: {script_id}",
                            severity="medium",
                            description=output[:500],
                            target=f"{addr}:{portid}",
                        ).normalize())
    except ET.ParseError as e:
        report.tool_errors.append(f"nmap: XML invalide ({e})")


def parse_whois_dns(whois_path: Path, dns_path: Path, report: AggregatedReport):
    whois_text = _read_text(whois_path)
    if whois_text:
        for key in ("Registrar", "Creation Date", "Registry Expiry Date", "Name Server"):
            m = re.search(rf"{key}:\s*(.+)", whois_text, re.IGNORECASE)
            if m:
                report.recon.append(ReconItem(
                    source_tool="whois", label=key, value=m.group(1).strip()
                ))

    dns_text = _read_text(dns_path)
    if dns_text:
        for line in dns_text.splitlines():
            line = line.strip()
            if line and not line.startswith(";"):
                report.recon.append(ReconItem(
                    source_tool="dns", label="record", value=line
                ))


def parse_subfinder(path: Path, report: AggregatedReport):
    text = _read_text(path)
    if not text:
        return
    for line in text.splitlines():
        sub = line.strip()
        if sub:
            report.recon.append(ReconItem(
                source_tool="subfinder", label="subdomain", value=sub
            ))


def parse_shodan(path: Path, report: AggregatedReport):
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as e:
        report.tool_errors.append(f"shodan: JSON invalide ({e})")
        return

    entries = data if isinstance(data, list) else data.get("matches", [data])
    for entry in entries:
        ip = entry.get("ip_str", entry.get("ip", "?"))
        port = entry.get("port", "?")
        org = entry.get("org", "")
        report.recon.append(ReconItem(
            source_tool="shodan", label=f"{ip}:{port}", value=org
        ))
        for vuln in entry.get("vulns", []) or []:
            report.findings.append(Finding(
                source_tool="shodan",
                title=f"Exposed CVE reference: {vuln}",
                severity="high",
                cve=vuln if vuln.upper().startswith("CVE") else None,
                target=f"{ip}:{port}",
            ).normalize())


def parse_nikto(path: Path, report: AggregatedReport):
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as e:
        report.tool_errors.append(f"nikto: JSON invalide ({e})")
        return

    vulns = data.get("vulnerabilities", [])
    host = data.get("host", report.target)
    for v in vulns:
        report.findings.append(Finding(
            source_tool="nikto",
            title=v.get("id", "finding"),
            severity="medium",
            description=v.get("msg", ""),
            target=host,
        ).normalize())


def parse_zap(path: Path, report: AggregatedReport):
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as e:
        report.tool_errors.append(f"zap: JSON invalide ({e})")
        return

    # Format ZAP JSON report standard : site[].alerts[]
    for site in data.get("site", []):
        site_name = site.get("@name", report.target)
        for alert in site.get("alerts", []):
            riskcode = int(alert.get("riskcode", 0))
            severity = {3: "high", 2: "medium", 1: "low", 0: "info"}.get(riskcode, "unknown")
            report.findings.append(Finding(
                source_tool="zap",
                title=alert.get("alert", alert.get("name", "finding")),
                severity=severity,
                cve=alert.get("cweid"),
                description=alert.get("desc", "")[:500],
                target=site_name,
            ).normalize())


def parse_trivy(path: Path, report: AggregatedReport):
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as e:
        report.tool_errors.append(f"trivy: JSON invalide ({e})")
        return

    for result in data.get("Results", []) or []:
        target_name = result.get("Target", report.target)
        for vuln in result.get("Vulnerabilities", []) or []:
            severity = vuln.get("Severity", "unknown").lower()
            cvss_score = 0.0
            cvss_data = vuln.get("CVSS", {})
            for vendor_data in cvss_data.values():
                if "V3Score" in vendor_data:
                    cvss_score = vendor_data["V3Score"]
                    break
            f = Finding(
                source_tool="trivy",
                title=f"{vuln.get('VulnerabilityID', '?')} — {vuln.get('PkgName', '?')}",
                severity=severity,
                cve=vuln.get("VulnerabilityID"),
                description=(vuln.get("Title") or vuln.get("Description", ""))[:500],
                target=target_name,
            )
            f.normalize()
            if cvss_score:
                f.cvss_score = cvss_score
            report.findings.append(f)


def parse_sqlmap(path: Path, report: AggregatedReport):
    text = _read_text(path)
    if not text:
        return
    if re.search(r"is vulnerable", text, re.IGNORECASE):
        # Tente d'extraire le paramètre injectable s'il est mentionné
        m = re.search(r"parameter '([^']+)'", text)
        param = m.group(1) if m else "unknown parameter"
        report.findings.append(Finding(
            source_tool="sqlmap",
            title=f"SQL injection — {param}",
            severity="critical",
            description="sqlmap a confirmé une injection SQL exploitable. Voir le log complet pour le détail des payloads.",
            target=report.target,
        ).normalize())


# --------------------------------------------------------------------------
# Rendu Markdown
# --------------------------------------------------------------------------

SEVERITY_EMOJI = {
    "critical": "🔴",
    "high": "🟠",
    "medium": "🟡",
    "low": "🔵",
    "info": "⚪",
    "unknown": "⚫",
}


def render_markdown(report: AggregatedReport) -> str:
    counts = report.summary_counts()
    lines = []
    lines.append(f"# Rapport de sécurité — {report.target}")
    lines.append("")
    lines.append(f"- **Type de scan** : {report.scan_type}")
    lines.append(f"- **Généré le** : {report.generated_at}")
    lines.append("")
    lines.append("## Résumé")
    lines.append("")
    lines.append("| Sévérité | Nombre |")
    lines.append("|---|---|")
    for sev in SEVERITY_ORDER:
        if counts.get(sev):
            lines.append(f"| {SEVERITY_EMOJI[sev]} {sev.capitalize()} | {counts[sev]} |")
    lines.append("")

    if report.tool_errors:
        lines.append("## ⚠️ Erreurs de parsing")
        lines.append("")
        for err in report.tool_errors:
            lines.append(f"- {err}")
        lines.append("")

    lines.append("## Reconnaissance")
    lines.append("")
    if report.recon:
        lines.append("| Outil | Élément | Valeur |")
        lines.append("|---|---|---|")
        for item in report.recon:
            lines.append(f"| {item.source_tool} | {item.label} | {item.value} |")
    else:
        lines.append("_Aucune donnée de reconnaissance collectée._")
    lines.append("")

    lines.append("## Vulnérabilités")
    lines.append("")
    sorted_findings = sorted(
        report.findings,
        key=lambda f: SEVERITY_ORDER.index(f.severity) if f.severity in SEVERITY_ORDER else 99,
    )
    if sorted_findings:
        for f in sorted_findings:
            lines.append(f"### {SEVERITY_EMOJI[f.severity]} {f.title}")
            lines.append("")
            lines.append(f"- **Outil** : {f.source_tool}")
            lines.append(f"- **Sévérité** : {f.severity} (score estimé : {f.cvss_score})")
            if f.cve:
                lines.append(f"- **Référence** : {f.cve}")
            if f.target:
                lines.append(f"- **Cible** : {f.target}")
            if f.description:
                lines.append(f"- **Détail** : {f.description}")
            lines.append("")
    else:
        lines.append("_Aucune vulnérabilité détectée par les outils configurés._")
    lines.append("")

    lines.append("---")
    lines.append("")
    lines.append(
        "_Rapport généré automatiquement. Les scores de sévérité sont dérivés "
        "des classifications natives de chaque outil et constituent une "
        "estimation, pas un calcul CVSS vectoriel complet._"
    )

    return "\n".join(lines)


# --------------------------------------------------------------------------
# Rendu SARIF (pour le tab Security de GitHub)
# --------------------------------------------------------------------------

SARIF_SEVERITY_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
    "unknown": "note",
}


def render_sarif(report: AggregatedReport) -> dict:
    rules = {}
    results = []

    for i, f in enumerate(report.findings):
        rule_id = f.cve or f"{f.source_tool}-{i}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description or f.title},
                "properties": {"security-severity": str(f.cvss_score)},
            }
        results.append({
            "ruleId": rule_id,
            "level": SARIF_SEVERITY_LEVEL.get(f.severity, "note"),
            "message": {"text": f.description or f.title},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.target or report.target}
                }
            }],
        })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "security-pipeline-aggregator",
                    "informationUri": "https://github.com",
                    "rules": list(rules.values()),
                }
            },
            "results": results,
        }],
    }


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Agrège les résultats des outils de scan en un rapport unifié.")
    parser.add_argument("--input-dir", required=True, type=Path, help="Dossier contenant les sorties brutes des outils")
    parser.add_argument("--output-dir", required=True, type=Path, help="Dossier de sortie pour report.md et report.sarif")
    parser.add_argument("--target", required=True, help="Cible scannée")
    parser.add_argument("--scan-type", default="full", help="Type de scan exécuté (recon/vuln/full)")
    args = parser.parse_args()

    args.output_dir.mkdir(parents=True, exist_ok=True)

    report = AggregatedReport(
        target=args.target,
        scan_type=args.scan_type,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    )

    in_dir = args.input_dir

    parse_nmap(in_dir / "nmap.xml", report)
    parse_whois_dns(in_dir / "whois.txt", in_dir / "dns.txt", report)
    parse_subfinder(in_dir / "subfinder.txt", report)
    parse_shodan(in_dir / "shodan.json", report)
    parse_nikto(in_dir / "nikto.json", report)
    parse_zap(in_dir / "zap.json", report)
    parse_trivy(in_dir / "trivy.json", report)
    parse_sqlmap(in_dir / "sqlmap.log", report)

    # Sorties
    md = render_markdown(report)
    (args.output_dir / "report.md").write_text(md, encoding="utf-8")

    sarif = render_sarif(report)
    (args.output_dir / "report.sarif").write_text(json.dumps(sarif, indent=2), encoding="utf-8")

    raw_json = {
        "target": report.target,
        "scan_type": report.scan_type,
        "generated_at": report.generated_at,
        "summary": report.summary_counts(),
        "recon": [asdict(r) for r in report.recon],
        "findings": [asdict(f) for f in report.findings],
        "tool_errors": report.tool_errors,
    }
    (args.output_dir / "report.json").write_text(json.dumps(raw_json, indent=2), encoding="utf-8")

    counts = report.summary_counts()
    print(f"[aggregate.py] {len(report.findings)} finding(s) — "
          f"critical={counts['critical']} high={counts['high']} medium={counts['medium']} "
          f"low={counts['low']} info={counts['info']}", file=sys.stderr)

    # Exit code non-zéro si critique/haute trouvée, utile pour faire échouer
    # le job CI volontairement si tu veux bloquer un merge par ex.
    if counts["critical"] > 0 or counts["high"] > 0:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
