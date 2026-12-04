#!/usr/bin/env python3
"""Generate detection coverage matrix for AI agent behaviors.

Reads Sigma and KQL rules, maps them to agent behavior phases,
and generates an HTML dashboard with coverage visualizations.

Usage:
    python analysis/coverage_matrix.py [-o output/]
"""

from __future__ import annotations

import argparse
import math
import re
import sys
from pathlib import Path
from typing import Any

import yaml


AGENT_PHASES = [
    ("Reconnaissance", "Host/network enumeration, port scanning, service discovery"),
    ("Credential Access", "Brute force, credential dumping, token theft"),
    ("Exploitation", "Vulnerability scanning, exploit execution, payload delivery"),
    ("Lateral Movement", "RDP, SMB, WMI, PSRemoting, SSH pivoting"),
    ("Collection", "File gathering, screen capture, clipboard monitoring"),
    ("Exfiltration", "Data staging, C2 upload, DNS tunneling"),
    ("Persistence", "Scheduled tasks, registry keys, service install"),
    ("Evasion", "Log clearing, Defender disable, timestomp"),
]


def load_sigma_rules(rules_dir: Path) -> list[dict[str, Any]]:
    rules = []
    for path in sorted(rules_dir.rglob("*.yml")):
        with open(path, encoding="utf-8") as fh:
            rule = yaml.safe_load(fh)
            if rule and isinstance(rule, dict):
                rule["_file"] = path.name
                rule["_type"] = "sigma"
                rules.append(rule)
    return rules


def load_kql_rules(kql_dir: Path) -> list[dict[str, str]]:
    rules = []
    for path in sorted(kql_dir.glob("*.kql")):
        content = path.read_text(encoding="utf-8")
        title_match = re.search(r"//\s*(.+)", content)
        title = title_match.group(1).strip() if title_match else path.stem
        rules.append({"_file": path.name, "_type": "kql", "title": title, "content": content})
    return rules


def _phase_color(covered: bool) -> str:
    return "#00ff88" if covered else "#2a1a1a"


def build_timeline_svg(sigma_rules: list[dict], width: int = 800) -> str:
    """Agent behavior timeline showing typical attack phases."""
    phases = AGENT_PHASES
    phase_w = width // len(phases)
    h = 120
    elements = []

    sigma_titles = " ".join(r.get("title", "").lower() for r in sigma_rules)
    phase_keywords = {
        "Reconnaissance": ["discovery", "reconnaissance", "enumeration", "recon"],
        "Credential Access": ["credential", "brute", "lsass", "password"],
        "Exploitation": ["exploit", "vulnerability", "payload"],
        "Lateral Movement": ["lateral", "rdp", "smb", "remote"],
        "Collection": ["collection", "capture", "output"],
        "Exfiltration": ["exfiltration", "exfil", "upload"],
        "Persistence": ["persistence", "service", "scheduled", "registry"],
        "Evasion": ["evasion", "disable", "cleared", "masquerad"],
    }

    for i, (phase, desc) in enumerate(phases):
        x = i * phase_w + 2
        keywords = phase_keywords.get(phase, [])
        covered = any(kw in sigma_titles for kw in keywords)
        color = "#00ff88" if covered else "#e74c3c"
        bg = "#0a2a0a" if covered else "#2a0a0a"
        status = "COVERED" if covered else "GAP"

        elements.append(
            f'<rect x="{x}" y="10" width="{phase_w - 4}" height="65" rx="4" '
            f'fill="{bg}" stroke="{color}" stroke-width="1.5"/>'
            f'<text x="{x + phase_w // 2}" y="32" text-anchor="middle" '
            f'font-family="monospace" font-size="10" font-weight="bold" fill="{color}">'
            f'{phase}</text>'
            f'<text x="{x + phase_w // 2}" y="48" text-anchor="middle" '
            f'font-family="monospace" font-size="9" fill="#8b949e">{status}</text>'
        )
        if i < len(phases) - 1:
            ax = x + phase_w - 2
            elements.append(
                f'<line x1="{ax}" y1="42" x2="{ax + 4}" y2="42" '
                f'stroke="#00ff88" stroke-width="2"/>'
            )

    # Time arrow
    elements.append(
        f'<line x1="10" y1="90" x2="{width - 10}" y2="90" '
        f'stroke="#30363d" stroke-width="1" stroke-dasharray="4 2"/>'
        f'<text x="{width // 2}" y="108" text-anchor="middle" '
        f'font-family="sans-serif" font-size="10" fill="#8b949e">'
        f'Agent execution timeline (seconds to minutes)</text>'
    )

    return (
        f'<svg width="{width}" height="{h}" xmlns="http://www.w3.org/2000/svg">\n'
        + "\n".join(elements) + "\n</svg>"
    )


def build_rule_matrix_svg(sigma_rules: list[dict], kql_rules: list[dict], width: int = 700) -> str:
    """Matrix showing rule-to-behavior mapping."""
    all_rules = []
    for r in sigma_rules:
        all_rules.append({"name": r.get("title", r["_file"]), "type": "Sigma", "file": r["_file"]})
    for r in kql_rules:
        all_rules.append({"name": r["title"], "type": "KQL", "file": r["_file"]})

    if not all_rules:
        return ""

    row_h = 28
    name_w = 350
    type_w = 60
    total_h = len(all_rules) * row_h + 40
    elements = []

    # Header
    elements.append(
        f'<text x="10" y="18" font-family="monospace" font-size="10" '
        f'font-weight="bold" fill="#8b949e">RULE</text>'
        f'<text x="{name_w}" y="18" font-family="monospace" font-size="10" '
        f'font-weight="bold" fill="#8b949e">TYPE</text>'
        f'<text x="{name_w + type_w}" y="18" font-family="monospace" font-size="10" '
        f'font-weight="bold" fill="#8b949e">FILE</text>'
    )
    elements.append(
        f'<line x1="0" y1="24" x2="{width}" y2="24" stroke="#30363d" stroke-width="1"/>'
    )

    for i, rule in enumerate(all_rules):
        y = 30 + i * row_h
        type_color = "#3498db" if rule["type"] == "Sigma" else "#e67e22"
        name_display = rule["name"][:45] + "..." if len(rule["name"]) > 45 else rule["name"]
        elements.append(
            f'<text x="10" y="{y + 16}" font-family="sans-serif" font-size="11" '
            f'fill="#c8e6c9">{name_display}</text>'
            f'<text x="{name_w}" y="{y + 16}" font-family="monospace" font-size="10" '
            f'font-weight="bold" fill="{type_color}">{rule["type"]}</text>'
            f'<text x="{name_w + type_w}" y="{y + 16}" font-family="monospace" font-size="9" '
            f'fill="#8b949e">{rule["file"]}</text>'
        )
        if i < len(all_rules) - 1:
            elements.append(
                f'<line x1="0" y1="{y + row_h}" x2="{width}" y2="{y + row_h}" '
                f'stroke="#1a1f1a" stroke-width="0.5"/>'
            )

    return (
        f'<svg width="{width}" height="{total_h}" xmlns="http://www.w3.org/2000/svg">\n'
        + "\n".join(elements) + "\n</svg>"
    )


def generate_html(sigma_rules: list[dict], kql_rules: list[dict]) -> str:
    timeline = build_timeline_svg(sigma_rules)
    matrix = build_rule_matrix_svg(sigma_rules, kql_rules)

    total_sigma = len(sigma_rules)
    total_kql = len(kql_rules)
    total = total_sigma + total_kql
    correlation_sigma = sum(1 for r in sigma_rules if "correlation" in r.get("_file", ""))
    correlation_kql = sum(1 for r in kql_rules if "correlation" in r.get("_file", ""))

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>AI Agent Detection Coverage</title>
<style>
:root {{ --bg:#0a0f0a; --surface:#161b22; --border:#30363d; --text:#c8e6c9; }}
* {{ margin:0;padding:0;box-sizing:border-box; }}
body {{ background:var(--bg);color:var(--text);font-family:-apple-system,sans-serif;padding:2rem; }}
.wrap {{ max-width:1000px;margin:0 auto; }}
h1 {{ font-size:1.5rem;margin-bottom:0.3rem; }}
h2 {{ font-size:1.2rem;margin:2rem 0 1rem;padding-bottom:0.4rem;border-bottom:1px solid var(--border); }}
.cards {{ display:flex;gap:1rem;flex-wrap:wrap;margin:1rem 0; }}
.card {{ background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:1rem 1.5rem;text-align:center;min-width:120px; }}
.card .n {{ font-size:2rem;font-weight:700; }}
.card .l {{ color:#8b949e;font-size:0.8rem;text-transform:uppercase; }}
</style></head><body><div class="wrap">
<h1>AI Agent Detection Pack -- Coverage</h1>
<p style="color:#8b949e;margin-bottom:2rem">Behavioral detections for LLM-driven offensive agents</p>

<div class="cards">
<div class="card"><div class="n" style="color:#00ff88">{total}</div><div class="l">Total Rules</div></div>
<div class="card"><div class="n" style="color:#3498db">{total_sigma}</div><div class="l">Sigma Rules</div></div>
<div class="card"><div class="n" style="color:#e67e22">{total_kql}</div><div class="l">KQL Queries</div></div>
<div class="card"><div class="n" style="color:#9b59b6">{correlation_sigma + correlation_kql}</div><div class="l">Correlations</div></div>
</div>

<h2>Agent Execution Timeline -- Detection Coverage</h2>
<p style="color:#8b949e;margin-bottom:1rem;font-size:0.85rem">
Green = covered by at least one detection rule. Red = no specific rule yet.
</p>
<div style="overflow-x:auto;margin:1rem 0">{timeline}</div>

<h2>Detection Rule Matrix</h2>
<div style="overflow-x:auto;margin:1rem 0">{matrix}</div>
</div></body></html>"""


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate AI agent detection coverage matrix",
        epilog="""examples:
  python analysis/coverage_matrix.py                  Generate coverage dashboard
  python analysis/coverage_matrix.py -o ./report      Custom output directory""",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-o", "--output-dir", type=Path, default=Path("output"))
    args = parser.parse_args()

    sigma_dir = Path("rules/sigma")
    kql_dir = Path("rules/kql")

    sigma_rules = load_sigma_rules(sigma_dir) if sigma_dir.exists() else []
    kql_rules = load_kql_rules(kql_dir) if kql_dir.exists() else []

    if not sigma_rules and not kql_rules:
        print("No rules found", file=sys.stderr)
        return 1

    print(f"Loaded {len(sigma_rules)} Sigma rules, {len(kql_rules)} KQL queries")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    html = generate_html(sigma_rules, kql_rules)
    path = args.output_dir / "coverage_matrix.html"
    path.write_text(html, encoding="utf-8")
    print(f"Coverage matrix: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
