#!/usr/bin/env python3
"""
ThreatIntel Dashboard
Author: Ajay Krishna
Description: Aggregates and enriches Indicators of Compromise (IOCs) from
             free open-source threat intelligence feeds. Produces a terminal
             dashboard and an HTML report with enriched IOC context.

Free APIs used:
  - AbuseIPDB   : IP reputation / abuse confidence scores
  - VirusTotal  : File hash / URL / IP lookups (free tier)
  - URLhaus     : Malicious URL feed (no key required)
  - ThreatFox   : IOC feed from abuse.ch (no key required)

Set API keys in environment variables or leave blank to use demo/mock data.
"""

import json
import os
import sys
import time
import hashlib
import random
from datetime import datetime, timedelta
from typing import Optional

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

# ─────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────

API_KEYS = {
    "abuseipdb":  os.environ.get("ABUSEIPDB_KEY", ""),
    "virustotal": os.environ.get("VT_KEY", ""),
}

HEADERS = {
    "User-Agent": "ThreatIntelDashboard/1.0 (Security Research)"
}

# ─────────────────────────────────────────────
# MOCK DATA (used when API keys not provided)
# ─────────────────────────────────────────────

MOCK_IOC_FEED = [
    {
        "ioc": "185.220.101.45",
        "type": "ip",
        "threat": "TOR Exit Node / Brute Force",
        "tags": ["tor", "bruteforce", "ssh"],
        "source": "ThreatFox",
        "confidence": 90,
        "country": "DE",
        "reports": 247,
        "last_seen": (datetime.now() - timedelta(hours=3)).isoformat(),
    },
    {
        "ioc": "http://malware-drop.xyz/stage2/payload.exe",
        "type": "url",
        "threat": "Malware Distribution / Dropper",
        "tags": ["malware", "dropper", "phishing"],
        "source": "URLhaus",
        "confidence": 95,
        "country": "RU",
        "reports": 89,
        "last_seen": (datetime.now() - timedelta(hours=1)).isoformat(),
    },
    {
        "ioc": "44d88612fea8a8f36de82e1278abb02f",
        "type": "md5",
        "threat": "Emotet Banking Trojan Sample",
        "tags": ["emotet", "banking-trojan", "persistence"],
        "source": "VirusTotal",
        "confidence": 98,
        "country": "N/A",
        "reports": 52,
        "last_seen": (datetime.now() - timedelta(days=1)).isoformat(),
    },
    {
        "ioc": "192.168.52.100",
        "type": "ip",
        "threat": "C2 Beacon / Cobalt Strike",
        "tags": ["c2", "cobaltstrike", "apt"],
        "source": "AbuseIPDB",
        "confidence": 87,
        "country": "CN",
        "reports": 134,
        "last_seen": (datetime.now() - timedelta(minutes=45)).isoformat(),
    },
    {
        "ioc": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "type": "sha256",
        "threat": "Ransomware Payload (LockBit 3.0)",
        "tags": ["ransomware", "lockbit", "encryption"],
        "source": "VirusTotal",
        "confidence": 99,
        "country": "N/A",
        "reports": 178,
        "last_seen": (datetime.now() - timedelta(hours=6)).isoformat(),
    },
    {
        "ioc": "phish-kit.ru",
        "type": "domain",
        "threat": "Phishing Kit Infrastructure",
        "tags": ["phishing", "credential-theft"],
        "source": "URLhaus",
        "confidence": 82,
        "country": "RU",
        "reports": 41,
        "last_seen": (datetime.now() - timedelta(hours=12)).isoformat(),
    },
    {
        "ioc": "103.27.109.217",
        "type": "ip",
        "threat": "Scanning / Port Scan Campaign",
        "tags": ["scanner", "recon", "nmap"],
        "source": "AbuseIPDB",
        "confidence": 75,
        "country": "SG",
        "reports": 93,
        "last_seen": (datetime.now() - timedelta(minutes=15)).isoformat(),
    },
    {
        "ioc": "http://update-win32.com/patch/kb4571756.exe",
        "type": "url",
        "threat": "Fake Windows Update / RAT Loader",
        "tags": ["fakeupdates", "rat", "socgholish"],
        "source": "URLhaus",
        "confidence": 91,
        "country": "US",
        "reports": 67,
        "last_seen": (datetime.now() - timedelta(hours=2)).isoformat(),
    },
]

MITRE_MAP = {
    "bruteforce":        ("T1110", "Brute Force"),
    "ssh":               ("T1021.004", "Remote Services: SSH"),
    "dropper":           ("T1105", "Ingress Tool Transfer"),
    "phishing":          ("T1566", "Phishing"),
    "c2":                ("T1071", "Application Layer Protocol"),
    "cobaltstrike":      ("T1059", "Command and Scripting Interpreter"),
    "ransomware":        ("T1486", "Data Encrypted for Impact"),
    "persistence":       ("T1547", "Boot or Logon Autostart Execution"),
    "banking-trojan":    ("T1055", "Process Injection"),
    "scanner":           ("T1595", "Active Scanning"),
    "recon":             ("T1592", "Gather Victim Host Information"),
    "credential-theft":  ("T1539", "Steal Web Session Cookie"),
    "fakeupdates":       ("T1189", "Drive-by Compromise"),
    "rat":               ("T1219", "Remote Access Software"),
}

# ─────────────────────────────────────────────
# LIVE API FETCHERS
# ─────────────────────────────────────────────

def fetch_threatfox_iocs(limit=5):
    """Fetch recent IOCs from ThreatFox (no API key required)."""
    if not HAS_REQUESTS:
        return []
    try:
        payload = {"query": "get_iocs", "days": 1}
        r = requests.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            json=payload, headers=HEADERS, timeout=10
        )
        data = r.json()
        iocs = []
        for item in data.get("data", [])[:limit]:
            iocs.append({
                "ioc": item.get("ioc_value", ""),
                "type": item.get("ioc_type", "unknown"),
                "threat": item.get("malware_printable", "Unknown"),
                "tags": item.get("tags") or [],
                "source": "ThreatFox (live)",
                "confidence": item.get("confidence_level", 50),
                "country": "N/A",
                "reports": 1,
                "last_seen": item.get("last_seen", datetime.now().isoformat()),
            })
        return iocs
    except Exception as e:
        return []

def fetch_urlhaus_urls(limit=5):
    """Fetch recent malicious URLs from URLhaus (no API key required)."""
    if not HAS_REQUESTS:
        return []
    try:
        r = requests.get(
            "https://urlhaus-api.abuse.ch/v1/urls/recent/",
            headers=HEADERS, timeout=10
        )
        data = r.json()
        iocs = []
        for item in data.get("urls", [])[:limit]:
            if item.get("url_status") == "online":
                iocs.append({
                    "ioc": item.get("url", ""),
                    "type": "url",
                    "threat": item.get("tags", ["Malicious URL"])[0] if item.get("tags") else "Malicious URL",
                    "tags": item.get("tags") or [],
                    "source": "URLhaus (live)",
                    "confidence": 85,
                    "country": "N/A",
                    "reports": 1,
                    "last_seen": item.get("date_added", datetime.now().isoformat()),
                })
        return iocs
    except Exception:
        return []

def enrich_ip_abuseipdb(ip, api_key):
    """Enrich an IP with AbuseIPDB reputation data."""
    if not api_key or not HAS_REQUESTS:
        return None
    try:
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
            headers={"Key": api_key, "Accept": "application/json"},
            timeout=8
        )
        d = r.json().get("data", {})
        return {
            "abuse_score": d.get("abuseConfidenceScore", 0),
            "country": d.get("countryCode", "N/A"),
            "isp": d.get("isp", "Unknown"),
            "reports": d.get("totalReports", 0),
            "last_reported": d.get("lastReportedAt", "N/A"),
            "is_tor": d.get("isTor", False),
            "is_public": d.get("isPublic", True),
        }
    except Exception:
        return None

# ─────────────────────────────────────────────
# ENRICHMENT PIPELINE
# ─────────────────────────────────────────────

def enrich_ioc(ioc_entry):
    """Add MITRE mapping and enrichment metadata to an IOC."""
    tags = ioc_entry.get("tags", [])
    mitre = []
    for tag in tags:
        if tag in MITRE_MAP:
            tid, tname = MITRE_MAP[tag]
            mitre.append({"id": tid, "name": tname})
    ioc_entry["mitre"] = mitre

    # Risk score
    conf = ioc_entry.get("confidence", 50)
    reports = ioc_entry.get("reports", 1)
    risk = min(100, int(conf * 0.7 + min(reports, 200) * 0.15))
    ioc_entry["risk_score"] = risk
    ioc_entry["risk_label"] = (
        "CRITICAL" if risk >= 90 else
        "HIGH" if risk >= 70 else
        "MEDIUM" if risk >= 40 else "LOW"
    )

    # Live AbuseIPDB enrichment
    if ioc_entry["type"] == "ip" and API_KEYS["abuseipdb"]:
        enrichment = enrich_ip_abuseipdb(ioc_entry["ioc"], API_KEYS["abuseipdb"])
        if enrichment:
            ioc_entry.update(enrichment)

    ioc_entry["enriched_at"] = datetime.now().isoformat()
    return ioc_entry

# ─────────────────────────────────────────────
# TERMINAL DASHBOARD
# ─────────────────────────────────────────────

RISK_ICON = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵"}
TYPE_ICON = {"ip": "🌐", "url": "🔗", "md5": "#️⃣ ", "sha256": "🔑", "domain": "🏴"}

def print_dashboard(iocs):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print("\n" + "═"*72)
    print("  ██████████╗██╗  ██╗██████╗ ███████╗ █████╗ ████████╗")
    print("      ██╔══╝██║  ██║██╔══██╗██╔════╝██╔══██╗╚══██╔══╝")
    print("      ██║   ███████║██████╔╝█████╗  ███████║   ██║   ")
    print("      ██║   ██╔══██║██╔══██╗██╔══╝  ██╔══██║   ██║   ")
    print("      ██║   ██║  ██║██║  ██║███████╗██║  ██║   ██║   ")
    print("      ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝   ╚═╝   ")
    print(f"\n  THREAT INTEL DASHBOARD  //  {now}")
    print("  Author: Ajay Krishna  //  Sources: ThreatFox · URLhaus · AbuseIPDB")
    print("═"*72)

    # Stats bar
    critical = sum(1 for i in iocs if i["risk_label"] == "CRITICAL")
    high = sum(1 for i in iocs if i["risk_label"] == "HIGH")
    ips = sum(1 for i in iocs if i["type"] == "ip")
    urls = sum(1 for i in iocs if i["type"] == "url")
    hashes = sum(1 for i in iocs if i["type"] in ("md5","sha256"))

    print(f"\n  IOCs: {len(iocs)} total  |  🔴 Critical: {critical}  |  🟠 High: {high}")
    print(f"  Types: 🌐 IPs: {ips}  🔗 URLs: {urls}  🔑 Hashes: {hashes}")
    print()

    for idx, ioc in enumerate(iocs, 1):
        risk = ioc["risk_label"]
        icon = RISK_ICON.get(risk, "⚪")
        ticon = TYPE_ICON.get(ioc["type"], "❓")
        ioc_val = ioc["ioc"]
        if len(ioc_val) > 55:
            ioc_val = ioc_val[:52] + "..."

        print(f"  {icon} [{idx:02d}] {ticon} {ioc_val}")
        print(f"         Threat   : {ioc['threat']}")
        print(f"         Source   : {ioc['source']}  |  Country: {ioc.get('country','N/A')}")
        print(f"         Risk     : {risk} ({ioc['risk_score']}/100)  |  Reports: {ioc.get('reports',0)}")
        print(f"         Last Seen: {ioc['last_seen'][:19]}")

        if ioc.get("mitre"):
            mitre_str = "  ".join(f"{m['id']} ({m['name']})" for m in ioc["mitre"][:2])
            print(f"         MITRE    : {mitre_str}")

        tags = ioc.get("tags", [])
        if tags:
            print(f"         Tags     : {' · '.join(tags)}")
        print()

    print("─"*72)

# ─────────────────────────────────────────────
# HTML REPORT GENERATOR
# ─────────────────────────────────────────────

def generate_html_report(iocs, outfile="threat_intel_report.html"):
    risk_colors = {
        "CRITICAL": "#ff3c5a", "HIGH": "#ff8c00",
        "MEDIUM": "#ffb700", "LOW": "#57c8f2"
    }
    rows = ""
    for ioc in iocs:
        color = risk_colors.get(ioc["risk_label"], "#aaa")
        tags_html = " ".join(
            f'<span class="tag">{t}</span>' for t in ioc.get("tags", [])
        )
        mitre_html = " ".join(
            f'<span class="mitre">{m["id"]}</span>' for m in ioc.get("mitre", [])
        )
        rows += f"""
        <tr>
          <td><code class="ioc">{ioc['ioc'][:60]}</code></td>
          <td><span class="badge">{ioc['type'].upper()}</span></td>
          <td>{ioc['threat']}</td>
          <td style="color:{color};font-weight:700">{ioc['risk_label']}<br><small>{ioc['risk_score']}/100</small></td>
          <td>{ioc.get('country','N/A')}</td>
          <td>{ioc.get('reports',0)}</td>
          <td>{ioc['last_seen'][:19]}</td>
          <td>{tags_html}</td>
          <td>{mitre_html}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><title>Threat Intel Report — Ajay Krishna</title>
<style>
  body {{ background:#080b0f; color:#c9d1d9; font-family:'Courier New',monospace; margin:0; padding:2rem; }}
  h1 {{ color:#57c8f2; font-size:1.6rem; letter-spacing:3px; text-transform:uppercase; }}
  .meta {{ color:#6e7e8c; font-size:0.8rem; margin-bottom:2rem; }}
  table {{ width:100%; border-collapse:collapse; font-size:0.8rem; }}
  th {{ background:#0d1117; color:#57c8f2; text-transform:uppercase; font-size:0.7rem;
        letter-spacing:2px; padding:10px 12px; text-align:left; border-bottom:2px solid #57c8f2; }}
  td {{ padding:10px 12px; border-bottom:1px solid rgba(87,200,242,0.1); vertical-align:top; }}
  tr:hover td {{ background:rgba(87,200,242,0.04); }}
  code.ioc {{ color:#a8e6ff; font-size:0.75rem; word-break:break-all; }}
  .badge {{ background:rgba(87,200,242,0.1); border:1px solid rgba(87,200,242,0.3);
            color:#57c8f2; padding:2px 7px; border-radius:2px; font-size:0.65rem; }}
  .tag {{ background:rgba(255,183,0,0.1); border:1px solid rgba(255,183,0,0.3);
          color:#ffb700; padding:1px 6px; border-radius:2px; font-size:0.65rem;
          margin:1px; display:inline-block; }}
  .mitre {{ background:rgba(255,60,90,0.1); border:1px solid rgba(255,60,90,0.3);
            color:#ff3c5a; padding:1px 6px; border-radius:2px; font-size:0.65rem;
            margin:1px; display:inline-block; }}
  .stats {{ display:flex; gap:2rem; margin-bottom:2rem; flex-wrap:wrap; }}
  .stat {{ background:#0d1117; border:1px solid rgba(87,200,242,0.15);
           padding:1rem 1.5rem; border-radius:4px; text-align:center; }}
  .stat-num {{ font-size:2rem; font-weight:700; color:#57c8f2; }}
  .stat-label {{ font-size:0.65rem; color:#6e7e8c; text-transform:uppercase; letter-spacing:2px; }}
</style>
</head>
<body>
<h1>// Threat Intel Dashboard Report</h1>
<div class="meta">Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} &nbsp;|&nbsp; Author: Ajay Krishna &nbsp;|&nbsp; Sources: ThreatFox · URLhaus · AbuseIPDB</div>
<div class="stats">
  <div class="stat"><div class="stat-num">{len(iocs)}</div><div class="stat-label">Total IOCs</div></div>
  <div class="stat"><div class="stat-num" style="color:#ff3c5a">{sum(1 for i in iocs if i['risk_label']=='CRITICAL')}</div><div class="stat-label">Critical</div></div>
  <div class="stat"><div class="stat-num" style="color:#ff8c00">{sum(1 for i in iocs if i['risk_label']=='HIGH')}</div><div class="stat-label">High Risk</div></div>
  <div class="stat"><div class="stat-num">{sum(1 for i in iocs if i['type']=='ip')}</div><div class="stat-label">IP IOCs</div></div>
  <div class="stat"><div class="stat-num">{sum(1 for i in iocs if i['type']=='url')}</div><div class="stat-label">URL IOCs</div></div>
</div>
<table>
<thead><tr>
  <th>IOC</th><th>Type</th><th>Threat</th><th>Risk</th>
  <th>Country</th><th>Reports</th><th>Last Seen</th><th>Tags</th><th>MITRE</th>
</tr></thead>
<tbody>{rows}</tbody>
</table>
</body></html>"""

    with open(outfile, "w") as f:
        f.write(html)
    return outfile

# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────

if __name__ == "__main__":
    print("\n  [*] ThreatIntel Dashboard starting...")
    iocs = list(MOCK_IOC_FEED)

    # Attempt live feed pull
    print("  [*] Attempting live ThreatFox feed...")
    live_tf = fetch_threatfox_iocs(limit=3)
    if live_tf:
        print(f"  [+] Pulled {len(live_tf)} live IOCs from ThreatFox")
        iocs = live_tf + iocs[:6]
    else:
        print("  [-] ThreatFox unavailable — using demo data")

    print("  [*] Enriching IOCs (MITRE mapping, risk scoring)...")
    iocs = [enrich_ioc(i) for i in iocs]
    iocs.sort(key=lambda x: x["risk_score"], reverse=True)

    print_dashboard(iocs)

    outfile = generate_html_report(iocs)
    print(f"  [+] HTML report saved → {outfile}")

    # Export JSON
    with open("threat_intel_iocs.json", "w") as f:
        json.dump({"generated": datetime.now().isoformat(), "iocs": iocs}, f, indent=2)
    print("  [+] JSON export saved → threat_intel_iocs.json\n")
