# ThreatIntel Dashboard
**Author:** Ajay Krishna | **Stack:** Python · REST APIs · HTML/CSS

## Overview
Aggregates and enriches IOCs from free open-source threat intelligence feeds.
Produces a terminal dashboard and HTML report with MITRE ATT&CK mapping and risk scoring.

## Features
- Live feed ingestion from ThreatFox and URLhaus (no API key required)
- IP enrichment via AbuseIPDB (free tier)
- MITRE ATT&CK auto-mapping per IOC
- Risk scoring 0-100 combining confidence and report count
- HTML report and JSON export

## How to Run
pip install requests
python3 dashboard.py

## Data Sources
- ThreatFox (abuse.ch) — no key required
- URLhaus (abuse.ch) — no key required
- AbuseIPDB — free API key at abuseipdb.com/register
