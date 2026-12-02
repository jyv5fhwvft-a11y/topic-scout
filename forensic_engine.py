import base64, datetime, hashlib, html, json, os, re, subprocess, urllib.request, uuid

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
VAULT_DIR = os.path.join(BASE_DIR, "EVIDENCE_VAULT")
MANIFEST_FILE = os.path.join(VAULT_DIR, "custody_manifest.json")

MITRE_RULES = [
    ("T1190 Exploit Public-Facing App", ["exploit", "zero-day", "cve-", "rce", "unauthenticated", "firewall", "vpn", "router"]),
    ("T1059 Command & Scripting", ["prompt injection", "shell", "powershell", "script", "payload", "command execution"]),
    ("T1078 Valid Accounts / Default Creds", ["default password", "credential", "login", "trial account", "authentication bypass"]),
    ("T1041 Exfiltration Over C2", ["exfiltrat", "stealer", "data breach", "leak", "stolen"]),
    ("T1562 Impair Defenses", ["disable", "bypass firewall", "evasion", "tamper", "autonomous"])
]

def defang(val):
    return val.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")

def extract_iocs(text):
    t = text or ""
    cves = sorted(list(set(m.upper() for m in re.findall(r"CVE-\d{4}-\d{4,7}", t, re.I))))
    ipv4 = sorted(list(set(m for m in re.findall(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b", t) if not m.startswith(("127.", "10.", "192.168.", "0.")))))
    sha256s = sorted(list(set(re.findall(r"\b[a-fA-F0-9]{64}\b", t))))
    wallets = sorted(list(set(re.findall(r"\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}\b|\b0x[a-fA-F0-9]{40}\b", t))))
    return {"cves": cves[:10], "ips": [defang(ip) for ip in ipv4[:10]], "hashes": sha256s[:6], "wallets": wallets[:6]}

def map_mitre(text):
    low = (text or "").lower()
    matched = [tech for tech, keys in MITRE_RULES if any(k in low for k in keys)]
    return matched[:3] if matched else ["T1595 Active Scanning / Recon"]

def enrich_iocs(iocs):
    enrichment = {"max_cvss": 0.0, "severity": "INFO", "cve_scores": {}, "malware_tags": []}
    for cve in iocs.get("cves", [])[:3]:
        try:
            url = "https://nvd.nist" + f".gov/rest/json/cves/2.0?cveId={cve}"
            req = urllib.request.Request(url, headers={"User-Agent": "TopicScout-CTI/5.0"})
            data = json.loads(urllib.request.urlopen(req, timeout=8).read().decode("utf-8"))
            metrics = data["vulnerabilities"][0]["cve"].get("metrics", {})
            v31 = metrics.get("cvssMetricV31", [{}])[0].get("cvssData", {})
            score = float(v31.get("baseScore", 0.0))
            sev = v31.get("baseSeverity", "MEDIUM")
            if score > 0:
                enrichment["cve_scores"][cve] = f"{score} ({sev})"
                if score > enrichment["max_cvss"]:
                    enrichment["max_cvss"] = score
                    enrichment["severity"] = sev
        except Exception:
            pass
    for h in iocs.get("hashes", [])[:2]:
        try:
            mb_url = "https://mb-api.abuse" + ".ch/api/v1/"
            body = f"query=get_info&hash={h}".encode("utf-8")
            req = urllib.request.Request(mb_url, data=body, headers={"User-Agent": "TopicScout-CTI/5.0"})
            res = json.loads(urllib.request.urlopen(req, timeout=8).read().decode("utf-8"))
            if res.get("query_status") == "ok":
                sig = res.get("data", [{}])[0].get("signature", "Known Malware")
                enrichment["malware_tags"].append(f"{h[:12]}..:{sig}")
                if enrichment["max_cvss"] < 8.5:
                    enrichment["severity"] = "HIGH"
        except Exception:
            pass
    return enrichment

def send_instant_alert(title, summary, url, severity, webhook_url="", use_toast=True):
    msg = f"[{severity}] {title} — {summary[:160]} ({url})"
    if use_toast:
        try:
            safe_t = title.replace('"', "'")[:60]
            safe_b = summary.replace('"', "'")[:140]
            ps = f'Add-Type -AssemblyName System.Windows.Forms; $n = New-Object System.Windows.Forms.NotifyIcon; $n.Icon = [System.Drawing.SystemIcons]::Shield; $n.Visible = $true; $n.ShowBalloonTip(6000, "Topic-Scout [{severity}]: {safe_t}", "{safe_b}", [System.Windows.Forms.ToolTipIcon]::Warning)'
            subprocess.Popen(["powershell", "-NoProfile", "-Command", ps], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass
    if webhook_url:
        try:
            payload = json.dumps({"content": msg, "text": msg}).encode("utf-8")
            req = urllib.request.Request(webhook_url, data=payload, headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=10)
        except Exception:
            pass

def preserve_evidence(url, title, html_str, screenshot_b64):
    os.makedirs(VAULT_DIR, exist_ok=True)
    utc_now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ev_id = "EV-" + hashlib.sha256(url.encode("utf-8")).hexdigest()[:12].upper()
    html_bytes = (html_str or "").encode("utf-8", errors="ignore")
    html_sha = hashlib.sha256(html_bytes).hexdigest() if html_bytes else "NONE"
    html_name = f"{ev_id}.html"
    if html_bytes:
        open(os.path.join(VAULT_DIR, html_name), "wb").write(html_bytes)
    png_sha, png_name = "NONE", f"{ev_id}.png"
    if screenshot_b64:
        try:
            raw_png = base64.b64decode(screenshot_b64)
            png_sha = hashlib.sha256(raw_png).hexdigest()
            open(os.path.join(VAULT_DIR, png_name), "wb").write(raw_png)
        except Exception:
            png_sha = "ERR"
    record = {"evidence_id": ev_id, "utc_acquired": utc_now, "source_url": url, "title": title, "html_file": html_name if html_bytes else None, "html_sha256": html_sha, "png_file": png_name if png_sha not in ("NONE", "ERR") else None, "png_sha256": png_sha}
    manifest = json.loads(open(MANIFEST_FILE, encoding="utf-8-sig").read()) if os.path.exists(MANIFEST_FILE) else []
    manifest.insert(0, record)
    open(MANIFEST_FILE, "w", encoding="utf-8").write(json.dumps(manifest[:500], indent=2))
    return record

def build_stix_bundle(alerts):
    objects = []
    for a in alerts:
        obs, iocs = [], a.get("iocs", {})
        for cve in iocs.get("cves", []): obs.append(f"[vulnerability:name = '{cve}']")
        for ip in iocs.get("ips", []): obs.append(f"[ipv4-addr:value = '{ip.replace('[.]', '.')}']")
        for h in iocs.get("hashes", []): obs.append(f"[file:hashes.'SHA-256' = '{h}']")
        if not obs: obs.append(f"[url:value = '{a.get('url', '')}']")
        objects.append({"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}", "created": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "name": a.get("title", "Threat Alert"), "description": a.get("summary", ""), "pattern": " OR ".join(obs), "pattern_type": "stix", "labels": a.get("mitre", []) + ([a["case_id"]] if a.get("case_id") else [])})
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}

def build_case_dossier_html(case_id, alerts):
    utc_gen = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = []
    for a in alerts:
        ev = a.get("evidence", {})
        png_tag = ""
        if ev.get("png_file") and os.path.exists(os.path.join(VAULT_DIR, ev["png_file"])):
            b64 = base64.b64encode(open(os.path.join(VAULT_DIR, ev["png_file"]), "rb").read()).decode("ascii")
            png_tag = f'<img src="data:image/png;base64,{b64}" style="max-width:100%;border:1px solid #334155;border-radius:8px;margin-top:10px;">'
        rows.append(f'<div style="border:1px solid #cbd5e1;padding:18px;border-radius:10px;margin-bottom:18px;page-break-inside:avoid;"><h3>{html.escape(a.get("title",""))}</h3><p><b>Source:</b> {html.escape(a.get("source",""))} | <b>Evidence ID:</b> {ev.get("evidence_id","N/A")} | <b>UTC:</b> {ev.get("utc_acquired","")}</p><p><b>HTML SHA-256:</b> <code>{ev.get("html_sha256","")}</code></p><p><b>MITRE ATT&CK:</b> {html.escape(", ".join(a.get("mitre",[])))}</p><p><b>IOCs:</b> <code>{html.escape(json.dumps(a.get("iocs",{})))}</code></p><p><b>Summary:</b> {html.escape(a.get("summary",""))}</p><p><b>Investigator Notes:</b> {html.escape(a.get("notes","None"))}</p>{png_tag}</div>')
    return f'<!DOCTYPE html><html><head><meta charset="utf-8"><title>Forensic Dossier - {html.escape(case_id)}</title></head><body style="font-family:Segoe UI,sans-serif;max-width:960px;margin:24px auto;color:#0f172a;"><h1>OFFICIAL FORENSIC INTELLIGENCE DOSSIER</h1><p><b>Case ID:</b> {html.escape(case_id)} | <b>Generated (UTC):</b> {utc_gen} | <b>Total Sealed Items:</b> {len(alerts)}</p><hr style="margin:16px 0;">{"".join(rows)}</body></html>'
