import base64, datetime, hashlib, json, os, re, uuid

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
    return {
        "cves": cves[:10],
        "ips": [defang(ip) for ip in ipv4[:10]],
        "hashes": sha256s[:6],
        "wallets": wallets[:6]
    }

def map_mitre(text):
    low = (text or "").lower()
    matched = [tech for tech, keys in MITRE_RULES if any(k in low for k in keys)]
    return matched[:3] if matched else ["T1595 Active Scanning / Recon"]

def preserve_evidence(url, title, html_str, screenshot_b64):
    os.makedirs(VAULT_DIR, exist_ok=True)
    utc_now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ev_id = "EV-" + hashlib.sha256(url.encode("utf-8")).hexdigest()[:12].upper()
    html_bytes = (html_str or "").encode("utf-8", errors="ignore")
    html_sha = hashlib.sha256(html_bytes).hexdigest() if html_bytes else "NONE"
    html_name = f"{ev_id}.html"
    if html_bytes:
        open(os.path.join(VAULT_DIR, html_name), "wb").write(html_bytes)
    png_sha = "NONE"
    png_name = f"{ev_id}.png"
    if screenshot_b64:
        try:
            raw_png = base64.b64decode(screenshot_b64)
            png_sha = hashlib.sha256(raw_png).hexdigest()
            open(os.path.join(VAULT_DIR, png_name), "wb").write(raw_png)
        except Exception:
            png_sha = "ERR"
    record = {
        "evidence_id": ev_id,
        "utc_acquired": utc_now,
        "source_url": url,
        "title": title,
        "html_file": html_name if html_bytes else None,
        "html_sha256": html_sha,
        "png_file": png_name if png_sha not in ("NONE", "ERR") else None,
        "png_sha256": png_sha
    }
    manifest = json.loads(open(MANIFEST_FILE, encoding="utf-8-sig").read()) if os.path.exists(MANIFEST_FILE) else []
    manifest.insert(0, record)
    open(MANIFEST_FILE, "w", encoding="utf-8").write(json.dumps(manifest[:500], indent=2))
    return record

def build_stix_bundle(alerts):
    objects = []
    for a in alerts:
        obs = []
        iocs = a.get("iocs", {})
        for cve in iocs.get("cves", []):
            obs.append(f"[vulnerability:name = '{cve}']")
        for ip in iocs.get("ips", []):
            clean_ip = ip.replace("[.]", ".")
            obs.append(f"[ipv4-addr:value = '{clean_ip}']")
        for h in iocs.get("hashes", []):
            obs.append(f"[file:hashes.'SHA-256' = '{h}']")
        if not obs:
            obs.append(f"[url:value = '{a.get('url', '')}']")
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid4()}",
            "created": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "name": a.get("title", "Threat Alert"),
            "description": a.get("summary", ""),
            "pattern": " OR ".join(obs),
            "pattern_type": "stix",
            "labels": a.get("mitre", []) + ([a["case_id"]] if a.get("case_id") else [])
        })
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}
