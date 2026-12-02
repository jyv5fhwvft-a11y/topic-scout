import base64, csv, hashlib, http.server, io, json, os, socketserver, subprocess, threading, urllib.parse, webbrowser
from forensic_engine import build_stix_bundle, build_case_dossier_html
from doc_converter import convert_and_seal_file

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PY_EXE = r"C:\Users\amir7\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"
KW_PATH = os.path.join(BASE_DIR, "keywords.json")
ALERTS_JSON = os.path.join(BASE_DIR, "alerts.json")
VAULT_DIR = os.path.join(BASE_DIR, "EVIDENCE_VAULT")
STATE = {"running": False, "status": "Idle — Universal CTI v6.0 Ready", "last_query": "Full Watchlist"}

def file_sha256(name):
    p = os.path.join(BASE_DIR, name)
    return hashlib.sha256(open(p, "rb").read()).hexdigest() if os.path.exists(p) else "MISSING"

def get_integrity():
    files = ["doc_converter.py", "forensic_engine.py", "scout_engine.py", "keywords.json", "LATEST_ALERTS.md", "alerts.json", os.path.join("EVIDENCE_VAULT", "custody_manifest.json")]
    return {f: file_sha256(f) for f in files}

def get_keywords():
    return json.loads(open(KW_PATH, encoding="utf-8-sig").read()).get("keywords", []) if os.path.exists(KW_PATH) else []

def save_keywords(kw_list):
    cfg = json.loads(open(KW_PATH, encoding="utf-8-sig").read()) if os.path.exists(KW_PATH) else {"max_results_per_keyword": 10}
    cfg["keywords"] = kw_list
    open(KW_PATH, "w", encoding="utf-8").write(json.dumps(cfg, indent=2))

def get_all_alerts():
    if os.path.exists(ALERTS_JSON):
        try: return json.loads(open(ALERTS_JSON, encoding="utf-8-sig").read())
        except Exception: pass
    return []

def build_entity_graph(alerts):
    nodes, edges, seen_nodes = [], [], set()
    for i, a in enumerate(alerts[:35]):
        aid = f"alert_{i}"
        nodes.append({"id": aid, "label": a.get("title", "")[:34] + "...", "type": "alert", "hot": a.get("hot", False)})
        iocs = a.get("iocs", {})
        entities = [(c, "cve") for c in iocs.get("cves", [])] + [(ip, "ip") for ip in iocs.get("ips", [])] + [(m.split()[0], "mitre") for m in a.get("mitre", [])]
        if a.get("case_id") and a["case_id"] != "UNASSIGNED": entities.append((a["case_id"], "case"))
        for val, etype in entities:
            eid = f"{etype}:{val}"
            if eid not in seen_nodes:
                seen_nodes.add(eid); nodes.append({"id": eid, "label": val, "type": etype})
            edges.append({"source": aid, "target": eid})
    return {"nodes": nodes, "edges": edges}

def sync_git(msg):
    subprocess.run(["git", "add", "LATEST_ALERTS.md", "alerts.json", "seen_urls.json", "keywords.json", "CHECKPOINT.txt", "EVIDENCE_VAULT/custody_manifest.json"], cwd=BASE_DIR, check=False)
    subprocess.run(["git", "commit", "-m", msg], cwd=BASE_DIR, check=False)
    subprocess.run(["git", "push"], cwd=BASE_DIR, check=False)

def run_worker(query, depth=1):
    STATE["running"] = True
    STATE["last_query"] = query if query else "Full Watchlist"
    STATE["status"] = f"Crawling (Depth {depth}), OCR & sealing: {STATE['last_query']}..."
    try:
        cmd = [PY_EXE, os.path.join(BASE_DIR, "scout_engine.py")]
        if depth >= 2: cmd.append("--depth2")
        if query: cmd.append(query)
        subprocess.run(cmd, cwd=BASE_DIR, check=False)
        STATE["status"] = "Syncing alerts & custody manifest to GitHub..."
        sync_git(f"Universal CTI v6.0 scan: {STATE['last_query']}")
        STATE["status"] = f"Sealed & pushed to GitHub ({STATE['last_query']})"
    except Exception as e:
        STATE["status"] = f"Error: {e}"
    finally:
        STATE["running"] = False

class Handler(http.server.BaseHTTPRequestHandler):
    def send_json(self, obj, download_name=None):
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        if download_name: self.send_header("Content-Disposition", f"attachment; filename={download_name}")
        self.end_headers()
        self.wfile.write(json.dumps(obj, indent=2).encode("utf-8"))

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/alerts":
            alerts = get_all_alerts()
            self.send_json({"state": STATE, "alerts": alerts, "keywords": get_keywords(), "integrity": get_integrity(), "graph": build_entity_graph(alerts)})
        elif parsed.path == "/api/stix.json":
            self.send_json(build_stix_bundle(get_all_alerts()), download_name="topic_scout_stix21.json")
        elif parsed.path == "/api/export.md":
            md_txt = open(os.path.join(BASE_DIR, "LATEST_ALERTS.md"), encoding="utf-8-sig").read() if os.path.exists(os.path.join(BASE_DIR, "LATEST_ALERTS.md")) else ""
            self.send_response(200); self.send_header("Content-Type", "text/markdown; charset=utf-8"); self.send_header("Content-Disposition", "attachment; filename=LATEST_ALERTS.md"); self.end_headers()
            self.wfile.write(md_txt.encode("utf-8"))
        elif parsed.path == "/api/dossier":
            cid = urllib.parse.parse_qs(parsed.query).get("case", ["ALL"])[0]
            alerts = get_all_alerts()
            subset = alerts if cid == "ALL" else [a for a in alerts if a.get("case_id", "").upper() == cid.upper()]
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.end_headers()
            self.wfile.write(build_case_dossier_html(cid, subset).encode("utf-8"))
        elif parsed.path == "/api/export.csv":
            buf = io.StringIO(); w = csv.writer(buf)
            w.writerow(["Case_ID", "CVSS", "Severity", "Evidence_ID", "UTC_Acquired", "SHA256", "Source", "Title", "MITRE", "IOCs", "Summary", "URL", "Notes"])
            for a in get_all_alerts():
                ev, en = a.get("evidence", {}), a.get("enrichment", {})
                w.writerow([a.get("case_id", "UNASSIGNED"), en.get("max_cvss", 0), en.get("severity", "INFO"), ev.get("evidence_id", ""), ev.get("utc_acquired", ""), ev.get("html_sha256", ""), a.get("source"), a.get("title"), "; ".join(a.get("mitre", [])), json.dumps(a.get("iocs", {})), a.get("summary"), a.get("url"), a.get("notes", "")])
            self.send_response(200); self.send_header("Content-Type", "text/csv; charset=utf-8"); self.send_header("Content-Disposition", "attachment; filename=topic_scout_dossier.csv"); self.end_headers()
            self.wfile.write(buf.getvalue().encode("utf-8"))
        elif parsed.path.startswith(("/vault/", "/vault_doc/")):
            fname = os.path.basename(parsed.path)
            fpath = os.path.join(VAULT_DIR, fname)
            if os.path.exists(fpath):
                ctype = "image/png" if fname.endswith(".png") else "text/plain; charset=utf-8"
                self.send_response(200); self.send_header("Content-Type", ctype); self.end_headers()
                self.wfile.write(open(fpath, "rb").read())
            else:
                self.send_response(404); self.end_headers()
        else:
            html = open(os.path.join(BASE_DIR, "dashboard.html"), encoding="utf-8-sig").read()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.end_headers()
            self.wfile.write(html.encode("utf-8"))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        if self.path == "/api/run":
            query = body.get("query", "").strip()
            depth = int(body.get("depth", 1))
            if not STATE["running"]:
                threading.Thread(target=run_worker, args=(query, depth), daemon=True).start()
            self.send_json({"started": True, "state": STATE})
        elif self.path == "/api/upload":
            fname = body.get("filename", "upload.bin")
            raw = base64.b64decode(body.get("data_b64", ""))
            entry = convert_and_seal_file(fname, raw)
            threading.Thread(target=sync_git, args=(f"Document ingested: {fname}",), daemon=True).start()
            self.send_json({"converted": True, "entry": entry})
        elif self.path == "/api/keywords":
            kws = [k.strip() for k in body.get("keywords", []) if k.strip()]
            save_keywords(kws); self.send_json({"saved": True, "keywords": kws})
        elif self.path == "/api/annotate":
            idx = int(body.get("index", -1))
            alerts = get_all_alerts()
            if 0 <= idx < len(alerts):
                alerts[idx]["case_id"] = body.get("case_id", "UNASSIGNED").strip() or "UNASSIGNED"
                alerts[idx]["notes"] = body.get("notes", "").strip()
                open(ALERTS_JSON, "w", encoding="utf-8").write(json.dumps(alerts, indent=2))
            self.send_json({"saved": True})

    def log_message(self, *args): pass

if __name__ == "__main__":
    PORT = 8080
    print(f"TOPIC-SCOUT v6.0 UNIVERSAL CTI & DOC SUITE LIVE AT: http://127.0.0.1:{PORT}")
    webbrowser.open(f"http://127.0.0.1:{PORT}")
    with socketserver.ThreadingTCPServer(("127.0.0.1", PORT), Handler) as httpd:
        httpd.serve_forever()
