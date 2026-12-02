import base64, csv, hashlib, html, http.server, io, json, os, shutil, socketserver, subprocess, tempfile, threading, urllib.parse, webbrowser
from forensic_engine import build_stix_bundle, build_case_dossier_html
from doc_converter import convert_and_seal_file
from pro_tools import redact_pii, compare_texts, ask_vault, generate_citations_and_sigma
from universal_converter import convert_any_file, OUT_DIR
import time
from storage_db import load_all_alerts, update_case_note, search_fts, get_system_health, log_error, DB_PATH

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PY_EXE = r"C:\Users\amir7\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"
KW_PATH = os.path.join(BASE_DIR, "keywords.json")
VAULT_DIR = os.path.join(BASE_DIR, "EVIDENCE_VAULT")
STATE = {"running": False, "status": "Idle — Google-Grade v10.1 (FTS5 + CSRF Guard + WAL)", "last_query": "Full Watchlist"}

def file_sha256(name):
    p = os.path.join(BASE_DIR, name)
    return hashlib.sha256(open(p, "rb").read()).hexdigest() if os.path.exists(p) else "MISSING"

def get_integrity():
    files = ["storage_db.py", "doc_converter.py", "forensic_engine.py", "scout_engine.py", "universal_converter.py", "pro_formats.py", "pro_tools.py", os.path.join("EVIDENCE_VAULT", "custody_manifest.json")]
    return {f: file_sha256(f) for f in files}

def get_keywords():
    return json.loads(open(KW_PATH, encoding="utf-8-sig").read()).get("keywords", []) if os.path.exists(KW_PATH) else []

def save_keywords(kw_list):
    cfg = json.loads(open(KW_PATH, encoding="utf-8-sig").read()) if os.path.exists(KW_PATH) else {"max_results_per_keyword": 10}
    cfg["keywords"] = kw_list
    open(KW_PATH, "w", encoding="utf-8").write(json.dumps(cfg, indent=2))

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

def build_forensic_lab_html(a):
    df = a.get("doc_forensics", {})
    hashes, magic = df.get("hashes", {}), df.get("magic", {})
    meta_rows = "".join(f"<tr><td style='padding:6px;border:1px solid #cbd5e1;font-weight:bold;'>{html.escape(str(k))}</td><td style='padding:6px;border:1px solid #cbd5e1;'>{html.escape(str(v))}</td></tr>" for k, v in df.get("metadata", {}).items()) or "<tr><td colspan='2'>No internal metadata tags</td></tr>"
    flags_html = "".join(f"<li style='color:#b91c1c;font-weight:bold;'>{html.escape(f)}</li>" for f in df.get("risk_flags", [])) or "<li style='color:#047857;'>Zero spoofing, macro, or timestamp anomalies detected.</li>"
    hidden_html = "".join(f"<li>{html.escape(h)}</li>" for h in df.get("hidden_content", [])) or "<li>No hidden comments, tracked deletions, or hidden sheets found.</li>"
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Forensic Doc Lab Report</title></head>
    <body style="font-family:Segoe UI,sans-serif;max-width:920px;margin:24px auto;color:#0f172a;line-height:1.5;">
    <h1>DIGITAL DOCUMENT FORENSICS LAB REPORT</h1>
    <p><b>Target File:</b> {html.escape(a.get('title',''))} | <b>Evidence ID:</b> {html.escape(a.get('evidence',{}).get('evidence_id',''))} | <b>Case ID:</b> {html.escape(a.get('case_id','UNASSIGNED'))}</p>
    <p><b>Magic-Byte Type:</b> {html.escape(magic.get('detected_type',''))} (Claimed: {html.escape(magic.get('claimed_ext',''))}) | <b>Shannon Entropy:</b> {df.get('entropy',0)} / 8.0 | <b>Size:</b> {df.get('file_size_bytes',0)} bytes</p>
    <hr style="margin:14px 0;"><h3>1. Cryptographic Multi-Hash Ledger</h3>
    <pre style="background:#f1f5f9;padding:12px;border-radius:8px;font-size:12px;">MD5:    {hashes.get('md5','N/A')}
SHA-1:  {hashes.get('sha1','N/A')}
SHA-256:{hashes.get('sha256','N/A')}
SHA-512:{hashes.get('sha512','N/A')}</pre>
    <h3>2. Forensic Risk & Tamper Audit</h3><ul>{flags_html}</ul>
    <h3>3. Internal Author, Software & EXIF Metadata</h3><table style="border-collapse:collapse;width:100%;font-size:13px;">{meta_rows}</table>
    <h3>4. Hidden Revisions, Comments & Worksheets</h3><ul>{hidden_html}</ul>
    <h3>5. Harvested Entities & IOCs</h3><pre style="background:#f1f5f9;padding:12px;border-radius:8px;font-size:12px;">{html.escape(json.dumps({'iocs': a.get('iocs',{}), 'entities': df.get('entities',{})}, indent=2))}</pre>
    </body></html>"""

ALLOWED_ORIGINS = {"http://127.0.0.1:8080", "http://localhost:8080"}

def is_valid_local_origin(headers):
    origin = headers.get("Origin", "").strip()
    if origin and origin not in ALLOWED_ORIGINS:
        return False
    host = headers.get("Host", "").strip()
    if host and host not in {"127.0.0.1:8080", "localhost:8080"}:
        return False
    return True

def cleanup_old_conversions(max_age_sec=86400):
    if not os.path.exists(OUT_DIR): return 0
    now, removed = time.time(), 0
    for fn in os.listdir(OUT_DIR):
        fp = os.path.join(OUT_DIR, fn)
        if os.path.isfile(fp) and (now - os.path.getmtime(fp)) > max_age_sec:
            try: os.remove(fp); removed += 1
            except Exception as e: log_error("TTL cleanup", e)
    return removed

def stream_body_to_temp(rfile, length):
    tf = tempfile.NamedTemporaryFile(delete=False)
    rem = length
    while rem > 0:
        chunk = rfile.read(min(65536, rem))
        if not chunk: break
        tf.write(chunk)
        rem -= len(chunk)
    tf.close()
    return tf.name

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
        sync_git(f"Production v10.0 scan: {STATE['last_query']}")
        STATE["status"] = f"Sealed & pushed to GitHub ({STATE['last_query']})"
    except Exception as e:
        log_error("run_worker", e)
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
        if parsed.path == "/api/health":
            self.send_json(get_system_health())
        elif parsed.path == "/api/search_fts":
            q = urllib.parse.parse_qs(parsed.query).get("q", [""])[0]
            self.send_json({"query": q, "results": search_fts(q)})
        elif parsed.path == "/api/alerts":
            alerts = load_all_alerts()
            self.send_json({"state": STATE, "alerts": alerts, "keywords": get_keywords(), "integrity": get_integrity(), "graph": build_entity_graph(alerts)})
        elif parsed.path == "/api/forensic_report":
            idx = int(urllib.parse.parse_qs(parsed.query).get("idx", ["0"])[0])
            alerts = load_all_alerts()
            target = alerts[idx] if 0 <= idx < len(alerts) else {}
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.end_headers()
            self.wfile.write(build_forensic_lab_html(target).encode("utf-8"))
        elif parsed.path == "/api/stix.json":
            self.send_json(build_stix_bundle(load_all_alerts()), download_name="topic_scout_stix21.json")
        elif parsed.path == "/api/export.md":
            md_txt = open(os.path.join(BASE_DIR, "LATEST_ALERTS.md"), encoding="utf-8-sig").read() if os.path.exists(os.path.join(BASE_DIR, "LATEST_ALERTS.md")) else ""
            self.send_response(200); self.send_header("Content-Type", "text/markdown; charset=utf-8"); self.send_header("Content-Disposition", "attachment; filename=LATEST_ALERTS.md"); self.end_headers()
            self.wfile.write(md_txt.encode("utf-8"))
        elif parsed.path == "/api/dossier":
            cid = urllib.parse.parse_qs(parsed.query).get("case", ["ALL"])[0]
            alerts = load_all_alerts()
            subset = alerts if cid == "ALL" else [a for a in alerts if a.get("case_id", "").upper() == cid.upper()]
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.end_headers()
            self.wfile.write(build_case_dossier_html(cid, subset).encode("utf-8"))
        elif parsed.path == "/api/export.csv":
            buf = io.StringIO(); w = csv.writer(buf)
            w.writerow(["Case_ID", "CVSS", "Severity", "Evidence_ID", "UTC_Acquired", "SHA256", "Source", "Title", "MITRE", "IOCs", "Summary", "URL", "Notes"])
            for a in load_all_alerts():
                ev, en = a.get("evidence", {}), a.get("enrichment", {})
                w.writerow([a.get("case_id", "UNASSIGNED"), en.get("max_cvss", 0), en.get("severity", "INFO"), ev.get("evidence_id", ""), ev.get("utc_acquired", ""), ev.get("html_sha256", ""), a.get("source"), a.get("title"), "; ".join(a.get("mitre", [])), json.dumps(a.get("iocs", {})), a.get("summary"), a.get("url"), a.get("notes", "")])
            self.send_response(200); self.send_header("Content-Type", "text/csv; charset=utf-8"); self.send_header("Content-Disposition", "attachment; filename=topic_scout_dossier.csv"); self.end_headers()
            self.wfile.write(buf.getvalue().encode("utf-8"))
        elif parsed.path.startswith("/converted/"):
            fname = os.path.basename(parsed.path)
            fpath = os.path.join(OUT_DIR, fname)
            if os.path.exists(fpath):
                self.send_response(200); self.send_header("Content-Type", "application/octet-stream"); self.send_header("Content-Disposition", f"attachment; filename={fname}"); self.end_headers()
                with open(fpath, "rb") as f: shutil.copyfileobj(f, self.wfile)
            else:
                self.send_response(404); self.end_headers()
        elif parsed.path.startswith(("/vault/", "/vault_doc/")):
            fname = os.path.basename(parsed.path)
            fpath = os.path.join(VAULT_DIR, fname)
            if os.path.exists(fpath):
                ctype = "image/png" if fname.endswith(".png") else "text/plain; charset=utf-8"
                self.send_response(200); self.send_header("Content-Type", ctype); self.end_headers()
                with open(fpath, "rb") as f: shutil.copyfileobj(f, self.wfile)
            else:
                self.send_response(404); self.end_headers()
        else:
            html_doc = open(os.path.join(BASE_DIR, "dashboard.html"), encoding="utf-8-sig").read()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.end_headers()
            self.wfile.write(html_doc.encode("utf-8"))

    def do_POST(self):
        if not is_valid_local_origin(self.headers):
            self.send_response(403); self.end_headers()
            self.wfile.write(b'{"error":"Forbidden cross-origin request"}')
            return
        cleanup_old_conversions()
        length = int(self.headers.get("Content-Length", 0))
        if self.path == "/api/stream_upload":
            fname = urllib.parse.unquote(self.headers.get("X-Filename", "upload.bin"))
            tmp_p = stream_body_to_temp(self.rfile, length)
            raw = open(tmp_p, "rb").read()
            os.remove(tmp_p)
            entry = convert_and_seal_file(fname, raw)
            threading.Thread(target=sync_git, args=(f"Forensic Doc ingested: {fname}",), daemon=True).start()
            self.send_json({"converted": True, "entry": entry})
            return
        if self.path == "/api/stream_convert":
            fname = urllib.parse.unquote(self.headers.get("X-Filename", "file.txt"))
            target_ext = urllib.parse.unquote(self.headers.get("X-Target-Ext", ".pdf"))
            tmp_p = stream_body_to_temp(self.rfile, length)
            raw = open(tmp_p, "rb").read()
            os.remove(tmp_p)
            self.send_json(convert_any_file(fname, raw, target_ext))
            return

        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        if self.path == "/api/run":
            query = body.get("query", "").strip()
            depth = int(body.get("depth", 1))
            if not STATE["running"]:
                threading.Thread(target=run_worker, args=(query, depth), daemon=True).start()
            self.send_json({"started": True, "state": STATE})
        elif self.path == "/api/redact":
            self.send_json(redact_pii(body.get("text", "")))
        elif self.path == "/api/diff":
            self.send_json(compare_texts(body.get("text_a", ""), body.get("text_b", ""), body.get("label_a", "Version A"), body.get("label_b", "Version B")))
        elif self.path == "/api/ask":
            self.send_json(ask_vault(body.get("question", "")))
        elif self.path == "/api/cite_sigma":
            idx = int(body.get("index", 0))
            alerts = load_all_alerts()
            target = alerts[idx] if 0 <= idx < len(alerts) else {}
            self.send_json(generate_citations_and_sigma(target))
        elif self.path == "/api/keywords":
            kws = [k.strip() for k in body.get("keywords", []) if k.strip()]
            save_keywords(kws); self.send_json({"saved": True, "keywords": kws})
        elif self.path == "/api/annotate":
            idx = int(body.get("index", -1))
            cid = body.get("case_id", "UNASSIGNED").strip() or "UNASSIGNED"
            notes = body.get("notes", "").strip()
            update_case_note(idx, cid, notes, is_db_id=False)
            self.send_json({"saved": True})

    def log_message(self, *args): pass

if __name__ == "__main__":
    PORT = 8080
    print(f"TOPIC-SCOUT v10.0 PRODUCTION HARDENED SUITE LIVE AT: http://127.0.0.1:{PORT}")
    webbrowser.open(f"http://127.0.0.1:{PORT}")
    with socketserver.ThreadingTCPServer(("127.0.0.1", PORT), Handler) as httpd:
        httpd.serve_forever()

