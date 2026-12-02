import csv, hashlib, http.server, io, json, os, re, socketserver, subprocess, threading, webbrowser

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PY_EXE = r"C:\Users\amir7\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"
KW_PATH = os.path.join(BASE_DIR, "keywords.json")
STATE = {"running": False, "status": "Idle — Ready to scan", "last_query": "Full Watchlist"}

def file_sha256(name):
    p = os.path.join(BASE_DIR, name)
    if not os.path.exists(p):
        return "MISSING"
    return hashlib.sha256(open(p, "rb").read()).hexdigest()

def get_integrity():
    files = ["scout_engine.py", "keywords.json", "LATEST_ALERTS.md", "alerts.json", "seen_urls.json"]
    return {f: file_sha256(f) for f in files}

def get_keywords():
    if os.path.exists(KW_PATH):
        return json.loads(open(KW_PATH, encoding="utf-8-sig").read()).get("keywords", [])
    return []

def save_keywords(kw_list):
    cfg = json.loads(open(KW_PATH, encoding="utf-8-sig").read()) if os.path.exists(KW_PATH) else {"max_results_per_keyword": 4}
    cfg["keywords"] = kw_list
    open(KW_PATH, "w", encoding="utf-8").write(json.dumps(cfg, indent=2))

def get_all_alerts():
    j_path = os.path.join(BASE_DIR, "alerts.json")
    if os.path.exists(j_path):
        try:
            return json.loads(open(j_path, encoding="utf-8-sig").read())
        except Exception:
            pass
    md_path = os.path.join(BASE_DIR, "LATEST_ALERTS.md")
    items = []
    if os.path.exists(md_path):
        txt = open(md_path, encoding="utf-8-sig").read()
        blocks = re.findall(r"\* (🔥 \*\*\[HOT TOPIC\]\*\* )?\*\*Topic: (.*?)\*\* \(\[(.*?)\]\((.*?)\)\).*?\n  \* \*\*What happened:\*\* (.*?)\n", txt)
        for hot, title, src, url, summ in blocks:
            items.append({"hot": bool(hot), "title": title, "source": src, "url": url, "keyword": "Watchlist", "summary": summ, "timestamp": "Recent Batch"})
    return items

def run_worker(query):
    STATE["running"] = True
    STATE["last_query"] = query if query else "Full Watchlist"
    STATE["status"] = f"Crawling & summarizing: {STATE['last_query']}..."
    try:
        cmd = [PY_EXE, os.path.join(BASE_DIR, "scout_engine.py")]
        if query:
            cmd.append(query)
        subprocess.run(cmd, cwd=BASE_DIR, check=False)
        STATE["status"] = "Syncing alerts to GitHub repository..."
        subprocess.run(["git", "add", "LATEST_ALERTS.md", "alerts.json", "seen_urls.json", "keywords.json", "CHECKPOINT.txt"], cwd=BASE_DIR, check=False)
        subprocess.run(["git", "commit", "-m", f"Forensic Dashboard crawl: {STATE['last_query']}"], cwd=BASE_DIR, check=False)
        subprocess.run(["git", "push"], cwd=BASE_DIR, check=False)
        STATE["status"] = f"Completed & pushed to GitHub ({STATE['last_query']})"
    except Exception as e:
        STATE["status"] = f"Error: {e}"
    finally:
        STATE["running"] = False

class Handler(http.server.BaseHTTPRequestHandler):
    def send_json(self, obj):
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.end_headers()
        self.wfile.write(json.dumps(obj).encode("utf-8"))

    def do_GET(self):
        if self.path == "/api/alerts":
            self.send_json({"state": STATE, "alerts": get_all_alerts(), "keywords": get_keywords(), "integrity": get_integrity()})
        elif self.path == "/api/export.csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["Hot", "Source", "Title", "Summary", "URL", "Timestamp"])
            for a in get_all_alerts():
                w.writerow([a.get("hot"), a.get("source"), a.get("title"), a.get("summary"), a.get("url"), a.get("timestamp")])
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", "attachment; filename=topic_scout_forensic_export.csv")
            self.end_headers()
            self.wfile.write(buf.getvalue().encode("utf-8"))
        else:
            html = open(os.path.join(BASE_DIR, "dashboard.html"), encoding="utf-8-sig").read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(html.encode("utf-8"))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        if self.path == "/api/run":
            query = body.get("query", "").strip()
            if not STATE["running"]:
                threading.Thread(target=run_worker, args=(query,), daemon=True).start()
            self.send_json({"started": True, "state": STATE})
        elif self.path == "/api/keywords":
            kws = [k.strip() for k in body.get("keywords", []) if k.strip()]
            save_keywords(kws)
            self.send_json({"saved": True, "keywords": kws})

    def log_message(self, *args):
        pass

if __name__ == "__main__":
    PORT = 8080
    print(f"TOPIC-SCOUT FORENSIC COMMAND CENTER LIVE AT: http://127.0.0.1:{PORT}")
    webbrowser.open(f"http://127.0.0.1:{PORT}")
    with socketserver.ThreadingTCPServer(("127.0.0.1", PORT), Handler) as httpd:
        httpd.serve_forever()
