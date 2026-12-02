import http.server, json, os, re, socketserver, subprocess, threading, webbrowser

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PY_EXE = r"C:\Users\amir7\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"
STATE = {"running": False, "status": "Idle — Ready to scan", "last_query": "Full Watchlist"}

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
        subprocess.run(["git", "commit", "-m", f"Dashboard crawl: {STATE['last_query']}"], cwd=BASE_DIR, check=False)
        subprocess.run(["git", "push"], cwd=BASE_DIR, check=False)
        STATE["status"] = f"Completed & pushed to GitHub ({STATE['last_query']})"
    except Exception as e:
        STATE["status"] = f"Error: {e}"
    finally:
        STATE["running"] = False

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/alerts":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"state": STATE, "alerts": get_all_alerts()}).encode("utf-8"))
        else:
            html = open(os.path.join(BASE_DIR, "dashboard.html"), encoding="utf-8-sig").read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(html.encode("utf-8"))

    def do_POST(self):
        if self.path == "/api/run":
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            query = body.get("query", "").strip()
            if not STATE["running"]:
                threading.Thread(target=run_worker, args=(query,), daemon=True).start()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"started": True, "state": STATE}).encode("utf-8"))

    def log_message(self, *args):
        pass

if __name__ == "__main__":
    PORT = 8080
    print(f"TOPIC-SCOUT DASHBOARD LIVE AT: http://127.0.0.1:{PORT}")
    webbrowser.open(f"http://127.0.0.1:{PORT}")
    with socketserver.ThreadingTCPServer(("127.0.0.1", PORT), Handler) as httpd:
        httpd.serve_forever()
