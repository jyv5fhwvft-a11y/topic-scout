import datetime, json, logging, os, sqlite3, threading

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "topic_scout.db")
ALERTS_JSON = os.path.join(BASE_DIR, "alerts.json")
LOG_PATH = os.path.join(BASE_DIR, "audit_errors.log")
_LOCK = threading.Lock()

logging.basicConfig(filename=LOG_PATH, level=logging.WARNING, format="%(asctime)s [%(levelname)s] %(message)s")

def log_error(context, exc):
    logging.error(f"{context}: {type(exc).__name__} - {exc}")

def get_conn():
    conn = sqlite3.connect(DB_PATH, timeout=15.0, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=10000;")
    return conn

def init_db():
    with _LOCK:
        conn = get_conn()
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT UNIQUE,
                title TEXT,
                source TEXT,
                keyword TEXT,
                summary TEXT,
                hot INTEGER DEFAULT 0,
                max_cvss REAL DEFAULT 0.0,
                case_id TEXT DEFAULT 'UNASSIGNED',
                notes TEXT DEFAULT '',
                timestamp TEXT,
                payload_json TEXT
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_case ON alerts(case_id);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_hot ON alerts(hot);")
        conn.commit()
        count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        if count == 0 and os.path.exists(ALERTS_JSON):
            try:
                items = json.loads(open(ALERTS_JSON, encoding="utf-8-sig").read())
                for a in reversed(items):
                    _insert_unlocked(conn, a)
                conn.commit()
            except Exception as e:
                log_error("Initial JSON->SQLite migration", e)
        conn.close()

def _insert_unlocked(conn, a):
    url = a.get("url") or f"item://{a.get('title','')}_{datetime.datetime.now().timestamp()}"
    cvss = float((a.get("enrichment") or {}).get("max_cvss", 0.0))
    conn.execute("""
        INSERT OR REPLACE INTO alerts (url, title, source, keyword, summary, hot, max_cvss, case_id, notes, timestamp, payload_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        url, a.get("title", ""), a.get("source", ""), a.get("keyword", ""),
        a.get("summary", ""), 1 if a.get("hot") else 0, cvss,
        a.get("case_id", "UNASSIGNED"), a.get("notes", ""),
        a.get("timestamp", ""), json.dumps(a)
    ))

def save_alerts_batch(entries):
    init_db()
    with _LOCK:
        conn = get_conn()
        for a in reversed(entries):
            _insert_unlocked(conn, a)
        conn.commit()
        conn.close()
    sync_json_snapshot()

def load_all_alerts(limit=500):
    init_db()
    with _LOCK:
        conn = get_conn()
        rows = conn.execute("SELECT id, case_id, notes, payload_json FROM alerts ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        conn.close()
    out = []
    for row_id, cid, notes, raw_j in rows:
        try:
            obj = json.loads(raw_j)
            obj["db_id"] = row_id
            obj["case_id"] = cid or "UNASSIGNED"
            obj["notes"] = notes or ""
            out.append(obj)
        except Exception as e:
            log_error(f"Decode alert row {row_id}", e)
    return out

def update_case_note(index_or_db_id, case_id, notes, is_db_id=False):
    init_db()
    with _LOCK:
        conn = get_conn()
        if is_db_id:
            conn.execute("UPDATE alerts SET case_id=?, notes=? WHERE id=?", (case_id, notes, index_or_db_id))
        else:
            row = conn.execute("SELECT id FROM alerts ORDER BY id DESC LIMIT 1 OFFSET ?", (index_or_db_id,)).fetchone()
            if row:
                conn.execute("UPDATE alerts SET case_id=?, notes=? WHERE id=?", (case_id, notes, row[0]))
        conn.commit()
        conn.close()
    sync_json_snapshot()

def sync_json_snapshot():
    try:
        items = load_all_alerts(limit=300)
        open(ALERTS_JSON, "w", encoding="utf-8").write(json.dumps(items, indent=2))
    except Exception as e:
        log_error("sync_json_snapshot", e)

init_db()
