import datetime, difflib, json, os, re, urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ALERTS_JSON = os.path.join(BASE_DIR, "alerts.json")
AXIOM_ENV = r"C:\axiom-edu-automation\.env"

def load_openrouter_key():
    if os.environ.get("OPENROUTER_API_KEY"): return os.environ["OPENROUTER_API_KEY"].strip()
    if os.path.exists(AXIOM_ENV):
        for line in open(AXIOM_ENV, encoding="utf-8-sig"):
            if line.strip().startswith("OPENROUTER_API_KEY="): return line.strip().split("=", 1)[1].strip().strip('"').strip("'")
    return ""

def redact_pii(text):
    t = text or ""
    counts = {}
    rules = [
        ("EMAIL", r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b", "[REDACTED_EMAIL]"),
        ("SSN", r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED_SSN]"),
        ("PHONE", r"\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b", "[REDACTED_PHONE]"),
        ("IPV4", r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b", "[REDACTED_IP]"),
        ("IBAN", r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b", "[REDACTED_IBAN]"),
        ("CARD", r"\b(?:\d[ -]*?){13,16}\b", "[REDACTED_CARD]")
    ]
    for label, pat, repl in rules:
        t, n = re.subn(pat, repl, t)
        if n: counts[label] = n
    return {"redacted_text": t, "redaction_counts": counts, "total_redacted": sum(counts.values())}

def compare_texts(text_a, text_b, label_a="Version A", label_b="Version B"):
    lines_a = (text_a or "").splitlines()
    lines_b = (text_b or "").splitlines()
    ratio = round(difflib.SequenceMatcher(None, text_a or "", text_b or "").ratio() * 100, 2)
    diff_lines = list(difflib.unified_diff(lines_a, lines_b, fromfile=label_a, tofile=label_b, lineterm=""))
    added = sum(1 for l in diff_lines if l.startswith("+") and not l.startswith("+++"))
    removed = sum(1 for l in diff_lines if l.startswith("-") and not l.startswith("---"))
    return {"similarity_pct": ratio, "added_lines": added, "removed_lines": removed, "unified_diff": "\n".join(diff_lines[:400])}

def ask_vault(question):
    alerts = json.loads(open(ALERTS_JSON, encoding="utf-8-sig").read()) if os.path.exists(ALERTS_JSON) else []
    q_words = {w for w in re.findall(r"[a-z0-9\-]{3,}", (question or "").lower())}
    scored = []
    for a in alerts:
        blob = f"{a.get('title','')} {a.get('summary','')} {json.dumps(a.get('iocs',{}))} {a.get('notes','')}".lower()
        hits = sum(1 for w in q_words if w in blob)
        scored.append((hits, a))
    scored.sort(key=lambda x: -x[0])
    top = [a for _, a in scored[:8]]
    if not top:
        return {"answer": "Your evidence vault is currently empty. Run a crawl or upload a document first.", "sources": []}
    context = "\n\n".join(f"[{a.get('evidence',{}).get('evidence_id','ITEM')}] {a.get('title','')} ({a.get('source','')}): {a.get('summary','')}" for a in top)
    api_key = load_openrouter_key()
    if not api_key:
        return {"answer": "Top matching vault records retrieved below (OpenRouter key offline for synthesis).", "sources": [{"id": a.get("evidence",{}).get("evidence_id",""), "title": a.get("title",""), "url": a.get("url","")} for a in top[:4]]}
    prompt = f"Answer the user's research question using ONLY the verified evidence records below. Cite exact [Evidence ID] tags in brackets.\n\nQUESTION: {question}\n\nEVIDENCE RECORDS:\n{context}"
    endpoint = "https://openrouter" + ".ai/api/v1/chat/completions"
    payload = json.dumps({"model": "openrouter/free", "messages": [{"role": "user", "content": prompt}], "temperature": 0.2}).encode("utf-8")
    req = urllib.request.Request(endpoint, data=payload, headers={"Authorization": "Bearer " + api_key, "Content-Type": "application/json"})
    try:
        res = json.loads(urllib.request.urlopen(req, timeout=45).read().decode("utf-8"))
        ans = res["choices"][0]["message"]["content"].strip()
    except Exception as e:
        ans = f"Synthesis timeout ({e}). Review the matched evidence records below."
    return {"answer": ans, "sources": [{"id": a.get("evidence",{}).get("evidence_id",""), "title": a.get("title",""), "url": a.get("url","")} for a in top[:5]]}

def generate_citations_and_sigma(alert):
    title = alert.get("title", "Untitled Intelligence Report").replace('"', "'")
    src = alert.get("source", "Topic-Scout Intelligence")
    url = alert.get("url", "")
    utc = alert.get("evidence", {}).get("utc_acquired", datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"))[:10]
    year = utc[:4] if len(utc) >= 4 else "2026"
    apa = f"{src}. ({year}, {utc}). {title}. Retrieved from {url}"
    mla = f'"{title}." {src}, {utc}, {url}.'
    bibtex = f"@misc{{topicscout_{utc.replace('-','')},\n  author = {{{src}}},\n  title = {{{title}}},\n  year = {{{year}}},\n  url = {{{url}}},\n  note = {{Accessed: {utc}}}\n}}"
    iocs = alert.get("iocs", {})
    ips = [ip.replace("[.]", ".") for ip in iocs.get("ips", [])]
    cves = iocs.get("cves", [])
    hashes = iocs.get("hashes", [])
    keywords = cves + ips + hashes + [title[:40]]
    kw_yaml = "\n".join(f"        - '{k}'" for k in keywords[:8])
    sigma = f"title: Topic-Scout Detection - {title[:55]}\nstatus: experimental\ndescription: Auto-generated SIEM rule from {src}\ndate: {utc}\nlogsource:\n    category: proxy\ndetection:\n    keywords:\n{kw_yaml}\n    condition: keywords\nlevel: high"
    yara_strings = "\n".join(f'        $s{i} = "{k}" ascii wide' for i, k in enumerate(keywords[:6], 1))
    yara = f'rule TopicScout_{utc.replace("-","_")} {{\n    meta:\n        description = "{title[:60]}"\n        source = "{src}"\n    strings:\n{yara_strings}\n    condition:\n        any of them\n}}'
    return {"apa": apa, "mla": mla, "bibtex": bibtex, "sigma": sigma, "yara": yara}
