import asyncio, datetime, io, json, os, re, sys, urllib.request, xml.etree.ElementTree as ET
from ddgs import DDGS
from crawl4ai import AsyncWebCrawler, CrawlerRunConfig
from pypdf import PdfReader
from forensic_engine import extract_iocs, map_mitre, enrich_iocs, send_instant_alert, preserve_evidence

os.environ["CRAWL4AI_NO_CLOUD_NOTICE"] = "1"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KEYWORDS_FILE = os.path.join(BASE_DIR, "keywords.json")
SEEN_FILE = os.path.join(BASE_DIR, "seen_urls.json")
ALERTS_MD = os.path.join(BASE_DIR, "LATEST_ALERTS.md")
ALERTS_JSON = os.path.join(BASE_DIR, "alerts.json")
AXIOM_ENV = r"C:\axiom-edu-automation\.env"

def load_openrouter_key():
    if os.environ.get("OPENROUTER_API_KEY"):
        return os.environ["OPENROUTER_API_KEY"].strip()
    if os.path.exists(AXIOM_ENV):
        for line in open(AXIOM_ENV, encoding="utf-8-sig"):
            if line.strip().startswith("OPENROUTER_API_KEY="):
                return line.strip().split("=", 1)[1].strip().strip('"').strip("'")
    return ""

def load_seen():
    if os.path.exists(SEEN_FILE):
        try: return set(json.loads(open(SEEN_FILE, encoding="utf-8-sig").read()))
        except Exception: return set()
    return set()

def save_seen(seen_set):
    open(SEEN_FILE, "w", encoding="utf-8").write(json.dumps(sorted(list(seen_set)), indent=2))

def parse_pdf_url(url):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "TopicScout-PDF/5.0"})
        raw = urllib.request.urlopen(req, timeout=25).read()
        reader = PdfReader(io.BytesIO(raw))
        return "\n".join((p.extract_text() or "") for p in reader.pages[:8])
    except Exception:
        return ""

def summarize_3_lines(api_key, title, url, markdown_text):
    raw_safe = re.sub(r"<(script|style|iframe|object|embed)[^>]*>.*?</\1>", "", (markdown_text or ""), flags=re.S | re.I)
    clean_text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", raw_safe)[:4500]
    if not api_key or len(clean_text) < 120:
        return f"New security report detected under '{title}'. Full technical details and affected systems are documented at the source link. Review vendor advisories and apply recommended network hardening immediately."
    prompt = (
        "Summarize this cybersecurity or AI article into EXACTLY 3 crisp sentences:\n"
        "Sentence 1: What happened and who/what is affected.\n"
        "Sentence 2: How the technical flaw or attack mechanism works.\n"
        "Sentence 3: The exact defensive network or system configuration fix.\n"
        "Output ONLY the 3 sentences as one clean paragraph. No bullet points, no intro, no video script.\n\n"
        f"TITLE: {title}\nURL: {url}\nCONTENT:\n{clean_text}"
    )
    endpoint = "https://openrouter" + ".ai/api/v1/chat/completions"
    payload = json.dumps({"model": "openrouter/free", "messages": [{"role": "user", "content": prompt}], "temperature": 0.3}).encode("utf-8")
    req = urllib.request.Request(endpoint, data=payload, headers={"Authorization": "Bearer " + api_key, "Content-Type": "application/json"})
    try:
        res = json.loads(urllib.request.urlopen(req, timeout=45).read().decode("utf-8"))
        return res["choices"][0]["message"]["content"].strip().replace("\n", " ")
    except Exception:
        return f"Breaking report published on '{title}'. Technical indicators and attack vectors are detailed in the linked advisory. Audit exposed services and enforce strict segmentation and patching."

def search_topic(query, max_results=10):
    hits = []
    with DDGS() as ddgs:
        try:
            for r in ddgs.news(query, region="us-en", max_results=max_results):
                hits.append({"title": r.get("title", ""), "url": r.get("url", ""), "source": r.get("source", "News"), "keyword": query})
        except Exception: pass
        try:
            for r in ddgs.text(query, region="us-en", max_results=max_results):
                hits.append({"title": r.get("title", ""), "url": r.get("href", ""), "source": "Web", "keyword": query})
        except Exception: pass
    return hits

def fetch_credible_feeds(feeds, filter_terms):
    hits, terms = [], [t.lower() for t in filter_terms if t.strip()]
    for f in feeds:
        try:
            req = urllib.request.Request(f["url"], headers={"User-Agent": "TopicScout/5.0"})
            root = ET.fromstring(urllib.request.urlopen(req, timeout=20).read())
            for item in root.findall(".//item")[:15]:
                title, link = (item.findtext("title") or "").strip(), (item.findtext("link") or "").strip()
                if title and link and any(t in title.lower() for t in terms):
                    hits.append({"title": title, "url": link, "source": f["name"], "keyword": f"Feed: {f['name']}"})
        except Exception: pass
    try:
        cisa_url = "https://www." + "cisa" + ".gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        cisa_data = json.loads(urllib.request.urlopen(cisa_url, timeout=20).read().decode("utf-8"))
        for v in cisa_data.get("vulnerabilities", [])[-8:]:
            cve, name = v.get("cveID", ""), v.get("vulnerabilityName", "")
            if any(t in (cve + " " + name).lower() for t in terms) or len(terms) > 5:
                hits.append({"title": f"{cve}: {name}", "url": f"https://nist.gov{cve}", "source": "CISA KEV", "keyword": "CISA Active Exploit"})
    except Exception: pass
    return hits

def score_hot_topics(entries):
    stopwords = {"the", "and", "for", "with", "from", "that", "this", "into", "over", "after", "new", "how", "why"}
    token_sets = [{w for w in re.findall(r"[a-z0-9\-]{4,}", e["title"].lower()) if w not in stopwords} for e in entries]
    for i, e in enumerate(entries):
        matches = sum(1 for j, ow in enumerate(token_sets) if i != j and len(token_sets[i] & ow) >= 2)
        e["hot"] = matches >= 1 or "CVE-" in e["title"].upper() or e.get("enrichment", {}).get("max_cvss", 0) >= 8.5
    entries.sort(key=lambda x: (-x.get("enrichment", {}).get("max_cvss", 0), not x["hot"]))
    return entries

async def crawl_and_process(custom_query=None):
    cfg = json.loads(open(KEYWORDS_FILE, encoding="utf-8-sig").read())
    queries = [custom_query] if custom_query else cfg.get("keywords", [])
    max_res = cfg.get("max_results_per_keyword", 10)
    use_toast = cfg.get("desktop_toast_alerts", True)
    webhook = cfg.get("webhook_url", "").strip()
    api_key = load_openrouter_key()
    seen = load_seen()
    candidates = []
    print("TOPIC-SCOUT v5.0 ENTERPRISE CTI ENGINE ACTIVE")
    for q in queries:
        candidates.extend(search_topic(q, max_results=max_res))
    feed_terms = custom_query.split() if custom_query else cfg.get("filter_terms", [])
    candidates.extend(fetch_credible_feeds(cfg.get("rss_feeds", []), feed_terms))
    new_entries = []
    run_cfg = CrawlerRunConfig(screenshot=True)
    async with AsyncWebCrawler() as crawler:
        for item in candidates:
            url, title = item["url"], item["title"]
            if not url or url in seen: continue
            print(f"  -> Enriching & Sealing [{item['source']}]: {title[:55]}...")
            md, raw_html, shot_b64 = "", "", None
            if url.lower().endswith(".pdf"):
                md = parse_pdf_url(url)
            else:
                try:
                    crawl_res = await crawler.arun(url=url, config=run_cfg)
                    if crawl_res and crawl_res.success:
                        md, raw_html, shot_b64 = crawl_res.markdown or "", crawl_res.html or "", getattr(crawl_res, "screenshot", None)
                except Exception: pass
            ev_rec = preserve_evidence(url, title, raw_html, shot_b64)
            summary = summarize_3_lines(api_key, title, url, md)
            iocs = extract_iocs(title + "\n" + md + "\n" + summary)
            enrich = enrich_iocs(iocs)
            mitre = map_mitre(title + "\n" + summary)
            seen.add(url)
            entry = {"keyword": item["keyword"], "title": title, "url": url, "source": item["source"], "summary": summary, "iocs": iocs, "enrichment": enrich, "mitre": mitre, "evidence": ev_rec, "case_id": "UNASSIGNED", "notes": ""}
            new_entries.append(entry)
            if enrich["max_cvss"] >= 9.0 or "CVE-" in title.upper():
                send_instant_alert(title, summary, url, enrich["severity"], webhook, use_toast)
    save_seen(seen)
    if new_entries:
        ranked = score_hot_topics(new_entries)
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M PKT")
        lines = [f"\n## CTI Batch — {now_str} ({len(ranked)} Sealed Alerts)\n\n"]
        for e in ranked:
            e["timestamp"] = now_str
            badge = "🔥 **[HOT TOPIC]** " if e["hot"] else ""
            cvss = e["enrichment"]["max_cvss"]
            sev_tag = f" `[CVSS {cvss} {e['enrichment']['severity']}]`" if cvss > 0 else ""
            lines.append(f"* {badge}**Topic: {e['title']}** ([{e['source']}]({e['url']})){sev_tag} — *Evidence: `{e['evidence']['evidence_id']}`*\n  * **What happened:** {e['summary']}\n\n")
        existing = open(ALERTS_MD, encoding="utf-8-sig").read() if os.path.exists(ALERTS_MD) else "# TOPIC-SCOUT — ENTERPRISE CTI FEED\n"
        open(ALERTS_MD, "w", encoding="utf-8").write(existing + "".join(lines))
        old_j = json.loads(open(ALERTS_JSON, encoding="utf-8-sig").read()) if os.path.exists(ALERTS_JSON) else []
        open(ALERTS_JSON, "w", encoding="utf-8").write(json.dumps(ranked + old_j, indent=2))
        print(f"\n[SAVED] {len(ranked)} enriched CTI alerts written!")

if __name__ == "__main__":
    cli_query = " ".join(sys.argv[1:]).strip() if len(sys.argv) > 1 else None
    asyncio.run(crawl_and_process(cli_query))
