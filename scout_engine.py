import asyncio, datetime, json, os, sys, urllib.request
from ddgs import DDGS
from crawl4ai import AsyncWebCrawler

os.environ["CRAWL4AI_NO_CLOUD_NOTICE"] = "1"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KEYWORDS_FILE = os.path.join(BASE_DIR, "keywords.json")
SEEN_FILE = os.path.join(BASE_DIR, "seen_urls.json")
ALERTS_MD = os.path.join(BASE_DIR, "LATEST_ALERTS.md")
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
        try:
            return set(json.loads(open(SEEN_FILE, encoding="utf-8-sig").read()))
        except Exception:
            return set()
    return set()

def save_seen(seen_set):
    open(SEEN_FILE, "w", encoding="utf-8-sig").write(json.dumps(sorted(list(seen_set)), indent=2))

def summarize_3_lines(api_key, title, url, markdown_text):
    import re as _re
    raw_safe = _re.sub(r"<(script|style|iframe|object|embed)[^>]*>.*?</\1>", "", (markdown_text or ""), flags=_re.S|_re.I)
    raw_safe = _re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", raw_safe)
    clean_text = raw_safe[:4500]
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
    payload = json.dumps({
        "model": "openrouter/free",
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.3
    }).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={"Authorization": "Bearer " + api_key, "Content-Type": "application/json"}
    )
    try:
        res = json.loads(urllib.request.urlopen(req, timeout=45).read().decode("utf-8"))
        return res["choices"][0]["message"]["content"].strip().replace("\n", " ")
    except Exception:
        return f"Breaking report published on '{title}'. Technical indicators and attack vectors are detailed in the linked advisory. Audit exposed services and enforce strict segmentation and patching."

def search_topic(query, max_results=4):
    hits = []
    with DDGS() as ddgs:
        try:
            for r in ddgs.news(query, region="us-en", max_results=max_results):
                hits.append({"title": r.get("title", ""), "url": r.get("url", ""), "source": r.get("source", "News")})
        except Exception:
            pass
        if len(hits) < max_results:
            try:
                for r in ddgs.text(query, region="us-en", max_results=max_results):
                    hits.append({"title": r.get("title", ""), "url": r.get("href", ""), "source": "Web"})
            except Exception:
                pass
    return hits

async def crawl_and_process(custom_query=None):
    cfg = json.loads(open(KEYWORDS_FILE, encoding="utf-8-sig").read())
    queries = [custom_query] if custom_query else cfg.get("keywords", [])
    max_res = cfg.get("max_results_per_keyword", 4)
    api_key = load_openrouter_key()
    seen = load_seen()
    new_entries = []

    print("=======================================================")
    print("TOPIC-SCOUT RESEARCH ENGINE ACTIVE")
    print(f"Queries to scan: {len(queries)} | OpenRouter Key Loaded: {bool(api_key)}")
    print("=======================================================")

    async with AsyncWebCrawler() as crawler:
        for q in queries:
            print(f"\n[SEARCHING] {q}")
            results = search_topic(q, max_results=max_res)
            for item in results:
                url = item["url"]
                title = item["title"]
                if not url or url in seen:
                    continue
                print(f"  -> Crawling: {title[:65]}...")
                try:
                    crawl_res = await crawler.arun(url=url)
                    md = crawl_res.markdown if crawl_res and crawl_res.success else ""
                except Exception:
                    md = ""
                summary = summarize_3_lines(api_key, title, url, md)
                seen.add(url)
                new_entries.append({
                    "keyword": q,
                    "title": title,
                    "url": url,
                    "source": item["source"],
                    "summary": summary
                })

    save_seen(seen)
    if new_entries:
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M PKT")
        header = f"\n## Research Batch — {now_str} ({len(new_entries)} New Alerts)\n\n"
        lines = [header]
        for e in new_entries:
            lines.append(f"* **Topic: {e['title']}** ([{e['source']}]({e['url']})) — *Keyword: `{e['keyword']}`*\n")
            lines.append(f"  * **What happened:** {e['summary']}\n\n")
        existing = open(ALERTS_MD, encoding="utf-8-sig").read() if os.path.exists(ALERTS_MD) else "# TOPIC-SCOUT — LIVE INTELLIGENCE & ALERT FEED\n"
        open(ALERTS_MD, "w", encoding="utf-8-sig").write(existing + "".join(lines))
        print(f"\n[SAVED] {len(new_entries)} new alerts written to {ALERTS_MD}")
    else:
        print("\n[DONE] No brand-new unseen URLs found in this pass.")

if __name__ == "__main__":
    cli_query = " ".join(sys.argv[1:]).strip() if len(sys.argv) > 1 else None
    asyncio.run(crawl_and_process(cli_query))




