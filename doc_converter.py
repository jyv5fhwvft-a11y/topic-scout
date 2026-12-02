import base64, datetime, hashlib, io, json, os, re, subprocess, tempfile, urllib.request
from markitdown import MarkItDown
from rapidocr_onnxruntime import RapidOCR
from forensic_engine import extract_iocs, map_mitre, enrich_iocs, VAULT_DIR, MANIFEST_FILE

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ALERTS_JSON = os.path.join(BASE_DIR, "alerts.json")
ALERTS_MD = os.path.join(BASE_DIR, "LATEST_ALERTS.md")
AXIOM_ENV = r"C:\axiom-edu-automation\.env"
PY_EXE = r"C:\Users\amir7\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"

_MD = MarkItDown()
_OCR = RapidOCR()

def load_openrouter_key():
    if os.environ.get("OPENROUTER_API_KEY"):
        return os.environ["OPENROUTER_API_KEY"].strip()
    if os.path.exists(AXIOM_ENV):
        for line in open(AXIOM_ENV, encoding="utf-8-sig"):
            if line.strip().startswith("OPENROUTER_API_KEY="):
                return line.strip().split("=", 1)[1].strip().strip('"').strip("'")
    return ""

def ocr_image_bytes(img_bytes):
    try:
        res, _ = _OCR(img_bytes)
        if res:
            return "\n".join(line[1] for line in res if len(line) > 1)
    except Exception:
        pass
    return ""

def extract_youtube_transcript(yt_url):
    try:
        with tempfile.TemporaryDirectory() as tmp:
            cmd = [PY_EXE, "-m", "yt_dlp", "--skip-download", "--write-auto-sub", "--write-sub", "--sub-lang", "en", "--sub-format", "vtt", "-o", os.path.join(tmp, "sub"), yt_url]
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=45)
            for fn in os.listdir(tmp):
                if fn.endswith(".vtt"):
                    raw = open(os.path.join(tmp, fn), encoding="utf-8", errors="ignore").read()
                    lines = [l.strip() for l in raw.splitlines() if l.strip() and "-->" not in l and not l.startswith(("WEBVTT", "Kind:", "Language:"))]
                    dedup = []
                    for l in lines:
                        clean = re.sub(r"<[^>]+>", "", l)
                        if not dedup or dedup[-1] != clean:
                            dedup.append(clean)
                    return " ".join(dedup)
    except Exception:
        pass
    return ""

def summarize_doc(title, text):
    api_key = load_openrouter_key()
    clean = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", (text or ""))[:5000]
    if not api_key or len(clean) < 80:
        return f"Document '{title}' converted and sealed into the forensic vault. Extracted text and Indicators of Compromise are indexed below. Review technical findings and apply recommended mitigations."
    prompt = (
        "Summarize this converted forensic document or security briefing into EXACTLY 3 crisp sentences:\n"
        "Sentence 1: What the document/incident covers and affected systems.\n"
        "Sentence 2: Key technical findings, vulnerabilities, or attack mechanics.\n"
        "Sentence 3: Actionable defensive or configuration recommendation.\n"
        "Output ONLY the 3 sentences as one clean paragraph.\n\n"
        f"TITLE: {title}\nCONTENT:\n{clean}"
    )
    endpoint = "https://openrouter" + ".ai/api/v1/chat/completions"
    payload = json.dumps({"model": "openrouter/free", "messages": [{"role": "user", "content": prompt}], "temperature": 0.3}).encode("utf-8")
    req = urllib.request.Request(endpoint, data=payload, headers={"Authorization": "Bearer " + api_key, "Content-Type": "application/json"})
    try:
        res = json.loads(urllib.request.urlopen(req, timeout=45).read().decode("utf-8"))
        return res["choices"][0]["message"]["content"].strip().replace("\n", " ")
    except Exception:
        return f"Forensic document '{title}' ingested and indexed. Technical indicators and MITRE mappings have been extracted automatically. Inspect the full converted text and IOC table."

def convert_and_seal_file(filename, file_bytes):
    os.makedirs(VAULT_DIR, exist_ok=True)
    utc_now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sha = hashlib.sha256(file_bytes).hexdigest()
    ev_id = "DOC-" + sha[:12].upper()
    ext = os.path.splitext(filename)[1].lower()
    saved_name = f"{ev_id}_{os.path.basename(filename)}"
    saved_path = os.path.join(VAULT_DIR, saved_name)
    open(saved_path, "wb").write(file_bytes)

    extracted_md = ""
    if ext in (".png", ".jpg", ".jpeg", ".webp", ".bmp"):
        extracted_md = ocr_image_bytes(file_bytes)
    else:
        try:
            res = _MD.convert(saved_path)
            extracted_md = res.text_content or ""
        except Exception:
            extracted_md = file_bytes.decode("utf-8", errors="ignore")

    md_name = f"{ev_id}.md"
    open(os.path.join(VAULT_DIR, md_name), "w", encoding="utf-8").write(extracted_md)

    summary = summarize_doc(filename, extracted_md)
    iocs = extract_iocs(filename + "\n" + extracted_md + "\n" + summary)
    enrich = enrich_iocs(iocs)
    mitre = map_mitre(filename + "\n" + extracted_md[:2000])
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M PKT")

    ev_rec = {"evidence_id": ev_id, "utc_acquired": utc_now, "source_url": f"local://{saved_name}", "title": filename, "html_file": md_name, "html_sha256": sha, "png_file": saved_name if ext == ".png" else None, "png_sha256": sha if ext == ".png" else "NONE"}
    manifest = json.loads(open(MANIFEST_FILE, encoding="utf-8-sig").read()) if os.path.exists(MANIFEST_FILE) else []
    manifest.insert(0, ev_rec)
    open(MANIFEST_FILE, "w", encoding="utf-8").write(json.dumps(manifest[:500], indent=2))

    entry = {
        "keyword": f"Document ({ext or 'file'})", "title": f"[DOC] {filename}",
        "url": f"/vault_doc/{md_name}", "source": "MarkItDown + OCR",
        "summary": summary, "iocs": iocs, "enrichment": enrich, "mitre": mitre,
        "evidence": ev_rec, "case_id": "UNASSIGNED", "notes": "", "timestamp": now_str,
        "hot": enrich["max_cvss"] >= 8.5 or bool(iocs.get("cves"))
    }
    old_j = json.loads(open(ALERTS_JSON, encoding="utf-8-sig").read()) if os.path.exists(ALERTS_JSON) else []
    open(ALERTS_JSON, "w", encoding="utf-8").write(json.dumps([entry] + old_j, indent=2))
    existing = open(ALERTS_MD, encoding="utf-8-sig").read() if os.path.exists(ALERTS_MD) else "# TOPIC-SCOUT — ENTERPRISE CTI FEED\n"
    open(ALERTS_MD, "w", encoding="utf-8").write(existing + f"\n* **[DOC] {filename}** (`{ev_id}`) — *Converted via MarkItDown/OCR*\n  * **What happened:** {summary}\n")
    return entry
