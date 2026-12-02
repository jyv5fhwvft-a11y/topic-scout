import base64, datetime, email, hashlib, io, json, math, os, re, subprocess, tempfile, urllib.request, zipfile
from markitdown import MarkItDown
from rapidocr_onnxruntime import RapidOCR
from PIL import Image, ExifTags
from pypdf import PdfReader
import pdfplumber, openpyxl
from striprtf.striprtf import rtf_to_text
from forensic_engine import extract_iocs, map_mitre, enrich_iocs, VAULT_DIR, MANIFEST_FILE

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ALERTS_JSON = os.path.join(BASE_DIR, "alerts.json")
ALERTS_MD = os.path.join(BASE_DIR, "LATEST_ALERTS.md")
AXIOM_ENV = r"C:\axiom-edu-automation\.env"
PY_EXE = r"C:\Users\amir7\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"

_MD = MarkItDown()
_OCR = RapidOCR()

MAGIC_SIGS = [
    (b"%PDF", "PDF Document", [".pdf"]),
    (b"PK\x03\x04", "ZIP / Office OpenXML Archive", [".zip", ".docx", ".xlsx", ".pptx", ".epub"]),
    (b"\xd0\xcf\x11\xe0", "OLE2 Compound Document (Legacy Office/MSG)", [".doc", ".xls", ".ppt", ".msg"]),
    (b"MZ", "Windows PE Executable (EXE/DLL)", [".exe", ".dll", ".sys"]),
    (b"\x89PNG\r\n\x1a\n", "PNG Image", [".png"]),
    (b"\xff\xd8\xff", "JPEG Image", [".jpg", ".jpeg"]),
    (b"{\\rtf", "Rich Text Format (RTF)", [".rtf"])
]

def load_openrouter_key():
    if os.environ.get("OPENROUTER_API_KEY"): return os.environ["OPENROUTER_API_KEY"].strip()
    if os.path.exists(AXIOM_ENV):
        for line in open(AXIOM_ENV, encoding="utf-8-sig"):
            if line.strip().startswith("OPENROUTER_API_KEY="): return line.strip().split("=", 1)[1].strip().strip('"').strip("'")
    return ""

def compute_multi_hashes(raw):
    return {"md5": hashlib.md5(raw).hexdigest(), "sha1": hashlib.sha1(raw).hexdigest(), "sha256": hashlib.sha256(raw).hexdigest(), "sha512": hashlib.sha512(raw).hexdigest()}

def shannon_entropy(raw):
    if not raw: return 0.0
    freq = [0] * 256
    for b in raw: freq[b] += 1
    n = len(raw)
    return round(-sum((c / n) * math.log2(c / n) for c in freq if c > 0), 3)

def detect_magic_spoof(filename, raw):
    ext = os.path.splitext(filename)[1].lower()
    detected, spoofed = "Plain Text / Unknown Binary", False
    for sig, label, valid_exts in MAGIC_SIGS:
        if raw.startswith(sig):
            detected = label
            if ext and ext not in valid_exts: spoofed = True
            break
    return {"claimed_ext": ext or "none", "detected_type": detected, "spoofed": spoofed}

def ocr_image_bytes(img_bytes):
    try:
        res, _ = _OCR(img_bytes)
        if res: return "\n".join(line[1] for line in res if len(line) > 1)
    except Exception: pass
    return ""

def extract_youtube_transcript(yt_url):
    try:
        with tempfile.TemporaryDirectory() as tmp:
            cmd = [PY_EXE, "-m", "yt_dlp", "--skip-download", "--write-auto-sub", "--write-sub", "--sub-lang", "en", "--sub-format", "vtt", "-o", os.path.join(tmp, "sub"), yt_url]
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=45)
            for fn in os.listdir(tmp):
                if fn.endswith(".vtt"):
                    raw = open(os.path.join(tmp, fn), encoding="utf-8", errors="ignore").read()
                    lines = [re.sub(r"<[^>]+>", "", l.strip()) for l in raw.splitlines() if l.strip() and "-->" not in l and not l.startswith(("WEBVTT", "Kind:", "Language:"))]
                    return " ".join(dict.fromkeys(lines))
    except Exception: pass
    return ""

def inspect_forensic_internals(filename, raw):
    ext = os.path.splitext(filename)[1].lower()
    meta, hidden, risk_flags, tables_md, extra_text = {}, [], [], "", ""
    if ext == ".pdf" or raw.startswith(b"%PDF"):
        try:
            reader = PdfReader(io.BytesIO(raw))
            for k, v in (reader.metadata or {}).items(): meta[str(k).lstrip("/")] = str(v)
            meta["Page_Count"] = len(reader.pages)
            raw_latin = raw.decode("latin-1", errors="ignore")
            for tag in ["/JavaScript", "/JS", "/OpenAction", "/Launch", "/EmbeddedFile", "/RichMedia", "/URI"]:
                if tag in raw_latin: risk_flags.append(f"PDF Active Tag: {tag}")
            for pno, page in enumerate(reader.pages[:15], 1):
                if "/Annots" in page:
                    for annot in page["/Annots"]:
                        obj = annot.get_object()
                        if "/Contents" in obj: hidden.append(f"PDF p.{pno} Comment: {obj['/Contents']}")
            with pdfplumber.open(io.BytesIO(raw)) as pdf:
                t_blocks = []
                for pno, pg in enumerate(pdf.pages[:8], 1):
                    for tbl in (pg.extract_tables() or [])[:2]:
                        rows = [" | ".join((c or "").replace("\n", " ") for c in r) for r in tbl if r]
                        if rows: t_blocks.append(f"### PDF Table (Page {pno})\n" + "\n".join(rows))
                tables_md = "\n\n".join(t_blocks)
        except Exception as e: meta["PDF_Note"] = str(e)
    elif ext in (".docx", ".xlsx", ".pptx") or raw.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                names = zf.namelist()
                if any("vbaproject.bin" in n.lower() for n in names): risk_flags.append("CRITICAL: Embedded VBA Macro (vbaProject.bin)!")
                if "docProps/core.xml" in names:
                    core = zf.read("docProps/core.xml").decode("utf-8", errors="ignore")
                    for tag in ["creator", "lastModifiedBy", "revision", "created", "modified", "title"]:
                        m = re.search(rf"<[^:>]*:?{tag}[^>]*>(.*?)</", core, re.S)
                        if m: meta[tag] = m.group(1).strip()
                if "docProps/app.xml" in names:
                    app = zf.read("docProps/app.xml").decode("utf-8", errors="ignore")
                    for tag in ["Application", "AppVersion", "Company", "TotalTime"]:
                        m = re.search(rf"<[^:>]*:?{tag}[^>]*>(.*?)</", app, re.S)
                        if m: meta[tag] = m.group(1).strip()
                if "word/comments.xml" in names:
                    for cm in re.findall(r"<w:t[^>]*>(.*?)</w:t>", zf.read("word/comments.xml").decode("utf-8", errors="ignore")):
                        hidden.append(f"Word Comment: {cm}")
                if "word/document.xml" in names:
                    for d in re.findall(r"<w:delText[^>]*>(.*?)</w:delText>", zf.read("word/document.xml").decode("utf-8", errors="ignore")):
                        hidden.append(f"Tracked Deletion: {d}")
            if ext == ".xlsx":
                wb = openpyxl.load_workbook(io.BytesIO(raw), data_only=True)
                for sname in wb.sheetnames:
                    if wb[sname].sheet_state != "visible": hidden.append(f"Hidden Sheet: {sname}")
        except Exception as e: meta["Office_Note"] = str(e)
    elif ext in (".png", ".jpg", ".jpeg", ".webp", ".tiff"):
        try:
            im = Image.open(io.BytesIO(raw))
            meta["Dimensions"], meta["Color_Mode"] = f"{im.width}x{im.height}", im.mode
            for k, v in (im.getexif() or {}).items():
                name = ExifTags.TAGS.get(k, str(k))
                if name != "MakerNote": meta[f"EXIF_{name}"] = str(v)[:120]
        except Exception: pass
    elif ext == ".rtf" or raw.startswith(b"{\\rtf"):
        extra_text = rtf_to_text(raw.decode("utf-8", errors="ignore"))
        if "\\objdata" in raw.decode("latin-1", errors="ignore"): risk_flags.append("RTF Embedded OLE Object (\\objdata)!")
    elif ext == ".eml":
        msg = email.message_from_bytes(raw)
        for h in ["From", "To", "Subject", "Date", "Return-Path", "X-Originating-IP"]:
            if msg.get(h): meta[f"Email_{h}"] = str(msg.get(h))
    if meta.get("created") and meta.get("modified") and meta["modified"] < meta["created"]:
        risk_flags.append("TIMESTAMP ANOMALY: Modified predates Created!")
    return meta, hidden[:25], risk_flags, tables_md, extra_text

def harvest_entities(text):
    t = text or ""
    urls = sorted(list(set(re.findall(r"https?://[^\s<>\"'\]\)]+", t))))[:15]
    emails = sorted(list(set(re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", t))))[:15]
    paths = sorted(list(set(re.findall(r"[A-Za-z]:\\(?:[^\\\s\"'<>|]+\\)+[^\\\s\"'<>|]*|/Users/[^\s\"']+|/home/[^\s\"']+", t))))[:10]
    return {"urls": urls, "emails": emails, "local_paths": paths}

def summarize_doc(title, text):
    api_key = load_openrouter_key()
    clean = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", (text or ""))[:5000]
    if not api_key or len(clean) < 80:
        return f"Document '{title}' converted and sealed with multi-hash chain-of-custody. Internal metadata, hidden fields, and Indicators of Compromise are indexed below. Review forensic risk flags before opening raw files."
    prompt = (
        "Summarize this converted forensic document into EXACTLY 3 crisp sentences:\n"
        "Sentence 1: What the document covers and affected systems/entities.\n"
        "Sentence 2: Key technical findings, vulnerabilities, or metadata anomalies.\n"
        "Sentence 3: Actionable defensive or investigative recommendation.\n"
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
        return f"Forensic document '{title}' ingested and sealed. Metadata, hidden revisions, and IOCs have been extracted automatically. Inspect the Forensic Doc Lab panel for full details."

def convert_and_seal_file(filename, file_bytes):
    os.makedirs(VAULT_DIR, exist_ok=True)
    utc_now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    hashes = compute_multi_hashes(file_bytes)
    entropy = shannon_entropy(file_bytes)
    magic = detect_magic_spoof(filename, file_bytes)
    ev_id = "DOC-" + hashes["sha256"][:12].upper()
    ext = os.path.splitext(filename)[1].lower()
    saved_name = f"{ev_id}_{os.path.basename(filename)}"
    saved_path = os.path.join(VAULT_DIR, saved_name)
    open(saved_path, "wb").write(file_bytes)

    meta, hidden, risk_flags, tables_md, extra_text = inspect_forensic_internals(filename, file_bytes)
    if magic["spoofed"]:
        risk_flags.insert(0, f"EXTENSION SPOOFING: Claimed '{magic['claimed_ext']}' but magic bytes are '{magic['detected_type']}'!")
    if entropy >= 7.5 and ext not in (".zip", ".png", ".jpg", ".jpeg", ".xlsx", ".docx", ".pptx"):
        risk_flags.append(f"HIGH SHANNON ENTROPY ({entropy}/8.0): Possible encrypted/packed payload!")

    extracted_md = ""
    if ext in (".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tiff"):
        extracted_md = ocr_image_bytes(file_bytes)
    elif extra_text:
        extracted_md = extra_text
    else:
        try:
            res = _MD.convert(saved_path)
            extracted_md = res.text_content or ""
        except Exception:
            extracted_md = file_bytes.decode("utf-8", errors="ignore")

    if tables_md: extracted_md = extracted_md + "\n\n" + tables_md
    md_name = f"{ev_id}.md"
    open(os.path.join(VAULT_DIR, md_name), "w", encoding="utf-8").write(extracted_md)

    full_blob = f"{filename}\n{json.dumps(meta)}\n{' '.join(hidden)}\n{extracted_md}"
    summary = summarize_doc(filename, full_blob)
    iocs = extract_iocs(full_blob + "\n" + summary)
    entities = harvest_entities(full_blob)
    enrich = enrich_iocs(iocs)
    mitre = map_mitre(full_blob[:3000])
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M PKT")

    forensics_pkg = {"hashes": hashes, "entropy": entropy, "magic": magic, "file_size_bytes": len(file_bytes), "metadata": meta, "hidden_content": hidden, "risk_flags": risk_flags, "entities": entities}
    ev_rec = {"evidence_id": ev_id, "utc_acquired": utc_now, "source_url": f"local://{saved_name}", "title": filename, "html_file": md_name, "html_sha256": hashes["sha256"], "png_file": saved_name if ext == ".png" else None, "png_sha256": hashes["sha256"] if ext == ".png" else "NONE"}
    manifest = json.loads(open(MANIFEST_FILE, encoding="utf-8-sig").read()) if os.path.exists(MANIFEST_FILE) else []
    manifest.insert(0, ev_rec)
    open(MANIFEST_FILE, "w", encoding="utf-8").write(json.dumps(manifest[:500], indent=2))

    entry = {"keyword": f"Forensic Doc ({ext or 'bin'})", "title": f"[DOC] {filename}", "url": f"/vault_doc/{md_name}", "source": magic["detected_type"], "summary": summary, "iocs": iocs, "enrichment": enrich, "mitre": mitre, "evidence": ev_rec, "doc_forensics": forensics_pkg, "case_id": "UNASSIGNED", "notes": "", "timestamp": now_str, "hot": bool(risk_flags) or enrich["max_cvss"] >= 8.5 or bool(iocs.get("cves"))}
    old_j = json.loads(open(ALERTS_JSON, encoding="utf-8-sig").read()) if os.path.exists(ALERTS_JSON) else []
    open(ALERTS_JSON, "w", encoding="utf-8").write(json.dumps([entry] + old_j, indent=2))
    existing = open(ALERTS_MD, encoding="utf-8-sig").read() if os.path.exists(ALERTS_MD) else "# TOPIC-SCOUT — ENTERPRISE CTI FEED\n"
    open(ALERTS_MD, "w", encoding="utf-8").write(existing + f"\n* **[DOC] {filename}** (`{ev_id}`) — *Entropy: {entropy} | Flags: {len(risk_flags)}*\n  * **What happened:** {summary}\n")
    return entry
