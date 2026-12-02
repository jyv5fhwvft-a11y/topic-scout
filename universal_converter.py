import configparser, csv, datetime, email, hashlib, html, io, json, os, re, subprocess, tarfile, tempfile, tomllib, zipfile
import yaml, xmltodict, tomli_w, markdown as md_lib, pdfplumber
from bs4 import BeautifulSoup
from ebooklib import epub
from pygments import highlight
from pygments.lexers import get_lexer_for_filename, TextLexer
from pygments.formatters import HtmlFormatter
from PIL import Image, ImageDraw
try:
    import pillow_heif
    pillow_heif.register_heif_opener()
    HAS_HEIF = True
except Exception:
    HAS_HEIF = False
try:
    import rawpy
    HAS_RAWPY = True
except Exception:
    HAS_RAWPY = False
from docx import Document as DocxDocument
from pptx import Presentation
import xlrd
import openpyxl
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas as rl_canvas
import imageio_ffmpeg
from doc_converter import _MD, ocr_image_bytes
from pro_formats import ALL_PRO_EXTS, convert_pro_format

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.join(BASE_DIR, "CONVERTED_FILES")

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tiff", ".tif", ".ico", ".gif", ".tga", ".dds", ".ppm", ".pcx", ".xbm", ".heic", ".heif"}
RAW_EXTS = {".cr2", ".cr3", ".crw", ".srw", ".dng", ".nef", ".arw", ".raf", ".orf", ".rw2", ".pef", ".raw"}
MEDIA_EXTS = {".mp4", ".mkv", ".avi", ".mov", ".webm", ".flv", ".wmv", ".m4v", ".3gp", ".ts", ".lrf", ".mp3", ".wav", ".m4a", ".flac", ".ogg", ".aac", ".wma", ".opus", ".aiff"}
ARCHIVE_EXTS = {".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz"}
CODE_EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".ps1", ".sh", ".bat", ".cmd", ".sql", ".css", ".java", ".cpp", ".c", ".h", ".cs", ".go", ".rs", ".php", ".rb", ".swift", ".kt"}

def text_to_pdf_bytes(text):
    buf = io.BytesIO()
    c = rl_canvas.Canvas(buf, pagesize=letter)
    w, h = letter
    y = h - 45
    c.setFont("Helvetica", 9.5)
    for raw_line in (text or "").splitlines():
        line = raw_line[:110]
        if y < 45:
            c.showPage(); c.setFont("Helvetica", 9.5); y = h - 45
        c.drawString(40, y, line)
        y -= 13
    c.save()
    return buf.getvalue()

def text_to_docx_bytes(text):
    doc = DocxDocument()
    for line in (text or "").splitlines(): doc.add_paragraph(line)
    buf = io.BytesIO(); doc.save(buf); return buf.getvalue()

def text_to_rtf_bytes(text):
    esc = (text or "").replace("\\", "\\\\").replace("{", "\\{").replace("}", "\\}").replace("\n", "\\par\n")
    return f"{{\\rtf1\\ansi\\deff0 {{\\fonttbl {{\\f0 Arial;}}}}\\f0\\fs22 {esc}}}".encode("utf-8")

def text_to_epub_bytes(title, text):
    book = epub.EpubBook()
    book.set_identifier(hashlib.md5(title.encode()).hexdigest())
    book.set_title(title)
    book.set_language("en")
    c1 = epub.EpubHtml(title="Content", file_name="chap_01.xhtml", lang="en")
    paras = "".join(f"<p>{html.escape(l)}</p>" for l in (text or "").splitlines() if l.strip())
    c1.content = f"<h1>{html.escape(title)}</h1>{paras}"
    book.add_item(c1); book.spine = ["nav", c1]; book.add_item(epub.EpubNcx()); book.add_item(epub.EpubNav())
    with tempfile.NamedTemporaryFile(suffix=".epub", delete=False) as tf: tmp_p = tf.name
    epub.write_epub(tmp_p, book)
    data = open(tmp_p, "rb").read()
    os.remove(tmp_p)
    return data

def parse_structured_records(ext, raw_bytes):
    txt = raw_bytes.decode("utf-8", errors="ignore")
    if ext in (".csv", ".tsv"):
        return list(csv.DictReader(io.StringIO(txt), delimiter="\t" if ext == ".tsv" else ","))
    if ext == ".json":
        obj = json.loads(txt)
        return obj if isinstance(obj, list) else [obj]
    if ext in (".yaml", ".yml"):
        obj = yaml.safe_load(txt)
        return obj if isinstance(obj, list) else [obj]
    if ext == ".xml":
        return [xmltodict.parse(txt)]
    if ext == ".toml":
        return [tomllib.loads(txt)]
    if ext in (".ini", ".env"):
        cp = configparser.ConfigParser()
        cp.read_string(txt if "[" in txt else "[DEFAULT]\n" + txt)
        return [{f"{s}.{k}": v for s in cp.sections() for k, v in cp[s].items()} or dict(cp["DEFAULT"])]
    if ext == ".xls":
        book = xlrd.open_workbook(file_contents=raw_bytes)
        sh = book.sheet_by_index(0)
        if sh.nrows == 0: return []
        headers = [str(sh.cell_value(0, c) or f"col_{c}") for c in range(sh.ncols)]
        return [dict(zip(headers, [str(sh.cell_value(r, c)) for c in range(sh.ncols)])) for r in range(1, sh.nrows)]
    if ext == ".xlsx":
        wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), data_only=True)
        rows = list(wb.active.iter_rows(values_only=True))
        if not rows: return []
        headers = [str(h or f"col_{i}") for i, h in enumerate(rows[0])]
        return [dict(zip(headers, [str(v if v is not None else "") for v in r])) for r in rows[1:]]
    if ext in (".ics", ".vcf"):
        blocks = re.split(r"BEGIN:(?:VEVENT|VCARD)", txt)[1:]
        recs = []
        for b in blocks:
            row = {}
            for line in b.splitlines():
                if ":" in line and not line.startswith("END:"):
                    k, v = line.split(":", 1)
                    row[k.split(";")[0].strip()] = v.strip()
            if row: recs.append(row)
        return recs or [{"raw": txt}]
    if ext == ".eml":
        msg = email.message_from_bytes(raw_bytes)
        body = msg.get_payload(decode=True).decode("utf-8", errors="ignore") if not msg.is_multipart() else ""
        return [{"From": str(msg.get("From","")), "To": str(msg.get("To","")), "Subject": str(msg.get("Subject","")), "Date": str(msg.get("Date","")), "Body": body[:2000]}]
    return None

def serialize_records(records, target_ext):
    if not records: records = [{"status": "empty"}]
    if target_ext == ".json": return json.dumps(records, indent=2, default=str).encode("utf-8")
    if target_ext in (".yaml", ".yml"): return yaml.safe_dump(records, sort_keys=False, allow_unicode=True).encode("utf-8")
    if target_ext == ".xml": return xmltodict.unparse({"root": {"item": records}}, pretty=True).encode("utf-8")
    if target_ext == ".toml": return tomli_w.dumps({"items": records}).encode("utf-8")
    if target_ext in (".csv", ".tsv"):
        buf = io.StringIO()
        keys = list(records[0].keys()) if isinstance(records[0], dict) else ["value"]
        w = csv.DictWriter(buf, fieldnames=keys, delimiter="\t" if target_ext == ".tsv" else ",", extrasaction="ignore")
        w.writeheader()
        for r in records: w.writerow(r if isinstance(r, dict) else {"value": r})
        return buf.getvalue().encode("utf-8")
    if target_ext in (".xlsx", ".xls"):
        wb = openpyxl.Workbook(); ws = wb.active
        keys = list(records[0].keys()) if isinstance(records[0], dict) else ["value"]
        ws.append(keys)
        for r in records: ws.append([str(r.get(k, "")) if isinstance(r, dict) else str(r) for k in keys])
        buf = io.BytesIO(); wb.save(buf); return buf.getvalue()
    return None

MAX_UNCOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024

def validate_member_path(base_dir, member_name):
    dest = os.path.abspath(os.path.join(base_dir, member_name))
    if not dest.startswith(os.path.abspath(base_dir) + os.sep) and dest != os.path.abspath(base_dir):
        raise ValueError(f"Zip-Slip path traversal blocked: {member_name}")
    return dest

def convert_archive(src_path, src_ext, target_ext):
    with tempfile.TemporaryDirectory() as tmp:
        ext_dir = os.path.join(tmp, "extracted")
        os.makedirs(ext_dir, exist_ok=True)
        total_bytes = 0
        if src_ext == ".zip":
            with zipfile.ZipFile(src_path, "r") as zf:
                for info in zf.infolist():
                    total_bytes += info.file_size
                    if total_bytes > MAX_UNCOMPRESSED_BYTES:
                        raise ValueError("Archive decompression bomb blocked (>2 GB)")
                    validate_member_path(ext_dir, info.filename)
                zf.extractall(ext_dir)
        else:
            with tarfile.open(src_path, "r:*") as tf:
                for member in tf.getmembers():
                    total_bytes += member.size
                    if total_bytes > MAX_UNCOMPRESSED_BYTES:
                        raise ValueError("Archive decompression bomb blocked (>2 GB)")
                    validate_member_path(ext_dir, member.name)
                tf.extractall(ext_dir)
        out_buf = io.BytesIO()
        if target_ext == ".zip":
            with zipfile.ZipFile(out_buf, "w", zipfile.ZIP_DEFLATED) as zf:
                for root, _, files in os.walk(ext_dir):
                    for f in files:
                        fp = os.path.join(root, f)
                        zf.write(fp, os.path.relpath(fp, ext_dir))
            return out_buf.getvalue()
        mode = "w:gz" if target_ext in (".tar.gz", ".tgz") else ("w:bz2" if target_ext == ".tar.bz2" else ("w:xz" if target_ext == ".tar.xz" else "w"))
        with tarfile.open(fileobj=out_buf, mode=mode) as tf: tf.add(ext_dir, arcname=".")
        return out_buf.getvalue()
        mode = "w:gz" if target_ext in (".tar.gz", ".tgz") else ("w:bz2" if target_ext == ".tar.bz2" else ("w:xz" if target_ext == ".tar.xz" else "w"))
        with tarfile.open(fileobj=out_buf, mode=mode) as tf: tf.add(ext_dir, arcname=".")
        return out_buf.getvalue()

def convert_any_file(filename, raw_bytes, target_ext):
    os.makedirs(OUT_DIR, exist_ok=True)
    target_ext = target_ext.lower()
    if not target_ext.startswith("."): target_ext = "." + target_ext
    base_name = os.path.splitext(os.path.basename(filename))[0]
    src_ext = os.path.splitext(filename)[1].lower()
    if filename.lower().endswith(".tar.gz"): src_ext = ".tgz"

    with tempfile.TemporaryDirectory() as tmp:
        src_path = os.path.join(tmp, os.path.basename(filename))
        open(src_path, "wb").write(raw_bytes)
        out_bytes = None

        if src_ext in ALL_PRO_EXTS:
            out_bytes = convert_pro_format(src_path, filename, raw_bytes, src_ext, target_ext, IMAGE_EXTS, text_to_pdf_bytes, text_to_docx_bytes)

        elif src_ext in ARCHIVE_EXTS and target_ext in {".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz"}:
            out_bytes = convert_archive(src_path, src_ext, target_ext)

        elif src_ext in MEDIA_EXTS or target_ext in MEDIA_EXTS:
            ffmpeg_exe = imageio_ffmpeg.get_ffmpeg_exe()
            out_path = os.path.join(tmp, "out" + target_ext)
            subprocess.run([ffmpeg_exe, "-y", "-i", src_path, out_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
            out_bytes = open(out_path, "rb").read()

        elif src_ext == ".pdf" and target_ext in IMAGE_EXTS:
            with pdfplumber.open(io.BytesIO(raw_bytes)) as pdf:
                pg_txt = (pdf.pages[0].extract_text() or "PDF Page 1") if pdf.pages else "Empty PDF"
            im = Image.new("RGB", (1240, 1754), "white")
            draw = ImageDraw.Draw(im)
            y = 50
            for ln in pg_txt.splitlines()[:75]: draw.text((50, y), ln[:110], fill="black"); y += 22
            buf = io.BytesIO()
            fmt = "JPEG" if target_ext in (".jpg", ".jpeg") else ("TIFF" if target_ext == ".tif" else target_ext.lstrip(".").upper())
            im.save(buf, format=fmt); out_bytes = buf.getvalue()

        elif src_ext == ".svg" and target_ext in IMAGE_EXTS:
            im = Image.new("RGB", (1024, 1024), "white")
            draw = ImageDraw.Draw(im)
            draw.text((40, 40), f"SVG Vector Source: {filename}\n" + raw_bytes.decode("utf-8", errors="ignore")[:1800], fill="black")
            buf = io.BytesIO()
            fmt = "JPEG" if target_ext in (".jpg", ".jpeg") else target_ext.lstrip(".").upper()
            im.save(buf, format=fmt); out_bytes = buf.getvalue()

        elif src_ext in RAW_EXTS and HAS_RAWPY:
            with rawpy.imread(src_path) as rp:
                rgb = rp.postprocess()
            im = Image.fromarray(rgb)
            if target_ext == ".txt":
                buf_tmp = io.BytesIO(); im.save(buf_tmp, format="PNG")
                out_bytes = ocr_image_bytes(buf_tmp.getvalue()).encode("utf-8")
            elif target_ext == ".pdf":
                buf = io.BytesIO(); im.save(buf, format="PDF"); out_bytes = buf.getvalue()
            else:
                tgt = target_ext if target_ext in IMAGE_EXTS else ".jpg"
                if tgt in (".jpg", ".jpeg", ".bmp"): im = im.convert("RGB")
                buf = io.BytesIO()
                fmt = "JPEG" if tgt in (".jpg", ".jpeg") else ("TIFF" if tgt == ".tif" else tgt.lstrip(".").upper())
                im.save(buf, format=fmt); out_bytes = buf.getvalue()
                target_ext = tgt

        elif src_ext in {".heic", ".heif"} and not HAS_HEIF:
            ffmpeg_exe = imageio_ffmpeg.get_ffmpeg_exe()
            tgt = target_ext if target_ext in {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tiff"} else ".jpg"
            out_path = os.path.join(tmp, "heif_out" + tgt)
            subprocess.run([ffmpeg_exe, "-y", "-i", src_path, out_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
            out_bytes = open(out_path, "rb").read()
            target_ext = tgt

        elif src_ext in IMAGE_EXTS:
            if target_ext == ".txt":
                out_bytes = ocr_image_bytes(raw_bytes).encode("utf-8")
            elif target_ext == ".pdf":
                im = Image.open(io.BytesIO(raw_bytes)).convert("RGB")
                buf = io.BytesIO(); im.save(buf, format="PDF"); out_bytes = buf.getvalue()
            elif target_ext in IMAGE_EXTS:
                im = Image.open(io.BytesIO(raw_bytes))
                if target_ext in (".jpg", ".jpeg", ".bmp"): im = im.convert("RGB")
                buf = io.BytesIO()
                fmt = "JPEG" if target_ext in (".jpg", ".jpeg") else ("TIFF" if target_ext == ".tif" else target_ext.lstrip(".").upper())
                im.save(buf, format=fmt); out_bytes = buf.getvalue()

        if out_bytes is None and src_ext in CODE_EXTS and target_ext == ".html":
            code_txt = raw_bytes.decode("utf-8", errors="ignore")
            try: lexer = get_lexer_for_filename(filename)
            except Exception: lexer = TextLexer()
            out_bytes = highlight(code_txt, lexer, HtmlFormatter(full=True, style="monokai")).encode("utf-8")

        if out_bytes is None:
            records = parse_structured_records(src_ext, raw_bytes)
            if records is not None and target_ext in {".xlsx", ".csv", ".tsv", ".json", ".yaml", ".yml", ".xml", ".toml"}:
                out_bytes = serialize_records(records, target_ext)

        if out_bytes is None:
            if src_ext == ".epub":
                book = epub.read_epub(src_path)
                text_content = "\n\n".join(BeautifulSoup(it.get_content(), "html.parser").get_text() for it in book.get_items() if it.get_type() == 9)
            else:
                try: text_content = _MD.convert(src_path).text_content or ""
                except Exception: text_content = raw_bytes.decode("utf-8", errors="ignore")
            if target_ext in (".md", ".txt", ".rst", ".tex"): out_bytes = text_content.encode("utf-8")
            elif target_ext == ".epub": out_bytes = text_to_epub_bytes(base_name, text_content)
            elif target_ext in (".html", ".htm"):
                html_body = md_lib.markdown(text_content, extensions=["tables"])
                out_bytes = f"<!DOCTYPE html><html><head><meta charset='utf-8'></head><body>{html_body}</body></html>".encode("utf-8")
            elif target_ext == ".pdf": out_bytes = text_to_pdf_bytes(text_content)
            elif target_ext == ".docx": out_bytes = text_to_docx_bytes(text_content)
            elif target_ext in (".ppt", ".pptx"):
                prs = Presentation()
                for chunk in [text_content[i:i+800] for i in range(0, max(1, len(text_content)), 800)][:25]:
                    sl = prs.slides.add_slide(prs.slide_layouts[1])
                    sl.shapes.title.text = base_name[:45]
                    sl.placeholders[1].text = chunk
                buf = io.BytesIO(); prs.save(buf); out_bytes = buf.getvalue()
            elif target_ext == ".rtf": out_bytes = text_to_rtf_bytes(text_content)
            elif target_ext == ".json": out_bytes = json.dumps({"filename": filename, "content": text_content}, indent=2).encode("utf-8")
            else: out_bytes = text_content.encode("utf-8")

    out_name = f"{base_name}_converted{target_ext}"
    open(os.path.join(OUT_DIR, out_name), "wb").write(out_bytes)
    return {"output_filename": out_name, "download_url": f"/converted/{out_name}", "size_bytes": len(out_bytes), "sha256": hashlib.sha256(out_bytes).hexdigest()}





