import csv, datetime, hashlib, io, json, os, re, subprocess, tarfile, tempfile, zipfile
import yaml, xmltodict, markdown as md_lib, pdfplumber
from PIL import ImageDraw
from PIL import Image
from docx import Document as DocxDocument
import openpyxl
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas as rl_canvas
import imageio_ffmpeg
from doc_converter import _MD, ocr_image_bytes

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.join(BASE_DIR, "CONVERTED_FILES")

def text_to_pdf_bytes(text):
    buf = io.BytesIO()
    c = rl_canvas.Canvas(buf, pagesize=letter)
    w, h = letter
    y = h - 45
    c.setFont("Helvetica", 10)
    for raw_line in (text or "").splitlines():
        line = raw_line[:105]
        if y < 45:
            c.showPage(); c.setFont("Helvetica", 10); y = h - 45
        c.drawString(40, y, line)
        y -= 14
    c.save()
    return buf.getvalue()

def text_to_docx_bytes(text):
    doc = DocxDocument()
    for line in (text or "").splitlines():
        doc.add_paragraph(line)
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()

def text_to_rtf_bytes(text):
    esc = (text or "").replace("\\", "\\\\").replace("{", "\\{").replace("}", "\\}").replace("\n", "\\par\n")
    return f"{{\\rtf1\\ansi\\deff0 {{\\fonttbl {{\\f0 Arial;}}}}\\f0\\fs22 {esc}}}".encode("utf-8")

def parse_structured_records(ext, raw_bytes, tmp_path):
    txt = raw_bytes.decode("utf-8", errors="ignore")
    if ext in (".csv", ".tsv"):
        delim = "\t" if ext == ".tsv" else ","
        return list(csv.DictReader(io.StringIO(txt), delimiter=delim))
    if ext == ".json":
        obj = json.loads(txt)
        return obj if isinstance(obj, list) else [obj]
    if ext in (".yaml", ".yml"):
        obj = yaml.safe_load(txt)
        return obj if isinstance(obj, list) else [obj]
    if ext == ".xml":
        obj = xmltodict.parse(txt)
        return [obj]
    if ext in (".xlsx", ".xls"):
        wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), data_only=True)
        ws = wb.active
        rows = list(ws.iter_rows(values_only=True))
        if not rows: return []
        headers = [str(h or f"col_{i}") for i, h in enumerate(rows[0])]
        return [dict(zip(headers, [str(v if v is not None else "") for v in r])) for r in rows[1:]]
    return None

def serialize_records(records, target_ext):
    if not records: records = [{"status": "empty"}]
    if target_ext == ".json":
        return json.dumps(records, indent=2, default=str).encode("utf-8")
    if target_ext in (".yaml", ".yml"):
        return yaml.safe_dump(records, sort_keys=False, allow_unicode=True).encode("utf-8")
    if target_ext == ".xml":
        return xmltodict.unparse({"root": {"item": records}}, pretty=True).encode("utf-8")
    if target_ext in (".csv", ".tsv"):
        delim = "\t" if target_ext == ".tsv" else ","
        buf = io.StringIO()
        keys = list(records[0].keys()) if isinstance(records[0], dict) else ["value"]
        w = csv.DictWriter(buf, fieldnames=keys, delimiter=delim, extrasaction="ignore")
        w.writeheader()
        for r in records: w.writerow(r if isinstance(r, dict) else {"value": r})
        return buf.getvalue().encode("utf-8")
    if target_ext == ".xlsx":
        wb = openpyxl.Workbook(); ws = wb.active
        keys = list(records[0].keys()) if isinstance(records[0], dict) else ["value"]
        ws.append(keys)
        for r in records:
            ws.append([str(r.get(k, "")) if isinstance(r, dict) else str(r) for k in keys])
        buf = io.BytesIO(); wb.save(buf)
        return buf.getvalue()
    return None

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tiff", ".ico", ".gif"}
MEDIA_EXTS = {".mp4", ".mkv", ".avi", ".mov", ".webm", ".flv", ".mp3", ".wav", ".m4a", ".flac", ".ogg", ".aac"}
ARCHIVE_EXTS = {".zip", ".tar", ".tgz", ".gz"}

def convert_archive(src_path, src_ext, target_ext):
    with tempfile.TemporaryDirectory() as tmp:
        ext_dir = os.path.join(tmp, "extracted")
        os.makedirs(ext_dir, exist_ok=True)
        if src_ext == ".zip":
            with zipfile.ZipFile(src_path, "r") as zf: zf.extractall(ext_dir)
        elif src_ext in (".tar", ".tgz", ".gz"):
            with tarfile.open(src_path, "r:*") as tf: tf.extractall(ext_dir)
        out_buf = io.BytesIO()
        if target_ext == ".zip":
            with zipfile.ZipFile(out_buf, "w", zipfile.ZIP_DEFLATED) as zf:
                for root, _, files in os.walk(ext_dir):
                    for f in files:
                        fp = os.path.join(root, f)
                        zf.write(fp, os.path.relpath(fp, ext_dir))
            return out_buf.getvalue()
        mode = "w:gz" if target_ext in (".tar.gz", ".tgz") else "w"
        with tarfile.open(fileobj=out_buf, mode=mode) as tf:
            tf.add(ext_dir, arcname=".")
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

        if src_ext in ARCHIVE_EXTS and target_ext in {".zip", ".tar", ".tar.gz", ".tgz"}:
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
            for ln in pg_txt.splitlines()[:75]:
                draw.text((50, y), ln[:110], fill="black")
                y += 22
            buf = io.BytesIO()
            fmt = "JPEG" if target_ext in (".jpg", ".jpeg") else target_ext.lstrip(".").upper()
            im.save(buf, format=fmt)
            out_bytes = buf.getvalue()

        elif src_ext in IMAGE_EXTS:
            if target_ext == ".txt":
                out_bytes = ocr_image_bytes(raw_bytes).encode("utf-8")
            elif target_ext == ".pdf":
                im = Image.open(io.BytesIO(raw_bytes)).convert("RGB")
                buf = io.BytesIO(); im.save(buf, format="PDF")
                out_bytes = buf.getvalue()
            elif target_ext in IMAGE_EXTS:
                im = Image.open(io.BytesIO(raw_bytes))
                if target_ext in (".jpg", ".jpeg", ".bmp"): im = im.convert("RGB")
                buf = io.BytesIO()
                fmt = "JPEG" if target_ext in (".jpg", ".jpeg") else target_ext.lstrip(".").upper()
                im.save(buf, format=fmt)
                out_bytes = buf.getvalue()

        if out_bytes is None:
            records = parse_structured_records(src_ext, raw_bytes, src_path)
            if records is not None and target_ext in {".xlsx", ".csv", ".tsv", ".json", ".yaml", ".yml", ".xml"}:
                out_bytes = serialize_records(records, target_ext)

        if out_bytes is None:
            try:
                text_content = _MD.convert(src_path).text_content or ""
            except Exception:
                text_content = raw_bytes.decode("utf-8", errors="ignore")
            if target_ext in (".md", ".txt"):
                out_bytes = text_content.encode("utf-8")
            elif target_ext == ".html":
                html_body = md_lib.markdown(text_content, extensions=["tables"])
                out_bytes = f"<!DOCTYPE html><html><head><meta charset='utf-8'></head><body>{html_body}</body></html>".encode("utf-8")
            elif target_ext == ".pdf":
                out_bytes = text_to_pdf_bytes(text_content)
            elif target_ext == ".docx":
                out_bytes = text_to_docx_bytes(text_content)
            elif target_ext == ".rtf":
                out_bytes = text_to_rtf_bytes(text_content)
            elif target_ext == ".json":
                out_bytes = json.dumps({"filename": filename, "content": text_content}, indent=2).encode("utf-8")
            else:
                out_bytes = text_content.encode("utf-8")

    out_name = f"{base_name}_converted{target_ext}"
    out_full = os.path.join(OUT_DIR, out_name)
    open(out_full, "wb").write(out_bytes)
    sha = hashlib.sha256(out_bytes).hexdigest()
    return {"output_filename": out_name, "download_url": f"/converted/{out_name}", "size_bytes": len(out_bytes), "sha256": sha}

