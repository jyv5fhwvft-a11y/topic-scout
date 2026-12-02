import csv, io, json, os, re, sqlite3, struct, tempfile, zipfile
from bs4 import BeautifulSoup
from PIL import Image, ImageDraw
try:
    import pillow_avif
except Exception:
    pass
import openpyxl, pefile, py7zr, dbfread, mobi, trimesh, ezdxf, pycdlib
from fontTools.ttLib import TTFont
from psd_tools import PSDImage
from access_parser import AccessParser

DB_EXTS = {".db", ".sqlite", ".sqlite3", ".mdb", ".accdb", ".dbf"}
IWORK_ODF_EXTS = {".odt", ".ods", ".odp", ".pages", ".numbers", ".key", ".wpd", ".djvu", ".mobi", ".azw", ".azw3"}
ADV_IMG_EXTS = {".avif", ".psd", ".xcf", ".eps", ".ai", ".cdr"}
MODEL3D_EXTS = {".obj", ".stl", ".gltf", ".glb", ".fbx", ".blend", ".dwg", ".dxf"}
FONT_EXTS = {".ttf", ".otf", ".woff", ".woff2", ".eot"}
PKG_EXTS = {".7z", ".rar", ".cab", ".deb", ".rpm", ".apk", ".ipa", ".jar", ".app"}
BIN_EXTS = {".exe", ".dll", ".sys", ".msi", ".so", ".wasm", ".reg", ".dmg"}
DISK_EXTS = {".iso", ".img", ".bin", ".cue", ".vmdk", ".vhd", ".vhdx", ".vdi", ".qcow2"}

ALL_PRO_EXTS = DB_EXTS | IWORK_ODF_EXTS | ADV_IMG_EXTS | MODEL3D_EXTS | FONT_EXTS | PKG_EXTS | BIN_EXTS | DISK_EXTS

def extract_db_tables(src_path, src_ext):
    tables = {}
    if src_ext in (".db", ".sqlite", ".sqlite3"):
        conn = sqlite3.connect(src_path)
        cur = conn.cursor()
        for (tname,) in cur.execute("SELECT name FROM sqlite_master WHERE type='table'"):
            rows = cur.execute(f"SELECT * FROM [{tname}] LIMIT 500").fetchall()
            cols = [d[0] for d in cur.description]
            tables[tname] = [dict(zip(cols, [str(v) for v in r])) for r in rows]
        conn.close()
    elif src_ext in (".mdb", ".accdb"):
        db = AccessParser(src_path)
        for tname in db.catalog.keys():
            try:
                parsed = db.parse_table(tname)
                keys = list(parsed.keys())
                n = len(parsed[keys[0]]) if keys else 0
                tables[tname] = [{k: str(parsed[k][i]) for k in keys} for i in range(min(n, 500))]
            except Exception: pass
    elif src_ext == ".dbf":
        recs = [dict(r) for r in dbfread.DBF(src_path, ignore_missing_memofile=True)]
        tables["dbf_records"] = [{k: str(v) for k, v in r.items()} for r in recs[:500]]
    return tables or {"info": [{"status": "No readable tables found"}]}

def parse_doc_package(src_path, src_ext):
    if src_ext in (".odt", ".ods", ".odp"):
        with zipfile.ZipFile(src_path, "r") as zf:
            xml_data = zf.read("content.xml").decode("utf-8", errors="ignore")
            return BeautifulSoup(xml_data, "xml").get_text(separator="\n")
    if src_ext in (".pages", ".numbers", ".key"):
        out = []
        if zipfile.is_zipfile(src_path):
            with zipfile.ZipFile(src_path, "r") as zf:
                for n in zf.namelist():
                    if n.endswith((".xml", ".txt")):
                        out.append(BeautifulSoup(zf.read(n).decode("utf-8", errors="ignore"), "xml").get_text(" "))
        raw = open(src_path, "rb").read()
        strings = re.findall(b"[ -~]{6,}", raw)
        return ("\n".join(out) + "\n" + "\n".join(s.decode("ascii") for s in strings[:300])).strip()
    if src_ext in (".mobi", ".azw", ".azw3"):
        tempdir, filepath = mobi.extract(src_path)
        if os.path.exists(filepath):
            return BeautifulSoup(open(filepath, encoding="utf-8", errors="ignore").read(), "html.parser").get_text("\n")
    raw = open(src_path, "rb").read()
    return "\n".join(s.decode("ascii") for s in re.findall(b"[ -~]{5,}", raw)[:400])

def inspect_binary_or_disk(src_path, src_ext):
    raw = open(src_path, "rb").read()
    report = {"file": os.path.basename(src_path), "extension": src_ext, "size_bytes": len(raw)}
    if src_ext in (".exe", ".dll", ".sys"):
        try:
            pe = pefile.PE(data=raw)
            report["machine"] = hex(pe.FILE_HEADER.Machine)
            report["sections"] = [{"name": s.Name.decode(errors="ignore").strip("\x00"), "entropy": round(s.get_entropy(), 3)} for s in pe.sections]
            imports = []
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT[:15]:
                    imports.append(entry.dll.decode(errors="ignore"))
            report["imported_dlls"] = imports
        except Exception as e: report["pe_note"] = str(e)
    elif src_ext == ".wasm":
        report["wasm_magic_valid"] = raw.startswith(b"\x00asm")
        report["wasm_version"] = int.from_bytes(raw[4:8], "little") if len(raw) >= 8 else 0
    elif src_ext in DISK_EXTS:
        sigs = []
        if b"CD001" in raw[:65536]: sigs.append("ISO-9660 Optical Filesystem")
        if raw.startswith(b"KDMV"): sigs.append("VMware VMDK Disk Descriptor")
        if raw.startswith(b"conectix"): sigs.append("Microsoft VHD Virtual Disk")
        if raw.startswith(b"vhdxfile"): sigs.append("Microsoft VHDX Virtual Disk")
        if raw.startswith(b"QFI\xfb"): sigs.append("QEMU QCOW2 Virtual Disk")
        if b"<<< Oracle VM VirtualBox Disk Image >>>" in raw[:256]: sigs.append("VirtualBox VDI Disk")
        report["detected_signatures"] = sigs or ["Raw Partition / Binary Sector Image"]
    strings = [s.decode("ascii") for s in re.findall(b"[ -~]{6,}", raw[:200000])[:120]]
    report["extracted_strings_sample"] = strings
    return report

def convert_pro_format(src_path, filename, raw_bytes, src_ext, target_ext, img_exts, text_to_pdf_fn, text_to_docx_fn):
    if src_ext in DB_EXTS:
        tables = extract_db_tables(src_path, src_ext)
        first_rows = next(iter(tables.values()))
        if target_ext == ".xlsx":
            wb = openpyxl.Workbook(); wb.remove(wb.active)
            for tname, rows in tables.items():
                ws = wb.create_sheet(title=tname[:30] or "Sheet")
                if rows:
                    keys = list(rows[0].keys()); ws.append(keys)
                    for r in rows: ws.append([r.get(k, "") for k in keys])
            buf = io.BytesIO(); wb.save(buf); return buf.getvalue()
        if target_ext == ".csv":
            buf = io.StringIO()
            keys = list(first_rows[0].keys()) if first_rows else ["empty"]
            w = csv.DictWriter(buf, fieldnames=keys); w.writeheader()
            for r in first_rows: w.writerow(r)
            return buf.getvalue().encode("utf-8")
        if target_ext == ".sql":
            stmts = []
            for tname, rows in tables.items():
                for r in rows:
                    cols = ", ".join(r.keys())
                    vals = ", ".join("'" + str(v).replace("'", "''") + "'" for v in r.values())
                    stmts.append(f"INSERT INTO {tname} ({cols}) VALUES ({vals});")
            return "\n".join(stmts).encode("utf-8")
        txt = json.dumps(tables, indent=2)
        if target_ext == ".pdf": return text_to_pdf_fn(txt)
        if target_ext == ".docx": return text_to_docx_fn(txt)
        return txt.encode("utf-8")

    if src_ext in IWORK_ODF_EXTS:
        txt = parse_doc_package(src_path, src_ext)
        if target_ext == ".pdf": return text_to_pdf_fn(txt)
        if target_ext == ".docx": return text_to_docx_fn(txt)
        if target_ext == ".html": return f"<html><body><pre>{txt}</pre></body></html>".encode("utf-8")
        return txt.encode("utf-8")

    if src_ext in ADV_IMG_EXTS:
        if src_ext == ".psd":
            im = PSDImage.open(src_path).composite()
        elif src_ext == ".avif":
            im = Image.open(io.BytesIO(raw_bytes))
        else:
            im = Image.new("RGB", (1024, 768), "white")
            ImageDraw.Draw(im).text((40, 40), f"Vector/Design Asset: {filename}\n" + "\n".join(s.decode("ascii") for s in re.findall(b"[ -~]{5,}", raw_bytes)[:45]), fill="black")
        if target_ext == ".pdf":
            buf = io.BytesIO(); im.convert("RGB").save(buf, format="PDF"); return buf.getvalue()
        tgt = target_ext if target_ext in img_exts else ".png"
        if tgt in (".jpg", ".jpeg", ".bmp"): im = im.convert("RGB")
        buf = io.BytesIO()
        im.save(buf, format=("JPEG" if tgt in (".jpg", ".jpeg") else tgt.lstrip(".").upper()))
        return buf.getvalue()

    if src_ext in MODEL3D_EXTS:
        if src_ext in {".obj", ".stl", ".gltf", ".glb"} and target_ext in {".obj", ".stl", ".gltf", ".glb"}:
            mesh = trimesh.load(src_path, force="mesh")
            return mesh.export(file_type=target_ext.lstrip("."))
        if src_ext == ".dxf":
            doc = ezdxf.readfile(src_path)
            info = {"layers": [l.dxf.name for l in doc.layers], "entity_count": len(doc.modelspace())}
            txt = json.dumps(info, indent=2)
            return text_to_pdf_fn(txt) if target_ext == ".pdf" else txt.encode("utf-8")
        txt = json.dumps(inspect_binary_or_disk(src_path, src_ext), indent=2)
        return text_to_pdf_fn(txt) if target_ext == ".pdf" else txt.encode("utf-8")

    if src_ext in FONT_EXTS:
        if src_ext in {".ttf", ".otf", ".woff", ".woff2"} and target_ext in {".ttf", ".otf", ".woff", ".woff2"}:
            font = TTFont(src_path)
            font.flavor = None if target_ext in (".ttf", ".otf") else target_ext.lstrip(".")
            buf = io.BytesIO(); font.save(buf); return buf.getvalue()
        txt = json.dumps(inspect_binary_or_disk(src_path, src_ext), indent=2)
        return text_to_pdf_fn(txt) if target_ext == ".pdf" else txt.encode("utf-8")

    if src_ext in PKG_EXTS:
        with tempfile.TemporaryDirectory() as tmp:
            ext_d = os.path.join(tmp, "pkg"); os.makedirs(ext_d, exist_ok=True)
            if src_ext == ".7z":
                with py7zr.SevenZipFile(src_path, mode="r") as z: z.extractall(path=ext_d)
            elif zipfile.is_zipfile(src_path):
                with zipfile.ZipFile(src_path, "r") as z: z.extractall(ext_d)
            else:
                open(os.path.join(ext_d, "strings_dump.txt"), "w", encoding="utf-8").write("\n".join(s.decode("ascii") for s in re.findall(b"[ -~]{6,}", raw_bytes)[:500]))
            out_buf = io.BytesIO()
            with zipfile.ZipFile(out_buf, "w", zipfile.ZIP_DEFLATED) as zf:
                for r, _, fs in os.walk(ext_d):
                    for f in fs:
                        fp = os.path.join(r, f); zf.write(fp, os.path.relpath(fp, ext_d))
            return out_buf.getvalue()

    if src_ext == ".iso" and target_ext == ".zip":
        iso = pycdlib.PyCdlib(); iso.open(src_path)
        out_buf = io.BytesIO()
        with zipfile.ZipFile(out_buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for dirname, dirlist, filelist in iso.walk(iso_path="/"):
                for fn in filelist:
                    iso_fp = (dirname.rstrip("/") + "/" + fn).replace("//", "/")
                    fb = io.BytesIO(); iso.get_file_from_iso_fp(fb, iso_path=iso_fp)
                    zf.writestr(iso_fp.lstrip("/"), fb.getvalue())
        iso.close()
        return out_buf.getvalue()

    info_json = json.dumps(inspect_binary_or_disk(src_path, src_ext), indent=2)
    if target_ext == ".pdf": return text_to_pdf_fn(info_json)
    if target_ext == ".docx": return text_to_docx_fn(info_json)
    return info_json.encode("utf-8")

