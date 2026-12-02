import os, sqlite3, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from storage_db import get_conn, init_db
from doc_converter import compute_multi_hashes, shannon_entropy, detect_magic_spoof, harvest_entities
from forensic_engine import extract_iocs, map_mitre, build_stix_bundle
from pro_tools import redact_pii, compare_texts, generate_citations_and_sigma
from universal_converter import convert_any_file
from pro_formats import extract_db_tables

def test_01_sqlite_wal_mode():
    init_db(); conn = get_conn(); mode = conn.execute("PRAGMA journal_mode;").fetchone()[0].lower(); conn.close()
    assert mode == "wal"

def test_02_multi_hash_ledger():
    h = compute_multi_hashes(b"TopicScoutForensicTest")
    assert len(h["md5"]) == 32 and len(h["sha1"]) == 40 and len(h["sha256"]) == 64 and len(h["sha512"]) == 128

def test_03_shannon_entropy_bounds():
    assert shannon_entropy(b"AAAAAAAAAAAAAAAA") == 0.0 and shannon_entropy(os.urandom(4096)) > 7.5

def test_04_magic_byte_spoof_detection():
    res = detect_magic_spoof("invoice.pdf", b"MZ\x90\x00\x03\x00\x00\x00")
    assert res["spoofed"] is True and "Executable" in res["detected_type"]

def test_05_valid_pdf_magic():
    assert detect_magic_spoof("report.pdf", b"%PDF-1.7\n")["spoofed"] is False

def test_06_ioc_extraction_and_defanging():
    iocs = extract_iocs("Exploit CVE-2026-9999 from 45.33.32.156")
    assert "CVE-2026-9999" in iocs["cves"] and "45[.]33[.]32[.]156" in iocs["ips"]

def test_07_mitre_mapping():
    assert any("T1190" in t for t in map_mitre("Unauthenticated zero-day RCE in public VPN firewall"))

def test_08_stix21_bundle():
    b = build_stix_bundle([{"title": "Test", "summary": "S", "iocs": {"cves": ["CVE-2026-1111"]}, "mitre": ["T1190"]}])
    assert b["type"] == "bundle" and len(b["objects"]) == 1

def test_09_pii_redactor():
    res = redact_pii("Contact john@example.com or 555-123-4567 from 8.8.8.8")
    assert res["total_redacted"] == 3 and "[REDACTED_EMAIL]" in res["redacted_text"]

def test_10_document_diff():
    d = compare_texts("line1\nline2", "line1\nline3")
    assert d["added_lines"] == 1 and d["removed_lines"] == 1

def test_11_citations_and_sigma():
    out = generate_citations_and_sigma({"title": "CVE-2026-1234", "source": "CISA", "url": "https://cisa.gov", "iocs": {"cves": ["CVE-2026-1234"]}})
    assert "@misc{" in out["bibtex"] and "detection:" in out["sigma"] and "rule TopicScout_" in out["yara"]

def test_12_csv_to_json_conversion():
    res = convert_any_file("sample.csv", b"name,role\nAlice,Analyst\n", ".json")
    assert res["size_bytes"] > 10 and len(res["sha256"]) == 64

def test_13_json_to_yaml_conversion():
    assert convert_any_file("cfg.json", b'{"env":"prod","port":8080}', ".yaml")["output_filename"].endswith(".yaml")

def test_14_sqlite_db_extraction(tmp_path):
    dbp = tmp_path / "test.sqlite"
    c = sqlite3.connect(str(dbp)); c.execute("CREATE TABLE users (id INT, name TEXT)"); c.execute("INSERT INTO users VALUES (1, 'Bob')"); c.commit(); c.close()
    assert extract_db_tables(str(dbp), ".sqlite")["users"][0]["name"] == "Bob"

def test_15_entity_harvester():
    ent = harvest_entities("See https://cisa.gov and C:\\Users\\admin\\secret.docx")
    assert "https://cisa.gov" in ent["urls"] and len(ent["local_paths"]) == 1

import pytest, zipfile
from storage_db import search_fts, get_system_health
from universal_converter import validate_member_path, convert_archive
from dashboard_server import is_valid_local_origin, cleanup_old_conversions

def test_16_sqlite_fts5_search():
    health = get_system_health()
    assert health["status"] == "HEALTHY" and health["sqlite_wal_mode"].lower() == "wal"
    res = search_fts("firewall")
    assert isinstance(res, list)

def test_17_csrf_origin_guard():
    assert is_valid_local_origin({"Origin": "http://127.0.0.1:8080", "Host": "127.0.0.1:8080"}) is True
    assert is_valid_local_origin({"Origin": "https://evil-attacker.com", "Host": "127.0.0.1:8080"}) is False

def test_18_zip_slip_traversal_blocked(tmp_path):
    with pytest.raises(ValueError):
        validate_member_path(str(tmp_path), "../../Windows/System32/evil.dll")

def test_19_safe_archive_repack(tmp_path):
    zpath = tmp_path / "clean.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("readme.txt", "verified safe payload")
    out = convert_archive(str(zpath), ".zip", ".tar.gz")
    assert len(out) > 20

def test_20_ttl_cleanup_runs():
    assert cleanup_old_conversions(max_age_sec=86400) >= 0
