"""SQLite storage for CYBERNEX. All queries are parameterized."""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime
from typing import Any, Dict, List, Optional


from core.paths import data_dir

DEFAULT_DB = os.path.join(data_dir(), "cybernex.db")


def get_conn(db_path: str = DEFAULT_DB) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path: str = DEFAULT_DB) -> None:
    conn = get_conn(db_path)
    try:
        cur = conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                command TEXT,
                error TEXT,
                host_count INTEGER DEFAULT 0,
                open_port_count INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                ip TEXT NOT NULL,
                hostname TEXT,
                state TEXT,
                os_name TEXT,
                os_accuracy TEXT,
                FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS ports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_id INTEGER NOT NULL,
                scan_id INTEGER NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT,
                state TEXT,
                service TEXT,
                product TEXT,
                version TEXT,
                extrainfo TEXT,
                FOREIGN KEY(host_id) REFERENCES hosts(id) ON DELETE CASCADE,
                FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS risk_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                host_ip TEXT,
                port INTEGER,
                protocol TEXT,
                service TEXT,
                version TEXT,
                risk_level TEXT,
                reason TEXT,
                recommendation TEXT,
                FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS benchmarks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                algorithm TEXT NOT NULL,
                size_label TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                encrypt_ms REAL,
                decrypt_ms REAL,
                encrypted_size INTEGER,
                throughput_enc_mbps REAL,
                throughput_dec_mbps REAL
            );

            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                report_type TEXT NOT NULL,
                file_path TEXT NOT NULL,
                scan_id INTEGER,
                notes TEXT
            );
            """
        )
        conn.commit()
    finally:
        conn.close()


def save_scan(scan: Dict[str, Any], db_path: str = DEFAULT_DB) -> int:
    conn = get_conn(db_path)
    try:
        cur = conn.cursor()
        hosts = scan.get("hosts", [])
        open_ports = sum(len(h.get("ports", [])) for h in hosts)
        cur.execute(
            """INSERT INTO scans (target, scan_type, started_at, finished_at, command, error, host_count, open_port_count)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (scan.get("target"), scan.get("scan_type"), scan.get("started_at"), scan.get("finished_at"),
             scan.get("command"), scan.get("error"), len(hosts), open_ports),
        )
        scan_id = int(cur.lastrowid)
        for h in hosts:
            cur.execute(
                """INSERT INTO hosts (scan_id, ip, hostname, state, os_name, os_accuracy)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (scan_id, h.get("ip"), h.get("hostname"), h.get("state"), h.get("os_name"), h.get("os_accuracy")),
            )
            host_id = int(cur.lastrowid)
            for p in h.get("ports", []):
                cur.execute(
                    """INSERT INTO ports (host_id, scan_id, port, protocol, state, service, product, version, extrainfo)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (host_id, scan_id, p.get("port"), p.get("protocol"), p.get("state"),
                     p.get("service"), p.get("product"), p.get("version"), p.get("extrainfo")),
                )
        conn.commit()
        return scan_id
    finally:
        conn.close()


def save_risk_findings(scan_id: int, findings: List[Dict[str, Any]], db_path: str = DEFAULT_DB) -> None:
    conn = get_conn(db_path)
    try:
        cur = conn.cursor()
        cur.execute("DELETE FROM risk_findings WHERE scan_id = ?", (scan_id,))
        for f in findings:
            cur.execute(
                """INSERT INTO risk_findings (scan_id, host_ip, port, protocol, service, version, risk_level, reason, recommendation)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (scan_id, f.get("host_ip"), f.get("port"), f.get("protocol"), f.get("service"),
                 f.get("version"), f.get("risk_level"), f.get("reason"), f.get("recommendation")),
            )
        conn.commit()
    finally:
        conn.close()


def save_benchmark_results(results: List[Dict[str, Any]], db_path: str = DEFAULT_DB) -> None:
    conn = get_conn(db_path)
    try:
        cur = conn.cursor()
        now = datetime.now().isoformat(timespec="seconds")
        for r in results:
            cur.execute(
                """INSERT INTO benchmarks (created_at, algorithm, size_label, size_bytes, encrypt_ms, decrypt_ms, encrypted_size, throughput_enc_mbps, throughput_dec_mbps)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (now, r.get("algorithm"), r.get("size_label"), r.get("size_bytes"), r.get("encrypt_ms"),
                 r.get("decrypt_ms"), r.get("encrypted_size"), r.get("throughput_enc_mbps"), r.get("throughput_dec_mbps")),
            )
        conn.commit()
    finally:
        conn.close()


def save_report(report_type: str, file_path: str, scan_id: Optional[int] = None, notes: str = "", db_path: str = DEFAULT_DB) -> int:
    conn = get_conn(db_path)
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO reports (created_at, report_type, file_path, scan_id, notes) VALUES (?, ?, ?, ?, ?)",
            (datetime.now().isoformat(timespec="seconds"), report_type, file_path, scan_id, notes),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def list_scans(limit: int = 50, db_path: str = DEFAULT_DB) -> List[Dict[str, Any]]:
    conn = get_conn(db_path)
    try:
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_scan(scan_id: int, db_path: str = DEFAULT_DB) -> Optional[Dict[str, Any]]:
    conn = get_conn(db_path)
    try:
        scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not scan:
            return None
        scan_d = dict(scan)
        hosts = conn.execute("SELECT * FROM hosts WHERE scan_id = ? ORDER BY id", (scan_id,)).fetchall()
        scan_d["hosts"] = []
        for h in hosts:
            hd = dict(h)
            ports = conn.execute("SELECT * FROM ports WHERE host_id = ? ORDER BY port", (hd["id"],)).fetchall()
            hd["ports"] = [dict(p) for p in ports]
            # add version_display for compatibility
            for p in hd["ports"]:
                parts = [x for x in (p.get("product"), p.get("version"), p.get("extrainfo")) if x]
                p["version_display"] = " ".join(parts).strip()
            scan_d["hosts"].append(hd)
        return scan_d
    finally:
        conn.close()


def get_findings_for_scan(scan_id: int, db_path: str = DEFAULT_DB) -> List[Dict[str, Any]]:
    conn = get_conn(db_path)
    try:
        rows = conn.execute("SELECT * FROM risk_findings WHERE scan_id = ? ORDER BY id", (scan_id,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def list_benchmarks(limit: int = 100, db_path: str = DEFAULT_DB) -> List[Dict[str, Any]]:
    conn = get_conn(db_path)
    try:
        rows = conn.execute("SELECT * FROM benchmarks ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def list_reports(limit: int = 50, db_path: str = DEFAULT_DB) -> List[Dict[str, Any]]:
    conn = get_conn(db_path)
    try:
        rows = conn.execute("SELECT * FROM reports ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def delete_scan(scan_id: int, db_path: str = DEFAULT_DB) -> None:
    conn = get_conn(db_path)
    try:
        conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        conn.commit()
    finally:
        conn.close()


def get_stats(db_path: str = DEFAULT_DB) -> Dict[str, Any]:
    conn = get_conn(db_path)
    try:
        def one(q, args=()):
            r = conn.execute(q, args).fetchone()
            return r[0] if r else 0
        stats = {
            "total_scans": one("SELECT COUNT(*) FROM scans"),
            "total_hosts": one("SELECT COUNT(*) FROM hosts"),
            "total_open_ports": one("SELECT COUNT(*) FROM ports"),
            "total_findings": one("SELECT COUNT(*) FROM risk_findings"),
            "critical_findings": one("SELECT COUNT(*) FROM risk_findings WHERE risk_level='CRITICAL'"),
            "high_findings": one("SELECT COUNT(*) FROM risk_findings WHERE risk_level='HIGH'"),
            "total_benchmarks": one("SELECT COUNT(*) FROM benchmarks"),
            "total_reports": one("SELECT COUNT(*) FROM reports"),
            "last_scan": None,
        }
        row = conn.execute("SELECT target, started_at, scan_type FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        if row:
            stats["last_scan"] = dict(row)
        return stats
    finally:
        conn.close()
