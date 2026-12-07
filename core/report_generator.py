"""Report generator: PDF (ReportLab) and CSV/JSON export."""
from __future__ import annotations

import csv
import json
import os
from datetime import datetime
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image as RLImage


def _ensure_dir(path: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)


def export_scan_json(scan: Dict[str, Any], findings: List[Dict[str, Any]], out_path: str) -> str:
    _ensure_dir(out_path)
    payload = {"scan": scan, "risk_findings": findings, "exported_at": datetime.now().isoformat(timespec="seconds")}
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    return out_path


def export_scan_csv(scan: Dict[str, Any], findings: List[Dict[str, Any]], out_path: str) -> str:
    _ensure_dir(out_path)
    rows = list(findings)
    if not rows:
        for h in scan.get("hosts", []):
            for p in h.get("ports", []):
                rows.append({
                    "host_ip": h.get("ip"), "port": p.get("port"), "protocol": p.get("protocol"),
                    "service": p.get("service"), "version": p.get("version_display") or p.get("version"),
                    "risk_level": "", "reason": "", "recommendation": "",
                })
    fieldnames = ["host_ip", "port", "protocol", "service", "version", "risk_level", "reason", "recommendation"]
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in fieldnames})
    return out_path


def _styles():
    styles = getSampleStyleSheet()
    if "Small" not in styles:
        styles.add(ParagraphStyle(name="Small", parent=styles["Normal"], fontSize=8, leading=10, textColor=colors.HexColor("#333333")))
    if "Cell" not in styles:
        styles.add(ParagraphStyle(name="Cell", parent=styles["Normal"], fontSize=7.5, leading=9))
    if "CellHdr" not in styles:
        styles.add(ParagraphStyle(name="CellHdr", parent=styles["Normal"], fontSize=8, leading=10, textColor=colors.white, fontName="Helvetica-Bold"))
    if "Section" not in styles:
        styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"], fontSize=12, leading=14, spaceBefore=6, spaceAfter=4, textColor=colors.HexColor("#0b3d5c")))
    return styles


def _table(data: List[List[Any]], col_widths=None, header=True):
    styles = _styles()
    rows = []
    for i, row in enumerate(data):
        styled = []
        for cell in row:
            txt = "" if cell is None else str(cell)
            txt = txt.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            styled.append(Paragraph(txt, styles["CellHdr"] if header and i == 0 else styles["Cell"]))
        rows.append(styled)
    t = Table(rows, colWidths=col_widths, repeatRows=1 if header else 0)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#123a5c")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f2f6fa")]),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#999999")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 3),
    ]))
    return t


def generate_pdf_report(
    out_path: str,
    scan: Optional[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    benchmark_results: List[Dict[str, Any]],
    comparison: Dict[str, Any],
    chart_path: Optional[str] = None,
    lang: str = "en",
) -> str:
    _ensure_dir(out_path)
    styles = _styles()
    doc = SimpleDocTemplate(out_path, pagesize=A4, leftMargin=1.5*cm, rightMargin=1.5*cm, topMargin=1.5*cm, bottomMargin=1.5*cm)
    story = []

    def _watermark(canvas, doc_):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#888888"))
        canvas.drawString(1.5*cm, 0.8*cm, "CYBERNEX - Educational/Lab Use Only")
        canvas.restoreState()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    ar=(lang=="ar")
    title="CYBERNEX - تقرير أمني" if ar else "CYBERNEX - Security Report"
    story.append(Paragraph(title, styles["Title"]))
    story.append(Paragraph(f"Generated: {now}", styles["Small"]))
    story.append(Paragraph("Project: CYBERNEX (Network Security + Encryption Demo). Educational/lab use only.", styles["Small"]))
    story.append(Spacer(1, 0.3*cm))

    story.append(Paragraph("1. Network Scan", styles["Section"]))
    if not scan:
        story.append(Paragraph("No scan data selected.", styles["Normal"]))
    else:
        meta = [
            ["Target", scan.get("target", "")],
            ["Scan type", scan.get("scan_type", "")],
            ["Started", scan.get("started_at", "")],
            ["Finished", scan.get("finished_at", "")],
            ["Command", scan.get("command", "")],
            ["Error/Warning", scan.get("error") or "None"],
        ]
        story.append(_table([["Field", "Value"]] + meta, col_widths=[4*cm, 13*cm]))
        story.append(Spacer(1, 0.2*cm))
        hosts = scan.get("hosts", [])
        if not hosts:
            story.append(Paragraph("No hosts discovered (or host was down).", styles["Normal"]))
        for h in hosts:
            story.append(Paragraph(
                f"Host: {h.get('ip','')} {h.get('hostname','')}".strip() +
                f" | State: {h.get('state','')} | OS: {h.get('os_name','') or 'unknown'} ({h.get('os_accuracy','')}%)",
                styles["Normal"]))
            ports = h.get("ports", [])
            if ports:
                pdata = [["Port", "Proto", "State", "Service", "Version"]]
                for p in ports:
                    pdata.append([p.get("port"), p.get("protocol"), p.get("state"), p.get("service"),
                                  p.get("version_display") or p.get("version") or ""])
                story.append(_table(pdata, col_widths=[1.3*cm, 1.2*cm, 1.3*cm, 3*cm, 10.2*cm]))
            else:
                story.append(Paragraph("No open ports found (in scanned range).", styles["Small"]))
            story.append(Spacer(1, 0.15*cm))

    story.append(Paragraph("2. Security Risk Analysis (Rule-Based)", styles["Section"]))
    story.append(Paragraph(
        "Note: Findings are POTENTIAL risks based on observed open ports/services. "
        "An open port does not automatically mean a confirmed vulnerability.", styles["Small"]))
    if findings:
        rdata = [["Host", "Port", "Service", "Version", "Risk", "Reason", "Recommendation"]]
        for f in findings:
            rdata.append([f.get("host_ip"), f.get("port"), f.get("service"), f.get("version"),
                          f.get("risk_level"), f.get("reason"), f.get("recommendation")])
        story.append(_table(rdata, col_widths=[2.0*cm, 1.0*cm, 1.6*cm, 2.0*cm, 1.2*cm, 4.6*cm, 4.6*cm]))
    else:
        story.append(Paragraph("No risk findings (no open ports observed or no scan selected).", styles["Normal"]))

    story.append(Paragraph("3. DES vs AES Performance Comparison", styles["Section"]))
    if comparison:
        aes = comparison.get("aes", {})
        des = comparison.get("des", {})
        story.append(Paragraph(f"<b>AES:</b> {aes.get('name','')} | Key: {aes.get('key_bits','')} bits | Block: {aes.get('block_size','')} | Status: {aes.get('status','')}", styles["Normal"]))
        story.append(Paragraph(f"<b>DES:</b> {des.get('name','')} | Key: {des.get('key_bits','')} bits (effective) | Block: {des.get('block_size','')} | Status: {des.get('status','')}", styles["Normal"]))
        story.append(Paragraph(f"<i>Fairness note:</i> {comparison.get('fairness_note','')}", styles["Small"]))
    if benchmark_results:
        bdata = [["Algo", "Size", "Enc (ms)", "Dec (ms)", "Enc size (B)", "Enc MB/s", "Dec MB/s"]]
        for r in benchmark_results:
            bdata.append([r.get("algorithm"), r.get("size_label"), r.get("encrypt_ms"), r.get("decrypt_ms"),
                          r.get("encrypted_size"), r.get("throughput_enc_mbps"), r.get("throughput_dec_mbps")])
        story.append(Spacer(1, 0.1*cm))
        story.append(_table(bdata, col_widths=[1.2*cm, 1.5*cm, 2.0*cm, 2.0*cm, 2.2*cm, 2.0*cm, 2.0*cm]))
        if chart_path and os.path.exists(chart_path):
            story.append(Spacer(1, 0.2*cm))
            story.append(Paragraph("Benchmark chart:", styles["Small"]))
            story.append(RLImage(chart_path, width=17*cm, height=7*cm))
    else:
        story.append(Paragraph("No benchmark results recorded.", styles["Normal"]))

    story.append(Paragraph("4. Conclusion", styles["Section"]))
    conclusion = (
        "AES-256-GCM is the recommended modern choice: large key space (256-bit) and built-in integrity/authentication. "
        "DES uses a 56-bit effective key and is obsolete for real protection; it is shown here only to demonstrate why "
        "modern cryptography replaced it. Network scan findings above are observed exposures/potential risks and should be "
        "validated and remediated according to the recommendations."
    )
    story.append(Paragraph(conclusion, styles["Normal"]))
    doc.build(story, onFirstPage=_watermark, onLaterPages=_watermark)
    return out_path
