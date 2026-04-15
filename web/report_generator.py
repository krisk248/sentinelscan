import io
import json
import logging
import os
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch, mm
from reportlab.lib.utils import ImageReader
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    Image,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

import database as db

logger = logging.getLogger(__name__)

# ── Color Palette ──────────────────────────────────────────────────
DARK_BLUE = colors.HexColor("#1a237e")
MEDIUM_BLUE = colors.HexColor("#283593")
LIGHT_BLUE = colors.HexColor("#e8eaf6")
ACCENT_BLUE = colors.HexColor("#3f51b5")
RED = colors.HexColor("#c62828")
ORANGE = colors.HexColor("#e65100")
BLUE_MED = colors.HexColor("#1565c0")
GREEN = colors.HexColor("#2e7d32")
GREY_BG = colors.HexColor("#f5f5f5")
GREY_LIGHT = colors.HexColor("#eeeeee")
GREY_BORDER = colors.HexColor("#cccccc")
WHITE = colors.white
BLACK = colors.black

# Severity color mapping
RISK_COLORS = {
    "Critical": colors.HexColor("#b71c1c"),
    "High": RED,
    "Medium": ORANGE,
    "Low": colors.HexColor("#f9a825"),
    "Informational": BLUE_MED,
}

RISK_TEXT_COLORS = {
    "Critical": WHITE,
    "High": WHITE,
    "Medium": WHITE,
    "Low": BLACK,
    "Informational": WHITE,
}

# Grade thresholds
GRADE_COLORS = {
    "A+": GREEN,
    "A": GREEN,
    "B+": colors.HexColor("#558b2f"),
    "B": colors.HexColor("#9e9d24"),
    "C": ORANGE,
    "D": colors.HexColor("#d84315"),
    "F": RED,
}

LOGOS_DIR = "/app/logos"
REPORTS_DIR = "/app/reports"


# ── Risk Score Calculation ─────────────────────────────────────────

def _calc_risk_score(risk_level, confidence):
    """Calculate risk score (0-10) from ZAP risk level and confidence."""
    risk_base = {"High": 8, "Medium": 5, "Low": 3, "Informational": 1}
    conf_mod = {"High": 1.0, "Medium": 0.8, "Low": 0.6, "False Positive": 0.0}

    base = risk_base.get(risk_level, 1)
    modifier = conf_mod.get(confidence, 0.8)
    score = round(base * modifier + (modifier * 2), 1)
    return min(10.0, max(0.0, score))


def _calc_security_grade(high, medium, low, info):
    """Calculate security grade from vulnerability counts."""
    if high == 0 and medium == 0 and low == 0:
        return "A+"
    if high == 0 and medium == 0 and low <= 3:
        return "A"
    if high == 0 and medium <= 1:
        return "B+"
    if high == 0 and medium <= 3:
        return "B"
    if high == 0:
        return "C"
    if high <= 2:
        return "D"
    return "F"


def _calc_cvss_from_risk(risk_level, confidence):
    """Approximate CVSS score from ZAP risk level."""
    cvss_map = {
        ("High", "High"): 8.5,
        ("High", "Medium"): 7.5,
        ("High", "Low"): 6.5,
        ("Medium", "High"): 5.5,
        ("Medium", "Medium"): 4.5,
        ("Medium", "Low"): 3.5,
        ("Low", "High"): 3.0,
        ("Low", "Medium"): 2.5,
        ("Low", "Low"): 2.0,
        ("Informational", "High"): 0.0,
        ("Informational", "Medium"): 0.0,
        ("Informational", "Low"): 0.0,
    }
    return cvss_map.get((risk_level, confidence), 0.0)


# ── Logo & Styles ──────────────────────────────────────────────────

def _get_logo_path():
    for ext in ("png", "jpg", "jpeg"):
        path = os.path.join(LOGOS_DIR, f"logo.{ext}")
        if os.path.exists(path):
            return path
    return None


def _build_logo_image(max_width_mm=150):
    """Build logo image that fills the available width while preserving aspect ratio."""
    logo_path = _get_logo_path()
    if not logo_path:
        return None
    try:
        reader = ImageReader(logo_path)
        iw, ih = reader.getSize()
        aspect = ih / iw
        target_width = max_width_mm * mm
        target_height = target_width * aspect
        if target_height > 30 * mm:
            target_height = 30 * mm
            target_width = target_height / aspect
        img = Image(logo_path, width=target_width, height=target_height)
        img.hAlign = "CENTER"
        return img
    except Exception:
        return None


def _get_styles():
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        "CoverTitle", parent=styles["Title"],
        fontSize=24, textColor=DARK_BLUE, spaceAfter=20, alignment=TA_LEFT,
    ))
    styles.add(ParagraphStyle(
        "CoverSubtitle", parent=styles["Normal"],
        fontSize=14, textColor=MEDIUM_BLUE, spaceAfter=8, alignment=TA_LEFT,
    ))
    styles.add(ParagraphStyle(
        "SectionHeader", parent=styles["Heading1"],
        fontSize=16, textColor=DARK_BLUE, spaceBefore=20, spaceAfter=10,
        borderWidth=1, borderColor=DARK_BLUE, borderPadding=5,
    ))
    styles.add(ParagraphStyle(
        "SubSection", parent=styles["Heading2"],
        fontSize=13, textColor=MEDIUM_BLUE, spaceBefore=14, spaceAfter=8,
    ))
    styles.add(ParagraphStyle(
        "BodyText2", parent=styles["Normal"],
        fontSize=10, leading=14, alignment=TA_JUSTIFY, spaceAfter=6,
    ))
    styles.add(ParagraphStyle(
        "SmallText", parent=styles["Normal"],
        fontSize=8, textColor=colors.grey, alignment=TA_CENTER,
    ))
    styles.add(ParagraphStyle(
        "TableCell", parent=styles["Normal"],
        fontSize=8, leading=10, alignment=TA_LEFT, wordWrap="CJK",
    ))
    styles.add(ParagraphStyle(
        "TableCellBold", parent=styles["Normal"],
        fontSize=8, leading=10, alignment=TA_LEFT, wordWrap="CJK",
        fontName="Helvetica-Bold",
    ))
    styles.add(ParagraphStyle(
        "Disclaimer", parent=styles["Normal"],
        fontSize=9, leading=13, textColor=colors.HexColor("#444444"),
        alignment=TA_JUSTIFY, spaceBefore=10, spaceAfter=10,
        borderWidth=0.5, borderColor=GREY_BORDER,
        borderPadding=10, backColor=GREY_BG,
    ))
    styles.add(ParagraphStyle(
        "FindingTitle", parent=styles["Heading3"],
        fontSize=12, textColor=DARK_BLUE, spaceBefore=12, spaceAfter=6,
    ))
    styles.add(ParagraphStyle(
        "TOCEntry", parent=styles["Normal"],
        fontSize=11, leading=16, spaceAfter=4,
    ))
    styles.add(ParagraphStyle(
        "TOCSubEntry", parent=styles["Normal"],
        fontSize=10, leading=14, leftIndent=20, spaceAfter=2,
    ))
    styles.add(ParagraphStyle(
        "AppendixTitle", parent=styles["Heading1"],
        fontSize=18, textColor=ACCENT_BLUE, spaceBefore=20, spaceAfter=14,
    ))
    styles.add(ParagraphStyle(
        "AppendixBody", parent=styles["Normal"],
        fontSize=10, leading=14, alignment=TA_JUSTIFY, spaceAfter=8,
    ))
    styles.add(ParagraphStyle(
        "RiskBannerText", parent=styles["Normal"],
        fontSize=16, textColor=WHITE, alignment=TA_CENTER,
    ))
    return styles


def _header_footer(canvas, doc, settings):
    canvas.saveState()
    company = settings.get("company_name", "")
    footer_text = settings.get("report_footer", "Confidential — For Internal Use Only")

    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.grey)
    canvas.drawString(30 * mm, 12 * mm, f"{company} — {footer_text}")
    canvas.drawRightString(A4[0] - 30 * mm, 12 * mm, f"Page {doc.page}")

    canvas.setStrokeColor(GREY_BORDER)
    canvas.line(30 * mm, 15 * mm, A4[0] - 30 * mm, 15 * mm)
    canvas.restoreState()


# ── Table Builders ─────────────────────────────────────────────────

def _build_cover_elements(styles, scan, settings, report_title):
    """Build cover page with logo, title, scan info, grade, and risk rating."""
    elements = []

    logo_img = _build_logo_image(max_width_mm=150)
    if logo_img:
        elements.append(logo_img)

    elements.append(Spacer(1, 20 * mm))
    elements.append(Paragraph(report_title, styles["CoverTitle"]))
    elements.append(Spacer(1, 10 * mm))

    scan_date = _format_date_only(scan["started_at"])
    info_data = [
        ["Project:", scan["project_name"]],
        ["Target URL:", _truncate(scan["target_url"], 80)],
        ["Scan Type:", scan["scan_type"].title()],
        ["Scan Date:", scan_date],
        ["Completed:", _format_date_only(scan["completed_at"])],
        ["Duration:", _calc_duration(scan["started_at"], scan["completed_at"])],
    ]
    info_table = Table(info_data, colWidths=[40 * mm, 110 * mm])
    info_table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 11),
        ("TEXTCOLOR", (0, 0), (0, -1), DARK_BLUE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    elements.append(info_table)
    elements.append(Spacer(1, 10 * mm))

    team = settings.get("team_name", "Security Team")
    approved = settings.get("approved_by", "")
    elements.append(Paragraph(f"Prepared by: {team}", styles["CoverSubtitle"]))
    if approved:
        elements.append(Paragraph(f"Approved by: {approved}", styles["CoverSubtitle"]))

    elements.append(Spacer(1, 10 * mm))

    # Overall Risk Rating banner
    risk_label = _worst_risk(scan)
    risk_color = RISK_COLORS.get(risk_label, BLUE_MED)
    banner = Table(
        [[Paragraph(f"Overall Risk Rating: {risk_label}", styles["RiskBannerText"])]],
        colWidths=[150 * mm],
    )
    banner.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), risk_color),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("TOPPADDING", (0, 0), (-1, -1), 12),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
        ("ROUNDEDCORNERS", [5, 5, 5, 5]),
    ]))
    elements.append(banner)

    return elements


def _build_summary_table(styles, scan):
    """Build vulnerability summary with severity counts."""
    elements = []
    elements.append(Paragraph("Vulnerability Summary", styles["SectionHeader"]))

    data = [
        ["Severity", "Count"],
        ["High", str(scan["high_count"])],
        ["Medium", str(scan["medium_count"])],
        ["Low", str(scan["low_count"])],
        ["Informational", str(scan["info_count"])],
        ["Total", str(scan["total_alerts"])],
    ]
    table = Table(data, colWidths=[80 * mm, 60 * mm])

    row_colors = [GREY_BG, RED, ORANGE, colors.HexColor("#f9a825"), BLUE_MED, DARK_BLUE]
    text_colors = [BLACK, WHITE, WHITE, BLACK, WHITE, WHITE]

    style_cmds = [
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 11),
        ("ALIGN", (1, 0), (1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, GREY_BORDER),
    ]
    for i, (bg, fg) in enumerate(zip(row_colors, text_colors)):
        style_cmds.append(("BACKGROUND", (0, i), (-1, i), bg))
        style_cmds.append(("TEXTCOLOR", (0, i), (-1, i), fg))

    table.setStyle(TableStyle(style_cmds))
    elements.append(table)
    return elements


def _build_resolution_stats_table(styles, scan_id):
    """Build resolution statistics table like Astra's (Solved/Unsolved/Accepted Risk per severity)."""
    elements = []
    elements.append(Paragraph("Resolution Statistics", styles["SectionHeader"]))

    stats = db.get_resolution_stats(scan_id)

    headers = ["Severity", "Solved", "Unsolved", "Help Wanted", "Under Review", "Accepted Risk", "Grand Total"]
    data = [headers]

    severity_order = ["Critical", "High", "Medium", "Low", "Informational"]
    totals = {"Solved": 0, "Unsolved": 0, "Help Wanted": 0, "Under Review": 0, "Accepted Risk": 0, "total": 0}

    for sev in severity_order:
        if sev in stats:
            s = stats[sev]
            row = [
                sev,
                str(s.get("Solved", 0)),
                str(s.get("Unsolved", 0)),
                str(s.get("Help Wanted", 0)),
                str(s.get("Under Review", 0)),
                str(s.get("Accepted Risk", 0)),
                str(s.get("total", 0)),
            ]
            for k in totals:
                totals[k] += s.get(k, 0)
        else:
            row = [sev, "0", "0", "0", "0", "0", "0"]
        data.append(row)

    data.append([
        "Grand Total",
        str(totals["Solved"]),
        str(totals["Unsolved"]),
        str(totals["Help Wanted"]),
        str(totals["Under Review"]),
        str(totals["Accepted Risk"]),
        str(totals["total"]),
    ])

    col_widths = [26 * mm, 20 * mm, 22 * mm, 22 * mm, 26 * mm, 26 * mm, 22 * mm]
    table = Table(data, colWidths=col_widths)

    sev_colors = {
        "Critical": colors.HexColor("#ffcdd2"),
        "High": colors.HexColor("#ffcdd2"),
        "Medium": colors.HexColor("#fff9c4"),
        "Low": colors.HexColor("#c8e6c9"),
        "Informational": colors.HexColor("#e3f2fd"),
    }

    style_cmds = [
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, -1), (-1, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ALIGN", (1, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("GRID", (0, 0), (-1, -1), 0.5, GREY_BORDER),
        ("BACKGROUND", (0, 0), (-1, 0), GREY_BG),
        ("BACKGROUND", (0, -1), (-1, -1), LIGHT_BLUE),
        ("TEXTCOLOR", (0, 0), (0, -1), DARK_BLUE),
    ]

    for i, sev in enumerate(severity_order, 1):
        if sev in sev_colors:
            style_cmds.append(("BACKGROUND", (0, i), (0, i), sev_colors[sev]))

    table.setStyle(TableStyle(style_cmds))
    elements.append(table)
    return elements


def _build_scope_section(styles, scan, settings):
    """Build Scope of Assessment section with security grade."""
    elements = []
    elements.append(Paragraph("Scope of the Assessment", styles["SectionHeader"]))
    elements.append(Paragraph(
        "The assessment was performed within the predefined scope. "
        "The following assets were covered under the assessment.",
        styles["BodyText2"],
    ))

    start_grade = _calc_security_grade(
        scan["high_count"], scan["medium_count"], scan["low_count"], scan["info_count"]
    )

    scope_data = [
        ["Type", "Name", "Scope", "Security Grade"],
        [
            "Web App",
            scan["project_name"],
            Paragraph(_escape(_truncate(scan["target_url"], 60)), styles["TableCell"]),
            start_grade,
        ],
    ]
    scope_table = Table(scope_data, colWidths=[22 * mm, 35 * mm, 65 * mm, 28 * mm])
    scope_table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("BACKGROUND", (0, 0), (-1, 0), ACCENT_BLUE),
        ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
        ("ALIGN", (-1, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("GRID", (0, 0), (-1, -1), 0.5, GREY_BORDER),
        ("BACKGROUND", (0, 1), (-1, -1), WHITE),
    ]))
    elements.append(scope_table)
    return elements


def _build_assessment_details(styles, scan):
    """Build Assessment Duration and Dates section."""
    elements = []
    elements.append(Paragraph("Assessment Duration and Dates", styles["SectionHeader"]))

    detail_data = [
        ["Scan Mode", "Target Name", "Scan Type", "Started", "Completed"],
        [
            f"Automated ({scan['scan_type'].title()})",
            scan["project_name"],
            scan["scan_type"].title(),
            _format_date(scan["started_at"]),
            _format_date(scan["completed_at"]),
        ],
    ]
    detail_table = Table(detail_data, colWidths=[32 * mm, 38 * mm, 25 * mm, 35 * mm, 35 * mm])
    detail_table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("BACKGROUND", (0, 0), (-1, 0), ACCENT_BLUE),
        ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("GRID", (0, 0), (-1, -1), 0.5, GREY_BORDER),
        ("BACKGROUND", (0, 1), (-1, -1), WHITE),
    ]))
    elements.append(detail_table)
    return elements


def _build_methodology(styles, settings):
    """Build Assessment Methodology section."""
    elements = []
    elements.append(Paragraph("Assessment Methodology", styles["SectionHeader"]))

    app_name = settings.get("app_name", "SentinelScan")
    elements.append(Paragraph(
        f"An <b>automated vulnerability assessment</b> was conducted using {app_name} "
        "powered by OWASP ZAP (Zed Attack Proxy), consisting of both passive and active scanning.",
        styles["BodyText2"],
    ))
    elements.append(Paragraph(
        "The assessment follows <b>industry standards</b> such as OWASP Web Security Testing Guide "
        "(WSTG), OWASP Top 10, and OWASP Application Security Verification Standard (ASVS).",
        styles["BodyText2"],
    ))
    elements.append(Paragraph(
        "The scan includes spider/crawl for endpoint discovery, passive scanning for configuration "
        "issues and information disclosure, and active scanning for injection flaws, XSS, and other "
        "common web application vulnerabilities.",
        styles["BodyText2"],
    ))
    elements.append(Spacer(1, 5 * mm))

    elements.append(Paragraph("Types of Tests Performed", styles["SubSection"]))
    elements.append(Paragraph(
        "Automated black-box testing was performed to identify vulnerabilities, public exposure, "
        "misconfiguration errors, best practices and any other potential security loopholes which "
        "might impact security of the targets.",
        styles["BodyText2"],
    ))
    return elements


def _build_overview_table(styles, results):
    """Build vulnerability overview table like Astra's (with risk score and status)."""
    elements = []
    elements.append(Paragraph("Vulnerability Overview", styles["SectionHeader"]))

    cell_style = styles["TableCell"]
    headers = ["No.", "Target", "Title", "Severity", "Risk Score", "Status"]
    data = [headers]

    seen = {}
    for r in results:
        key = r["alert_name"]
        if key not in seen:
            seen[key] = r

    for i, (key, r) in enumerate(seen.items(), 1):
        score = _calc_risk_score(r["risk_level"], r["confidence"])
        status = _safe_get(r, "status", "Unsolved") or "Unsolved"
        target_url = _safe_get(r, "url", "N/A")
        data.append([
            str(i),
            Paragraph(_escape(_truncate(target_url, 45)), cell_style),
            Paragraph(_escape(_truncate(r["alert_name"], 50)), cell_style),
            r["risk_level"],
            str(score),
            status,
        ])

    if len(data) == 1:
        elements.append(Paragraph("No vulnerabilities found.", styles["BodyText2"]))
        return elements

    # Total usable width ~170mm for A4 with margins
    col_widths = [10 * mm, 42 * mm, 50 * mm, 24 * mm, 18 * mm, 26 * mm]
    table = Table(data, colWidths=col_widths)

    style_cmds = [
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("BACKGROUND", (0, 0), (-1, 0), ACCENT_BLUE),
        ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
        ("ALIGN", (0, 0), (0, -1), "CENTER"),
        ("ALIGN", (3, 0), (4, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("GRID", (0, 0), (-1, -1), 0.5, GREY_BORDER),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, GREY_LIGHT]),
    ]

    # Color-code severity cells
    for row_idx in range(1, len(data)):
        sev = data[row_idx][3]
        sev_color = RISK_COLORS.get(sev, BLUE_MED)
        style_cmds.append(("TEXTCOLOR", (3, row_idx), (3, row_idx), sev_color))
        style_cmds.append(("FONTNAME", (3, row_idx), (3, row_idx), "Helvetica-Bold"))

        # Color-code status
        status = data[row_idx][5]
        if status == "Solved":
            style_cmds.append(("TEXTCOLOR", (5, row_idx), (5, row_idx), GREEN))
        elif status == "Accepted Risk":
            style_cmds.append(("TEXTCOLOR", (5, row_idx), (5, row_idx), ORANGE))
        elif status == "Unsolved":
            style_cmds.append(("TEXTCOLOR", (5, row_idx), (5, row_idx), RED))

    table.setStyle(TableStyle(style_cmds))
    elements.append(table)
    return elements


def _build_finding_detail(styles, finding, index):
    """Build a detailed finding section like Astra's per-vulnerability detail."""
    elements = []

    risk_score = _calc_risk_score(finding["risk_level"], finding["confidence"])
    cvss = _calc_cvss_from_risk(finding["risk_level"], finding["confidence"])
    status = _safe_get(finding, "status", "Unsolved") or "Unsolved"

    # Finding header with number
    elements.append(Paragraph(
        f"{index}. {finding['alert_name']}",
        styles["FindingTitle"],
    ))

    # Metadata table
    meta_data = [
        ["Severity", finding["risk_level"]],
        ["Status", status],
        ["Risk Score", f"{risk_score}/10"],
    ]
    if finding["cweid"]:
        meta_data.append(["CWE", f"CWE-{finding['cweid']}"])
    if cvss > 0:
        meta_data.append(["CVSS", str(cvss)])
    if finding["confidence"]:
        meta_data.append(["Confidence", finding["confidence"]])

    meta_table = Table(meta_data, colWidths=[35 * mm, 115 * mm])

    meta_style = [
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("BOX", (0, 0), (-1, -1), 0.5, GREY_BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, GREY_BORDER),
        ("BACKGROUND", (0, 0), (0, -1), LIGHT_BLUE),
    ]

    # Color the severity value
    sev_color = RISK_COLORS.get(finding["risk_level"], BLUE_MED)
    meta_style.append(("TEXTCOLOR", (1, 0), (1, 0), sev_color))
    meta_style.append(("FONTNAME", (1, 0), (1, 0), "Helvetica-Bold"))

    # Color the status value
    if status == "Solved":
        meta_style.append(("TEXTCOLOR", (1, 1), (1, 1), GREEN))
    elif status == "Accepted Risk":
        meta_style.append(("TEXTCOLOR", (1, 1), (1, 1), ORANGE))
    elif status == "Unsolved":
        meta_style.append(("TEXTCOLOR", (1, 1), (1, 1), RED))

    meta_table.setStyle(TableStyle(meta_style))
    elements.append(meta_table)
    elements.append(Spacer(1, 3 * mm))

    # Description
    if finding["description"]:
        elements.append(Paragraph("Description", styles["SubSection"]))
        desc = _truncate(_escape(finding["description"]), 1500)
        elements.append(Paragraph(desc, styles["BodyText2"]))

    # Impact section (derived from description + risk level)
    elements.append(Paragraph("Impact", styles["SubSection"]))
    impact_text = _generate_impact_text(finding)
    elements.append(Paragraph(impact_text, styles["BodyText2"]))

    # Affected Components
    if finding["url"]:
        elements.append(Paragraph("Affected Components", styles["SubSection"]))
        elements.append(Paragraph(_escape(finding["url"]), styles["BodyText2"]))

    # Evidence
    if finding["evidence"]:
        elements.append(Paragraph("Evidence", styles["SubSection"]))
        ev = _truncate(_escape(finding["evidence"]), 500)
        elements.append(Paragraph(ev, styles["BodyText2"]))

    # Suggested Fix
    if finding["solution"]:
        elements.append(Paragraph("Suggested Fix", styles["SubSection"]))
        sol = _truncate(_escape(finding["solution"]), 1000)
        elements.append(Paragraph(sol, styles["BodyText2"]))

    # References
    if finding["reference"]:
        elements.append(Paragraph("Additional References", styles["SubSection"]))
        refs = _escape(finding["reference"]).replace("\n", "<br/>")
        elements.append(Paragraph(refs, styles["BodyText2"]))

    elements.append(Spacer(1, 10 * mm))
    return elements


def _generate_impact_text(finding):
    """Generate impact description based on vulnerability type and severity."""
    risk = finding["risk_level"]
    name_lower = (finding["alert_name"] or "").lower()

    impact_templates = {
        "csp": "Without Content-Security-Policy, the application is vulnerable to Cross-Site Scripting (XSS) attacks. Attackers could inject malicious scripts to steal user data, session tokens, or perform unauthorized actions.",
        "clickjack": "Missing anti-clickjacking headers allow attackers to embed the application in an iframe, potentially tricking users into performing unintended actions such as unauthorized transactions or account modifications.",
        "x-frame": "Missing X-Frame-Options header allows the page to be embedded in an iframe, enabling clickjacking attacks that could lead to unauthorized actions.",
        "hsts": "Without Strict-Transport-Security (HSTS), the application is susceptible to protocol downgrade attacks, allowing attackers to intercept unencrypted traffic via man-in-the-middle attacks.",
        "x-content-type": "Missing X-Content-Type-Options header allows MIME-sniffing, which could lead to the browser interpreting files as a different content type, potentially executing malicious content.",
        "cache": "Improper cache-control settings could lead to sensitive information being cached by browsers or proxies, potentially exposing user data to unauthorized parties.",
        "injection": "This vulnerability could allow attackers to inject and execute malicious code or commands, potentially leading to unauthorized data access, modification, or system compromise.",
        "xss": "Cross-Site Scripting vulnerabilities allow attackers to inject malicious scripts into web pages viewed by other users, enabling session hijacking, data theft, and defacement.",
    }

    for keyword, text in impact_templates.items():
        if keyword in name_lower:
            return text

    # Generic impact by severity
    if risk == "High":
        return "This high-severity vulnerability poses a significant risk to the application. Exploitation could lead to unauthorized access, data breach, or system compromise."
    elif risk == "Medium":
        return "This medium-severity vulnerability could be leveraged in conjunction with other issues to expose business risk. It may lead to information disclosure or partial compromise."
    elif risk == "Low":
        return "This low-severity vulnerability presents limited direct risk but may contribute to a broader attack surface. It should be addressed as part of security hardening."
    else:
        return "This informational finding represents a deviation from best practices and may indicate areas for security improvement."


def _build_toc(styles):
    """Build Table of Contents."""
    elements = []
    elements.append(Paragraph("Table of Contents", styles["SectionHeader"]))
    elements.append(Spacer(1, 5 * mm))

    toc_items = [
        ("Overview", [
            "Executive Summary",
            "Scope of the Assessment",
            "Resolution Statistics",
        ]),
        ("Assessment Details", [
            "Assessment Methodology",
            "Assessment Duration and Dates",
        ]),
        ("Vulnerabilities", [
            "Vulnerability Overview",
            "Details of Vulnerabilities Found",
        ]),
        ("Appendix", [
            "Appendix A — Measurement Scales",
            "Appendix B — Resolution Status",
            "Appendix C — Risk Score",
        ]),
    ]

    for section, items in toc_items:
        elements.append(Paragraph(f"<b>{section}</b>", styles["TOCEntry"]))
        for i, item in enumerate(items, 1):
            elements.append(Paragraph(f"    {i}. {item}", styles["TOCSubEntry"]))

    return elements


def _build_appendix_measurement_scales(styles):
    """Build Appendix A — Measurement Scales."""
    elements = []
    elements.append(Paragraph("APPENDIX A — MEASUREMENT SCALES", styles["AppendixTitle"]))

    elements.append(Paragraph(
        "Severity ratings are determined using industry-standard rating methodologies such as "
        "the Open Web Application Security Project (OWASP) and the Common Vulnerability Scoring "
        "System (CVSS). The severity of each finding was determined independently.",
        styles["AppendixBody"],
    ))
    elements.append(Spacer(1, 3 * mm))

    scales = [
        ("Critical", RED, "Vulnerability is an otherwise high-severity issue with additional security implications that could lead to exceptional business impact. Findings are marked as critical severity to communicate an exigent need for immediate remediation."),
        ("High", RED, "Vulnerability introduces significant technical risk to the system that is not contingent on other issues being present to exploit. Examples include creating a breach in the confidentiality or integrity of sensitive business data."),
        ("Medium", ORANGE, "Vulnerability does not in isolation lead directly to the exposure of sensitive business data. However, it can be leveraged in conjunction with another issue to expose business risk. Examples include insecurely storing user credentials and improper network segmentation."),
        ("Low", colors.HexColor("#f9a825"), "Vulnerability may result in limited risk or require the presence of multiple additional vulnerabilities to become exploitable. Examples include overly verbose error messages, insecure TLS configurations, and detailed banner information disclosure."),
        ("Informational", BLUE_MED, "Finding does not have a direct security impact but represents an opportunity to add an additional layer of security, is a deviation from best practices, or is a security-relevant observation."),
    ]

    for label, color, desc in scales:
        text_color = WHITE if label not in ("Low",) else BLACK
        badge = Table([[label]], colWidths=[25 * mm])
        badge.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), color),
            ("TEXTCOLOR", (0, 0), (-1, -1), text_color),
            ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        elements.append(badge)
        elements.append(Paragraph(desc, styles["AppendixBody"]))
        elements.append(Spacer(1, 3 * mm))

    return elements


def _build_appendix_resolution_status(styles):
    """Build Appendix B — Resolution Status."""
    elements = []
    elements.append(Paragraph("APPENDIX B — RESOLUTION STATUS", styles["AppendixTitle"]))

    statuses = [
        ("Unsolved", "This status indicates that the security team has reported an issue or vulnerability to the customer, but it is yet to be resolved by the customer. Further actions are required to address the reported security concern."),
        ("Under Review", "This status is assigned when the customer has fixed the reported issue or vulnerability. The security team will now evaluate and validate the fix to ensure it has been implemented correctly and effectively mitigates the identified risk."),
        ("Accepted Risk", "This status reflects the customer's decision not to address or resolve the reported issue or vulnerability. By accepting the associated risk, the customer has chosen not to pursue any further action in mitigating the identified security concern."),
        ("Help Wanted", "When assigned this status, it indicates that the customer has requested additional clarification or assistance from the security team. This could involve seeking further guidance, recommendations, or expertise."),
        ("Solved", "This status signifies that the customer has successfully resolved the reported vulnerability, and it has been verified by the security team. The necessary measures have been taken to mitigate the risk."),
    ]

    for label, desc in statuses:
        elements.append(Paragraph(f"<b>{label}:</b> {desc}", styles["AppendixBody"]))
        elements.append(Spacer(1, 2 * mm))

    return elements


def _build_appendix_risk_score(styles):
    """Build Appendix C — Risk Score."""
    elements = []
    elements.append(Paragraph("APPENDIX C — RISK SCORE", styles["AppendixTitle"]))

    elements.append(Paragraph(
        "Security grades are assigned for vulnerabilities needing immediate attention. "
        "For each vulnerability, a risk score is assigned which signifies the real world "
        "possibility of an attack being orchestrated using the vulnerability.",
        styles["AppendixBody"],
    ))
    elements.append(Paragraph(
        "The risk score is calculated using a correlation of multiple factors including "
        "the risk level reported by OWASP ZAP, the confidence level of the finding, "
        "and the CVSS base score approximation.",
        styles["AppendixBody"],
    ))
    elements.append(Spacer(1, 3 * mm))

    score_data = [
        ["Risk Level", "Confidence", "Risk Score", "CVSS Approx."],
        ["High", "High", "10.0", "8.5"],
        ["High", "Medium", "8.4", "7.5"],
        ["High", "Low", "6.8", "6.5"],
        ["Medium", "High", "7.0", "5.5"],
        ["Medium", "Medium", "5.6", "4.5"],
        ["Medium", "Low", "4.2", "3.5"],
        ["Low", "High", "5.0", "3.0"],
        ["Low", "Medium", "4.0", "2.5"],
        ["Low", "Low", "3.2", "2.0"],
    ]
    score_table = Table(score_data, colWidths=[35 * mm, 35 * mm, 30 * mm, 35 * mm])
    score_table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("BACKGROUND", (0, 0), (-1, 0), ACCENT_BLUE),
        ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
        ("ALIGN", (2, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("GRID", (0, 0), (-1, -1), 0.5, GREY_BORDER),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, GREY_LIGHT]),
    ]))
    elements.append(score_table)

    return elements


def _build_disclaimer(styles, settings, scan):
    elements = []
    elements.append(PageBreak())
    elements.append(Paragraph("Disclaimer", styles["SectionHeader"]))

    disclaimer = settings.get("disclaimer_text", "")
    scan_type_label = scan["scan_type"].title()
    disclaimer = disclaimer.replace("[Baseline/Full/API]", scan_type_label)
    elements.append(Paragraph(disclaimer, styles["Disclaimer"]))
    elements.append(Spacer(1, 10 * mm))

    team = settings.get("team_name", "Security Team")
    app_name = settings.get("app_name", "SentinelScan")
    zap_version = ""
    try:
        from zap_client import get_zap_version
        zap_version = get_zap_version() or "N/A"
    except Exception:
        zap_version = "N/A"

    footer_info = [
        f"Scanning performed by: {team}",
        f"Report generated on: {datetime.utcnow().strftime('%Y-%m-%d')}",
        f"Tool: {app_name} powered by OWASP ZAP v{zap_version}",
    ]
    for line in footer_info:
        elements.append(Paragraph(line, styles["BodyText2"]))

    return elements


# ── Main Report Generators ─────────────────────────────────────────

def generate_executive_summary(scan_id, excluded_alerts=None):
    scan = db.get_scan(scan_id)
    if not scan:
        return None

    results = db.get_scan_results(scan_id)
    if excluded_alerts:
        results = [r for r in results if r["alert_name"] not in excluded_alerts]
    settings = db.get_all_settings()
    styles = _get_styles()

    filename = f"executive_summary_scan_{scan_id}.pdf"
    filepath = os.path.join(REPORTS_DIR, filename)

    doc = SimpleDocTemplate(
        filepath, pagesize=A4,
        leftMargin=30 * mm, rightMargin=30 * mm,
        topMargin=25 * mm, bottomMargin=25 * mm,
    )

    elements = []

    # Page 1: Cover
    elements.extend(_build_cover_elements(
        styles, scan, settings,
        "Security Assessment — Executive Summary",
    ))

    # Page 2: Vulnerability Summary + Resolution Statistics
    elements.append(PageBreak())
    elements.extend(_build_summary_table(styles, scan))
    elements.append(Spacer(1, 10 * mm))
    elements.extend(_build_resolution_stats_table(styles, scan_id))

    # Page 3: Scope + Assessment Details
    elements.append(PageBreak())
    elements.extend(_build_scope_section(styles, scan, settings))
    elements.append(Spacer(1, 8 * mm))
    elements.extend(_build_assessment_details(styles, scan))

    # Page 4: Overview table
    elements.append(PageBreak())
    elements.extend(_build_overview_table(styles, results))

    # Top findings
    high_findings = [r for r in results if r["risk_level"] == "High"]
    medium_findings = [r for r in results if r["risk_level"] == "Medium"]
    top_findings = (high_findings + medium_findings)[:5]

    if top_findings:
        elements.append(PageBreak())
        elements.append(Paragraph("Top Critical Findings", styles["SectionHeader"]))

        for i, finding in enumerate(top_findings, 1):
            risk_color = RISK_COLORS.get(finding["risk_level"], BLUE_MED)
            elements.append(Paragraph(
                f"{i}. {finding['alert_name']}",
                styles["FindingTitle"],
            ))

            badge = Table(
                [[finding["risk_level"]]],
                colWidths=[25 * mm],
            )
            badge.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), risk_color),
                ("TEXTCOLOR", (0, 0), (-1, -1), RISK_TEXT_COLORS.get(finding["risk_level"], WHITE)),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]))
            elements.append(badge)

            if finding["url"]:
                elements.append(Paragraph(
                    f"<b>URL:</b> {_escape(finding['url'])}",
                    styles["BodyText2"],
                ))
            if finding["solution"]:
                sol = finding["solution"][:300]
                elements.append(Paragraph(
                    f"<b>Recommendation:</b> {_escape(sol)}",
                    styles["BodyText2"],
                ))
            elements.append(Spacer(1, 5 * mm))

    elements.extend(_build_disclaimer(styles, settings, scan))

    doc.build(elements, onFirstPage=lambda c, d: _header_footer(c, d, settings),
              onLaterPages=lambda c, d: _header_footer(c, d, settings))

    logger.info("Executive summary generated: %s", filepath)
    return filepath


def generate_detailed_report(scan_id, excluded_alerts=None):
    scan = db.get_scan(scan_id)
    if not scan:
        return None

    results = db.get_scan_results(scan_id)
    if excluded_alerts:
        results = [r for r in results if r["alert_name"] not in excluded_alerts]
    settings = db.get_all_settings()
    styles = _get_styles()

    filename = f"detailed_findings_scan_{scan_id}.pdf"
    filepath = os.path.join(REPORTS_DIR, filename)

    doc = SimpleDocTemplate(
        filepath, pagesize=A4,
        leftMargin=30 * mm, rightMargin=30 * mm,
        topMargin=25 * mm, bottomMargin=25 * mm,
    )

    elements = []

    # Page 1: Cover
    elements.extend(_build_cover_elements(
        styles, scan, settings,
        "Vulnerability Assessment &amp; Penetration Test Report",
    ))

    # Page 2: Table of Contents
    elements.append(PageBreak())
    elements.extend(_build_toc(styles))

    # Page 3: Executive Summary section
    elements.append(PageBreak())
    elements.append(Paragraph("Overview", styles["AppendixTitle"]))
    elements.append(Paragraph("Executive Summary", styles["SectionHeader"]))

    team = settings.get("team_name", "Security Team")
    company = settings.get("company_name", "")

    # Calculate stats for executive summary text
    unique_findings = {}
    for r in results:
        if r["alert_name"] not in unique_findings:
            unique_findings[r["alert_name"]] = r
    total_unique = len(unique_findings)

    scores = [_calc_risk_score(r["risk_level"], r["confidence"]) for r in unique_findings.values()]
    avg_score = round(sum(scores) / len(scores), 1) if scores else 0
    max_score = max(scores) if scores else 0
    min_score = min(scores) if scores else 0

    solved_count = sum(1 for r in unique_findings.values() if (_safe_get(r, "status", "Unsolved") or "Unsolved") == "Solved")

    elements.append(Paragraph(
        f"{team} performed a Vulnerability Assessment of <b>{scan['project_name']}</b> "
        f"targeting <b>1</b> asset during the period "
        f"<b>{_format_date_only(scan['started_at'])}</b> to <b>{_format_date_only(scan['completed_at'])}</b>.",
        styles["BodyText2"],
    ))
    elements.append(Paragraph(
        "The testing was performed from a remote attacker's perspective with the following goals:",
        styles["BodyText2"],
    ))

    goals = [
        "To identify security loopholes, configuration errors and evaluate effectiveness of existing security controls.",
        "Recommend technical security best practices to improve security posture of the target applications audited.",
        "Explain the potential impact of the identified vulnerabilities, such as the extent of data exposure, potential financial losses, or reputational damage.",
        "Provide clear and actionable recommendations for addressing the identified vulnerabilities.",
    ]
    for goal in goals:
        elements.append(Paragraph(f"&bull; {goal}", styles["BodyText2"]))

    elements.append(Spacer(1, 5 * mm))

    if total_unique > 0:
        elements.append(Paragraph(
            f"A total of <b>{total_unique} vulnerabilities/recommendations</b> were reported. "
            f"Out of a score of 10, the highest risk score assigned to a vulnerability was <b>{max_score}</b>, "
            f"the lowest was <b>{min_score}</b>, and the average score was <b>{avg_score}</b>.",
            styles["BodyText2"],
        ))
    if solved_count > 0:
        elements.append(Paragraph(
            f"Verified fixes for <b>{solved_count}</b> vulnerabilities were confirmed at the time of the rescan.",
            styles["BodyText2"],
        ))

    # Scope + Resolution Stats
    elements.append(PageBreak())
    elements.extend(_build_scope_section(styles, scan, settings))
    elements.append(Spacer(1, 8 * mm))
    elements.extend(_build_resolution_stats_table(styles, scan_id))

    # Assessment Details
    elements.append(PageBreak())
    elements.append(Paragraph("Assessment Details", styles["AppendixTitle"]))
    elements.extend(_build_methodology(styles, settings))
    elements.append(Spacer(1, 8 * mm))
    elements.extend(_build_assessment_details(styles, scan))

    # Vulnerability Overview Table
    elements.append(PageBreak())
    elements.append(Paragraph("Vulnerabilities", styles["AppendixTitle"]))
    elements.extend(_build_overview_table(styles, results))

    # Detailed Findings
    elements.append(PageBreak())
    elements.append(Paragraph("Details of Vulnerabilities Found", styles["SectionHeader"]))

    seen = {}
    for finding in results:
        key = finding["alert_name"]
        if key not in seen:
            seen[key] = finding

    for i, (key, finding) in enumerate(seen.items(), 1):
        if i > 1:
            elements.append(PageBreak())
        elements.extend(_build_finding_detail(styles, finding, i))

    # Spider results appendix
    spider_data = scan["spider_results"]
    if spider_data:
        try:
            urls = json.loads(spider_data)
            if urls:
                elements.append(PageBreak())
                elements.append(Paragraph("Appendix: Discovered Endpoints", styles["SectionHeader"]))
                elements.append(Paragraph(
                    f"The spider discovered {len(urls)} endpoints during crawling.",
                    styles["BodyText2"],
                ))
                for url in urls[:200]:
                    elements.append(Paragraph(
                        f"\u2022 {_truncate(_escape(url), 100)}",
                        styles["BodyText2"],
                    ))
        except (json.JSONDecodeError, TypeError):
            pass

    # Appendices
    elements.append(PageBreak())
    elements.append(Paragraph("Appendix", styles["AppendixTitle"]))
    elements.extend(_build_appendix_measurement_scales(styles))
    elements.append(PageBreak())
    elements.extend(_build_appendix_resolution_status(styles))
    elements.append(PageBreak())
    elements.extend(_build_appendix_risk_score(styles))

    # Disclaimer
    elements.extend(_build_disclaimer(styles, settings, scan))

    doc.build(elements, onFirstPage=lambda c, d: _header_footer(c, d, settings),
              onLaterPages=lambda c, d: _header_footer(c, d, settings))

    logger.info("Detailed report generated: %s", filepath)
    return filepath


# ── TTS Branded Reports ──────────────────────────────────────────

TTS_RED = colors.HexColor("#FF0000")
TTS_LOGO_PATH = "/app/logos/tts_logo.png"


def _tts_header_footer(canvas, doc):
    """Draw TTS-branded header and footer on every page."""
    canvas.saveState()
    page_w, page_h = A4

    # ── Header ──
    # Left: Company name with "Solutions" in red
    left_x = 20 * mm
    name_y = page_h - 18 * mm

    canvas.setFont("Helvetica-Bold", 17)
    canvas.setFillColor(BLACK)
    text_before = "Total Technologies and "
    canvas.drawString(left_x, name_y, text_before)
    w_before = canvas.stringWidth(text_before, "Helvetica-Bold", 17)

    canvas.setFillColor(TTS_RED)
    canvas.drawString(left_x + w_before, name_y, "Solutions")
    w_solutions = canvas.stringWidth("Solutions", "Helvetica-Bold", 17)

    canvas.setFillColor(BLACK)
    canvas.drawString(left_x + w_before + w_solutions, name_y, " FZ-LLC")

    # Tagline
    canvas.setFont("Helvetica-BoldOblique", 8)
    canvas.setFillColor(colors.HexColor("#333333"))
    canvas.drawString(left_x, name_y - 12, "When No One Else Has the Answers")

    # Right: TTS logo
    try:
        if os.path.exists(TTS_LOGO_PATH):
            reader = ImageReader(TTS_LOGO_PATH)
            iw, ih = reader.getSize()
            aspect = iw / ih
            logo_h = 20 * mm
            logo_w = logo_h * aspect
            logo_x = page_w - 20 * mm - logo_w
            logo_y = page_h - 10 * mm - logo_h
            canvas.drawImage(
                TTS_LOGO_PATH, logo_x, logo_y, logo_w, logo_h,
                preserveAspectRatio=True, mask="auto",
            )
    except Exception:
        pass  # Graceful fallback if logo missing or corrupt

    # Thick black line under header
    line_y = page_h - 25 * mm
    canvas.setStrokeColor(BLACK)
    canvas.setLineWidth(2)
    canvas.line(15 * mm, line_y, page_w - 15 * mm, line_y)

    # ── Footer ──
    footer_y = 15 * mm

    # Thin line above footer
    canvas.setStrokeColor(GREY_BORDER)
    canvas.setLineWidth(0.5)
    canvas.line(15 * mm, footer_y + 5 * mm, page_w - 15 * mm, footer_y + 5 * mm)

    # Footer line 1: company address with SOLUTIONS in red
    canvas.setFont("Helvetica", 7)
    line1_y = footer_y + 1 * mm
    f1_part1 = "TOTAL TECHNOLOGIES and "
    canvas.setFillColor(BLACK)
    canvas.drawString(15 * mm, line1_y, f1_part1)
    w1 = canvas.stringWidth(f1_part1, "Helvetica", 7)

    canvas.setFillColor(TTS_RED)
    canvas.drawString(15 * mm + w1, line1_y, "SOLUTIONS")
    w2 = canvas.stringWidth("SOLUTIONS", "Helvetica", 7)

    canvas.setFillColor(BLACK)
    f1_rest = " FZ-LLC - DIC Bldg. 13, Office 102, P.O. Box 500501, Dubai, UAE"
    canvas.drawString(15 * mm + w1 + w2, line1_y, f1_rest)

    # Footer line 2: contact info
    line2_y = footer_y - 5 * mm
    canvas.setFillColor(BLACK)
    canvas.drawString(
        15 * mm, line2_y,
        "Dubai (971-4) 367-0223 - Fax. (971-4) 390-8659 - http://www.ttsme.com - solutions@ttsme.com",
    )

    # Page number right-aligned
    canvas.drawRightString(page_w - 15 * mm, line2_y, f"Page {doc.page}")

    canvas.restoreState()


def _build_tts_cover_elements(styles, scan, settings, report_title):
    """Build TTS-branded cover page elements."""
    elements = []
    elements.append(Spacer(1, 30 * mm))

    # Company name with "Solutions" in red (using Paragraph markup)
    company_style = ParagraphStyle(
        "TTSCompany", parent=styles["Title"],
        fontSize=22, textColor=BLACK, spaceAfter=4, alignment=TA_LEFT,
    )
    elements.append(Paragraph(
        'Total Technologies and <font color="#FF0000">Solutions</font> FZ-LLC',
        company_style,
    ))

    # Tagline
    tagline_style = ParagraphStyle(
        "TTSTagline", parent=styles["Normal"],
        fontSize=10, textColor=colors.HexColor("#333333"),
        fontName="Helvetica-BoldOblique", spaceAfter=20, alignment=TA_LEFT,
    )
    elements.append(Paragraph("When No One Else Has the Answers", tagline_style))

    elements.append(Spacer(1, 15 * mm))

    # Report title
    elements.append(Paragraph(report_title, styles["CoverTitle"]))
    elements.append(Spacer(1, 10 * mm))

    # Scan info table
    scan_date = _format_date_only(scan["started_at"])
    info_data = [
        ["Project:", scan["project_name"]],
        ["Target URL:", _truncate(scan["target_url"], 80)],
        ["Scan Type:", scan["scan_type"].title()],
        ["Scan Date:", scan_date],
        ["Completed:", _format_date_only(scan["completed_at"])],
        ["Duration:", _calc_duration(scan["started_at"], scan["completed_at"])],
    ]
    info_table = Table(info_data, colWidths=[40 * mm, 110 * mm])
    info_table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 11),
        ("TEXTCOLOR", (0, 0), (0, -1), DARK_BLUE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    elements.append(info_table)
    elements.append(Spacer(1, 10 * mm))

    team = settings.get("team_name", "Security Team")
    approved = settings.get("approved_by", "")
    elements.append(Paragraph(f"Prepared by: {team}", styles["CoverSubtitle"]))
    if approved:
        elements.append(Paragraph(f"Approved by: {approved}", styles["CoverSubtitle"]))

    elements.append(Spacer(1, 10 * mm))

    # Overall Risk Rating banner
    risk_label = _worst_risk(scan)
    risk_color = RISK_COLORS.get(risk_label, BLUE_MED)
    banner = Table(
        [[Paragraph(f"Overall Risk Rating: {risk_label}", styles["RiskBannerText"])]],
        colWidths=[150 * mm],
    )
    banner.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), risk_color),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("TOPPADDING", (0, 0), (-1, -1), 12),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
        ("ROUNDEDCORNERS", [5, 5, 5, 5]),
    ]))
    elements.append(banner)

    return elements


def generate_tts_executive_summary(scan_id, excluded_alerts=None):
    """Generate TTS-branded executive summary PDF."""
    scan = db.get_scan(scan_id)
    if not scan:
        return None

    results = db.get_scan_results(scan_id)
    if excluded_alerts:
        results = [r for r in results if r["alert_name"] not in excluded_alerts]
    settings = db.get_all_settings()
    styles = _get_styles()

    filename = f"tts_executive_summary_scan_{scan_id}.pdf"
    filepath = os.path.join(REPORTS_DIR, filename)

    doc = SimpleDocTemplate(
        filepath, pagesize=A4,
        leftMargin=20 * mm, rightMargin=20 * mm,
        topMargin=30 * mm, bottomMargin=25 * mm,
    )

    elements = []

    # Page 1: TTS Cover
    elements.extend(_build_tts_cover_elements(
        styles, scan, settings,
        "Security Assessment — Executive Summary",
    ))

    # Page 2: Vulnerability Summary + Resolution Statistics
    elements.append(PageBreak())
    elements.extend(_build_summary_table(styles, scan))
    elements.append(Spacer(1, 10 * mm))
    elements.extend(_build_resolution_stats_table(styles, scan_id))

    # Page 3: Scope + Assessment Details
    elements.append(PageBreak())
    elements.extend(_build_scope_section(styles, scan, settings))
    elements.append(Spacer(1, 8 * mm))
    elements.extend(_build_assessment_details(styles, scan))

    # Page 4: Overview table
    elements.append(PageBreak())
    elements.extend(_build_overview_table(styles, results))

    # Top findings
    high_findings = [r for r in results if r["risk_level"] == "High"]
    medium_findings = [r for r in results if r["risk_level"] == "Medium"]
    top_findings = (high_findings + medium_findings)[:5]

    if top_findings:
        elements.append(PageBreak())
        elements.append(Paragraph("Top Critical Findings", styles["SectionHeader"]))

        for i, finding in enumerate(top_findings, 1):
            risk_color = RISK_COLORS.get(finding["risk_level"], BLUE_MED)
            elements.append(Paragraph(
                f"{i}. {finding['alert_name']}",
                styles["FindingTitle"],
            ))

            badge = Table(
                [[finding["risk_level"]]],
                colWidths=[25 * mm],
            )
            badge.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), risk_color),
                ("TEXTCOLOR", (0, 0), (-1, -1), RISK_TEXT_COLORS.get(finding["risk_level"], WHITE)),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]))
            elements.append(badge)

            if finding["url"]:
                elements.append(Paragraph(
                    f"<b>URL:</b> {_escape(finding['url'])}",
                    styles["BodyText2"],
                ))
            if finding["solution"]:
                sol = finding["solution"][:300]
                elements.append(Paragraph(
                    f"<b>Recommendation:</b> {_escape(sol)}",
                    styles["BodyText2"],
                ))
            elements.append(Spacer(1, 5 * mm))

    elements.extend(_build_disclaimer(styles, settings, scan))

    doc.build(elements, onFirstPage=_tts_header_footer,
              onLaterPages=_tts_header_footer)

    logger.info("TTS executive summary generated: %s", filepath)
    return filepath


def generate_tts_detailed_report(scan_id, excluded_alerts=None):
    """Generate TTS-branded detailed findings PDF."""
    scan = db.get_scan(scan_id)
    if not scan:
        return None

    results = db.get_scan_results(scan_id)
    if excluded_alerts:
        results = [r for r in results if r["alert_name"] not in excluded_alerts]
    settings = db.get_all_settings()
    styles = _get_styles()

    filename = f"tts_detailed_findings_scan_{scan_id}.pdf"
    filepath = os.path.join(REPORTS_DIR, filename)

    doc = SimpleDocTemplate(
        filepath, pagesize=A4,
        leftMargin=20 * mm, rightMargin=20 * mm,
        topMargin=30 * mm, bottomMargin=25 * mm,
    )

    elements = []

    # Page 1: TTS Cover
    elements.extend(_build_tts_cover_elements(
        styles, scan, settings,
        "Vulnerability Assessment &amp; Penetration Test Report",
    ))

    # Page 2: Table of Contents
    elements.append(PageBreak())
    elements.extend(_build_toc(styles))

    # Page 3: Executive Summary section
    elements.append(PageBreak())
    elements.append(Paragraph("Overview", styles["AppendixTitle"]))
    elements.append(Paragraph("Executive Summary", styles["SectionHeader"]))

    team = settings.get("team_name", "Security Team")

    # Calculate stats for executive summary text
    unique_findings = {}
    for r in results:
        if r["alert_name"] not in unique_findings:
            unique_findings[r["alert_name"]] = r
    total_unique = len(unique_findings)

    scores = [_calc_risk_score(r["risk_level"], r["confidence"]) for r in unique_findings.values()]
    avg_score = round(sum(scores) / len(scores), 1) if scores else 0
    max_score = max(scores) if scores else 0
    min_score = min(scores) if scores else 0

    solved_count = sum(1 for r in unique_findings.values() if (_safe_get(r, "status", "Unsolved") or "Unsolved") == "Solved")

    elements.append(Paragraph(
        f"{team} performed a Vulnerability Assessment of <b>{scan['project_name']}</b> "
        f"targeting <b>1</b> asset during the period "
        f"<b>{_format_date_only(scan['started_at'])}</b> to <b>{_format_date_only(scan['completed_at'])}</b>.",
        styles["BodyText2"],
    ))
    elements.append(Paragraph(
        "The testing was performed from a remote attacker's perspective with the following goals:",
        styles["BodyText2"],
    ))

    goals = [
        "To identify security loopholes, configuration errors and evaluate effectiveness of existing security controls.",
        "Recommend technical security best practices to improve security posture of the target applications audited.",
        "Explain the potential impact of the identified vulnerabilities, such as the extent of data exposure, potential financial losses, or reputational damage.",
        "Provide clear and actionable recommendations for addressing the identified vulnerabilities.",
    ]
    for goal in goals:
        elements.append(Paragraph(f"&bull; {goal}", styles["BodyText2"]))

    elements.append(Spacer(1, 5 * mm))

    if total_unique > 0:
        elements.append(Paragraph(
            f"A total of <b>{total_unique} vulnerabilities/recommendations</b> were reported. "
            f"Out of a score of 10, the highest risk score assigned to a vulnerability was <b>{max_score}</b>, "
            f"the lowest was <b>{min_score}</b>, and the average score was <b>{avg_score}</b>.",
            styles["BodyText2"],
        ))
    if solved_count > 0:
        elements.append(Paragraph(
            f"Verified fixes for <b>{solved_count}</b> vulnerabilities were confirmed at the time of the rescan.",
            styles["BodyText2"],
        ))

    # Scope + Resolution Stats
    elements.append(PageBreak())
    elements.extend(_build_scope_section(styles, scan, settings))
    elements.append(Spacer(1, 8 * mm))
    elements.extend(_build_resolution_stats_table(styles, scan_id))

    # Assessment Details
    elements.append(PageBreak())
    elements.append(Paragraph("Assessment Details", styles["AppendixTitle"]))
    elements.extend(_build_methodology(styles, settings))
    elements.append(Spacer(1, 8 * mm))
    elements.extend(_build_assessment_details(styles, scan))

    # Vulnerability Overview Table
    elements.append(PageBreak())
    elements.append(Paragraph("Vulnerabilities", styles["AppendixTitle"]))
    elements.extend(_build_overview_table(styles, results))

    # Detailed Findings
    elements.append(PageBreak())
    elements.append(Paragraph("Details of Vulnerabilities Found", styles["SectionHeader"]))

    seen = {}
    for finding in results:
        key = finding["alert_name"]
        if key not in seen:
            seen[key] = finding

    for i, (key, finding) in enumerate(seen.items(), 1):
        if i > 1:
            elements.append(PageBreak())
        elements.extend(_build_finding_detail(styles, finding, i))

    # Spider results appendix
    spider_data = scan["spider_results"]
    if spider_data:
        try:
            urls = json.loads(spider_data)
            if urls:
                elements.append(PageBreak())
                elements.append(Paragraph("Appendix: Discovered Endpoints", styles["SectionHeader"]))
                elements.append(Paragraph(
                    f"The spider discovered {len(urls)} endpoints during crawling.",
                    styles["BodyText2"],
                ))
                for url in urls[:200]:
                    elements.append(Paragraph(
                        f"\u2022 {_truncate(_escape(url), 100)}",
                        styles["BodyText2"],
                    ))
        except (json.JSONDecodeError, TypeError):
            pass

    # Appendices
    elements.append(PageBreak())
    elements.append(Paragraph("Appendix", styles["AppendixTitle"]))
    elements.extend(_build_appendix_measurement_scales(styles))
    elements.append(PageBreak())
    elements.extend(_build_appendix_resolution_status(styles))
    elements.append(PageBreak())
    elements.extend(_build_appendix_risk_score(styles))

    # Disclaimer
    elements.extend(_build_disclaimer(styles, settings, scan))

    doc.build(elements, onFirstPage=_tts_header_footer,
              onLaterPages=_tts_header_footer)

    logger.info("TTS detailed report generated: %s", filepath)
    return filepath


# ── Helpers ────────────────────────────────────────────────────────

def _worst_risk(scan):
    if scan["high_count"] > 0:
        return "High"
    if scan["medium_count"] > 0:
        return "Medium"
    if scan["low_count"] > 0:
        return "Low"
    return "Informational"


def _format_date(dt_str):
    if not dt_str:
        return "N/A"
    try:
        dt = datetime.fromisoformat(dt_str)
        return dt.strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, TypeError):
        return str(dt_str)


def _format_date_only(dt_str):
    """Format date without time component."""
    if not dt_str:
        return "N/A"
    try:
        dt = datetime.fromisoformat(dt_str)
        return dt.strftime("%Y-%m-%d")
    except (ValueError, TypeError):
        return str(dt_str)


def _calc_duration(start, end):
    if not start or not end:
        return "N/A"
    try:
        s = datetime.fromisoformat(start)
        e = datetime.fromisoformat(end)
        delta = e - s
        minutes = int(delta.total_seconds() // 60)
        seconds = int(delta.total_seconds() % 60)
        if minutes > 0:
            return f"{minutes}m {seconds}s"
        return f"{seconds}s"
    except (ValueError, TypeError):
        return "N/A"


def _safe_get(row, key, default=""):
    """Safely get a value from a sqlite3.Row or dict object."""
    try:
        val = row[key]
        return val if val is not None else default
    except (KeyError, IndexError):
        return default


def _escape(text):
    if not text:
        return ""
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _truncate(text, max_len):
    if not text:
        return ""
    if len(text) > max_len:
        return text[:max_len] + "..."
    return text
