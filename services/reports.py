"""One-click PDF incident report generator using ReportLab + embedded risk curve."""

import io
from typing import Any, Dict, List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def _render_risk_chart_png(telemetry: List[Dict[str, Any]]) -> bytes:
    """Render a compact warm-paper PDF risk timeline chart image."""
    scores = [int(p.get("score", 0)) for p in telemetry[-40:]] or [0]
    xs = list(range(len(scores)))

    fig, ax = plt.subplots(figsize=(6.4, 1.9), facecolor="#FFFFFF")
    ax.set_facecolor("#FAF8F4")
    ax.plot(xs, scores, color="#14130F", linewidth=1.6)
    ax.axhline(35, color="#B7791F", linestyle="--", linewidth=0.9, alpha=0.8)
    ax.axhline(70, color="#E5391F", linestyle="--", linewidth=0.9, alpha=0.85)
    ax.set_ylim(-4, 106)
    ax.set_ylabel("Risk Score", fontsize=8, color="#4A463C")
    ax.set_title("Risk Score Timeline (0-100)", fontsize=9, fontweight="bold", color="#14130F", loc="left")
    ax.tick_params(labelsize=7, colors="#4A463C")
    ax.set_xticks([])
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
    for sp in ("left", "bottom"):
        ax.spines[sp].set_color("#D9D4C7")
    fig.tight_layout()

    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=150)
    plt.close(fig)
    return buf.getvalue()


def generate_incident_pdf(incident: Dict[str, Any]) -> bytes:
    """Build a complete PDF forensic summary for an incident record."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title=f"Sentinel Incident Report - {incident.get('id', '')}",
    )

    styles = getSampleStyleSheet()
    ink = colors.HexColor("#14130F")
    muted = colors.HexColor("#5C574B")
    rule = colors.HexColor("#D9D4C7")
    tint = colors.HexColor("#F4F1EA")
    vermilion = colors.HexColor("#E5391F")

    h1 = ParagraphStyle("SH1", parent=styles["Heading1"], fontSize=16, leading=20, textColor=ink, spaceAfter=4)
    h2 = ParagraphStyle("SH2", parent=styles["Heading2"], fontSize=11, leading=14, textColor=ink, spaceBefore=10, spaceAfter=4)
    body = ParagraphStyle("SBody", parent=styles["Normal"], fontSize=9.5, leading=13, textColor=ink)
    meta_style = ParagraphStyle("SMeta", parent=styles["Normal"], fontSize=8.5, leading=12, textColor=muted)

    story = []
    story.append(Paragraph("sentinel — Incident Response Report", h1))
    story.append(
        Paragraph(
            f"<b>Incident ID:</b> {incident.get('id')} &nbsp;&nbsp;|&nbsp;&nbsp; "
            f"<b>Status:</b> {str(incident.get('status', '')).upper()} &nbsp;&nbsp;|&nbsp;&nbsp; "
            f"<b>Peak Risk:</b> <font color='#E5391F'>{incident.get('risk_level')} ({incident.get('peak_score')}/100)</font>",
            meta_style,
        )
    )
    story.append(Paragraph(incident.get("title", "Ransomware Incident"), body))
    story.append(Spacer(1, 10))

    # Timeline & Attribution Table
    story.append(Paragraph("1. Timeline & Attribution", h2))
    proc_str = f"{incident.get('process_name', 'unknown')} (PID {incident.get('pid') or 'N/A'})"
    hp_note = (
        f"Yes ({', '.join(incident.get('honeypot_files') or [])})"
        if incident.get("honeypot_touched")
        else "No decoy files touched"
    )
    summary_rows = [
        ["First Anomaly", incident.get("first_anomaly_at") or "-"],
        ["Detection Time", incident.get("detected_at") or "-"],
        ["Containment Time", incident.get("contained_at") or "Pending"],
        ["Process Stopped", incident.get("process_stopped_at") or "Not stopped manually"],
        ["Restored Time", incident.get("restored_at") or "Not yet restored"],
        ["Attributed Process", proc_str],
        ["Detection Layer", incident.get("layer", "both")],
        ["Honeypot Involvement", hp_note],
        ["Files Verified in Snapshot / Restored", f"{incident.get('files_backed_up', 0)} files verified in snapshot / {incident.get('files_restored', 0)} restored"],
    ]
    t1 = Table(summary_rows, colWidths=[2.1 * inch, 4.9 * inch])
    t1.setStyle(
        TableStyle(
            [
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("TEXTCOLOR", (0, 0), (0, -1), muted),
                ("TEXTCOLOR", (1, 0), (1, -1), ink),
                ("LINEBELOW", (0, 0), (-1, -1), 0.5, rule),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(t1)
    story.append(Spacer(1, 8))

    # Feature Values vs Normal Baseline
    story.append(Paragraph("2. Behavioural Features vs Normal Baseline", h2))
    feats = incident.get("features") or {}
    base = incident.get("baseline") or {}
    feat_rows = [["Feature", "Measured Window", "Normal Baseline"]]
    for k in (
        "events_per_sec",
        "renames_per_sec",
        "avg_entropy",
        "new_file_rate",
        "extension_change_rate",
        "ransom_note_count",
    ):
        feat_rows.append([k, f"{feats.get(k, 0)}", f"{base.get(k, 0)}"])
    t2 = Table(feat_rows, colWidths=[2.5 * inch, 2.25 * inch, 2.25 * inch])
    t2.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), tint),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("LINEBELOW", (0, 0), (-1, -1), 0.5, rule),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(t2)
    story.append(Spacer(1, 8))

    # Risk-over-time Chart
    story.append(Paragraph("3. Risk Timeline", h2))
    chart_bytes = _render_risk_chart_png(incident.get("telemetry") or [])
    story.append(Image(io.BytesIO(chart_bytes), width=6.5 * inch, height=1.9 * inch))
    story.append(Spacer(1, 6))

    # Reasons & Containment Actions
    story.append(Paragraph("4. Detection Reasons & Containment Actions", h2))
    for r in incident.get("reasons") or ["Behavioural threshold triggered"]:
        story.append(Paragraph(f"• {r}", body))
    story.append(Spacer(1, 4))
    for a in incident.get("containment_actions") or ["No containment action recorded"]:
        story.append(Paragraph(f"• {a}", meta_style))

    # Affected Files Sample
    affected = incident.get("affected_files") or []
    story.append(Paragraph(f"5. Affected Files ({len(affected)} recorded)", h2))
    if affected:
        sample = ", ".join(affected[:18])
        if len(affected) > 18:
            sample += f" ... (+{len(affected) - 18} more)"
        story.append(Paragraph(sample, meta_style))
    else:
        story.append(Paragraph("No affected file paths captured.", meta_style))

    # Recommended Next Steps
    story.append(Paragraph("6. Recommended Next Steps", h2))
    for step in incident.get("recommended_steps") or []:
        story.append(Paragraph(f"• {step}", body))

    doc.build(story)
    return buf.getvalue()
