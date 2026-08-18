import io
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

class PDFReportGenerator:
    @classmethod
    def generate_pdf(cls, analysis_data: dict) -> bytes:
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36
        )

        styles = getSampleStyleSheet()
        
        # Custom Brand Colors
        DARK_BG = colors.HexColor("#0F172A")
        CYAN_ACCENT = colors.HexColor("#06B6D4")
        TEXT_LIGHT = colors.HexColor("#F8FAFC")
        BORDER_COLOR = colors.HexColor("#334155")
        
        score = analysis_data.get("risk_score", 0)
        classification = analysis_data.get("classification", "LOW RISK")
        
        if classification == "HIGH RISK":
            score_color = colors.HexColor("#EF4444")
        elif classification == "SUSPICIOUS":
            score_color = colors.HexColor("#F59E0B")
        else:
            score_color = colors.HexColor("#10B981")

        title_style = ParagraphStyle(
            'DocTitle',
            parent=styles['Heading1'],
            fontName='Helvetica-Bold',
            fontSize=22,
            textColor=CYAN_ACCENT,
            spaceAfter=4
        )
        
        subtitle_style = ParagraphStyle(
            'DocSubtitle',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=10,
            textColor=colors.HexColor("#94A3B8"),
            spaceAfter=15
        )

        section_heading = ParagraphStyle(
            'SectionHeading',
            parent=styles['Heading2'],
            fontName='Helvetica-Bold',
            fontSize=14,
            textColor=colors.HexColor("#1E293B"),
            spaceBefore=12,
            spaceAfter=6
        )

        normal_body = ParagraphStyle(
            'NormalBody',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=10,
            textColor=colors.HexColor("#334155"),
            leading=14
        )

        elements = []

        # 1. Header Banner
        header_text = Paragraph("<b>THREATLENS SECURITY ASSESSMENT REPORT</b>", title_style)
        sub_text = Paragraph("Multi-Vector Cyber Threat Analysis Platform | Generated: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC"), subtitle_style)
        elements.append(header_text)
        elements.append(sub_text)
        elements.append(HRFlowable(width="100%", thickness=1.5, color=CYAN_ACCENT, spaceAfter=15))

        # 2. Executive Summary Box
        summary_data = [
            [
                Paragraph("<b>Indicator Analyzed:</b>", normal_body),
                Paragraph(f"<code>{analysis_data.get('input_value', '')}</code>", normal_body)
            ],
            [
                Paragraph("<b>Indicator Type:</b>", normal_body),
                Paragraph(f"<b>{analysis_data.get('input_type', '')}</b>", normal_body)
            ],
            [
                Paragraph("<b>Overall Risk Score:</b>", normal_body),
                Paragraph(f"<font color='{score_color.hexval()}'><b>{score} / 100</b></font>", normal_body)
            ],
            [
                Paragraph("<b>Risk Classification:</b>", normal_body),
                Paragraph(f"<font color='{score_color.hexval()}'><b>{classification}</b></font>", normal_body)
            ]
        ]
        
        summary_table = Table(summary_data, colWidths=[150, 390])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#F8FAFC")),
            ('BOX', (0,0), (-1,-1), 1, BORDER_COLOR),
            ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor("#E2E8F0")),
            ('PADDING', (0,0), (-1,-1), 8),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ]))
        elements.append(summary_table)
        elements.append(Spacer(1, 15))

        # 3. Why? Explanation Section
        elements.append(Paragraph("Assessment Breakdown & Reasons", section_heading))
        reasons = analysis_data.get("reasons", [])
        if reasons:
            for r in reasons:
                bullet = Paragraph(f"• {r}", normal_body)
                elements.append(bullet)
                elements.append(Spacer(1, 3))
        else:
            elements.append(Paragraph("No specific risk indicators flagged.", normal_body))
        
        elements.append(Spacer(1, 15))

        # 4. Threat Intelligence Provider Matrix
        elements.append(Paragraph("Threat Intelligence Results", section_heading))
        ti_list = analysis_data.get("threat_intel", [])
        
        ti_rows = [["Provider", "Status", "Detections", "Details"]]
        for ti in ti_list:
            ti_rows.append([
                ti.get("provider", ""),
                ti.get("status", ""),
                f"{ti.get('detection_count', 0)} / {ti.get('total_count', 0)}" if ti.get('total_count', 0) > 0 else "N/A",
                ti.get("raw_summary", "")[:60]
            ])
            
        ti_table = Table(ti_rows, colWidths=[110, 80, 80, 270])
        ti_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#1E293B")),
            ('TEXTCOLOR', (0,0), (-1,0), colors.white),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE', (0,0), (-1,0), 9),
            ('BOX', (0,0), (-1,-1), 1, BORDER_COLOR),
            ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor("#CBD5E1")),
            ('PADDING', (0,0), (-1,-1), 6),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ]))
        elements.append(ti_table)
        elements.append(Spacer(1, 15))

        # 5. Technical Findings
        elements.append(Paragraph("Technical Findings", section_heading))
        findings_list = analysis_data.get("findings", [])
        
        find_rows = [["Category", "Finding", "Severity", "Points"]]
        for f in findings_list:
            find_rows.append([
                f.get("category", ""),
                f.get("finding", ""),
                f.get("severity", "").upper(),
                f"+{f.get('score_contribution', 0)}" if f.get('score_contribution', 0) > 0 else f"{f.get('score_contribution', 0)}"
            ])
            
        find_table = Table(find_rows, colWidths=[120, 270, 80, 70])
        find_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#0F172A")),
            ('TEXTCOLOR', (0,0), (-1,0), colors.white),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE', (0,0), (-1,0), 9),
            ('BOX', (0,0), (-1,-1), 1, BORDER_COLOR),
            ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor("#CBD5E1")),
            ('PADDING', (0,0), (-1,-1), 5),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ]))
        elements.append(find_table)
        elements.append(Spacer(1, 20))

        # Footer Disclaimer
        disclaimer = Paragraph(
            "<b>Disclaimer:</b> This defensive security report is generated automatically by ThreatLens using local static inspection and external threat intelligence APIs. Third-party reputation results may be incomplete or subject to change.",
            ParagraphStyle('Disclaimer', parent=styles['Normal'], fontName='Helvetica-Oblique', fontSize=8, textColor=colors.HexColor("#64748B"))
        )
        elements.append(disclaimer)

        doc.build(elements)
        buffer.seek(0)
        return buffer.getvalue()
