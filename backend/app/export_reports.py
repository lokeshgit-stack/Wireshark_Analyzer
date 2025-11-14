from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib import colors
from datetime import datetime
import pandas as pd
import os

class ReportExporter:
    def __init__(self, analysis_data: dict, filename: str):
        self.analysis = analysis_data
        self.filename = filename
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    def export_to_pdf(self, output_path: str = "reports/") -> str:
        """Generate PDF report"""
        os.makedirs(output_path, exist_ok=True)
        pdf_file = f"{output_path}analysis_{self.timestamp}.pdf"
        
        doc = SimpleDocTemplate(pdf_file, pagesize=letter)
        story = []
        styles = getSampleStyleSheet()
        
        # Title
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#667eea'),
            spaceAfter=30,
        )
        story.append(Paragraph("Network Capture Analysis Report", title_style))
        story.append(Spacer(1, 0.2*inch))
        
        # Metadata
        story.append(Paragraph(f"<b>File:</b> {self.filename}", styles['Normal']))
        story.append(Paragraph(f"<b>Generated:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles['Normal']))
        story.append(Spacer(1, 0.3*inch))
        
        # Summary Statistics
        story.append(Paragraph("Summary Statistics", styles['Heading2']))
        summary_data = [
            ['Metric', 'Value'],
            ['Total Packets', f"{self.analysis.get('total_packets', 0):,}"],
            ['Unique IPs', str(len(self.analysis.get('top_ips', [])))],
            ['Protocols', str(len(self.analysis.get('protocols', [])))],
            ['Security Alerts', str(len(self.analysis.get('alerts', [])))]
        ]
        
        summary_table = Table(summary_data, colWidths=[3*inch, 3*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#667eea')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        story.append(summary_table)
        story.append(Spacer(1, 0.3*inch))
        
        # Top IPs
        if self.analysis.get('top_ips'):
            story.append(Paragraph("Top IP Addresses", styles['Heading2']))
            ip_data = [['IP Address', 'Packet Count', 'Threat Level']]
            threat_intel = self.analysis.get('threat_intelligence', {})
            
            for ip, count in self.analysis['top_ips'][:10]:
                ip_threat = threat_intel.get(ip, {})
                threat_level = "Clean"
                if ip_threat.get('is_malicious') == 2:
                    threat_level = "Malicious"
                elif ip_threat.get('is_malicious') == 1:
                    threat_level = "Suspicious"
                ip_data.append([ip, f"{count:,}", threat_level])
            
            ip_table = Table(ip_data, colWidths=[2.5*inch, 2*inch, 1.5*inch])
            ip_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#667eea')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 10),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))
            story.append(ip_table)
            story.append(PageBreak())
        
        # Security Alerts
        if self.analysis.get('alerts'):
            story.append(Paragraph("Security Alerts", styles['Heading2']))
            for idx, alert in enumerate(self.analysis['alerts'], 1):
                if isinstance(alert, dict):
                    story.append(Paragraph(f"<b>Alert #{idx}: {alert.get('category', 'Unknown')}</b>", styles['Heading3']))
                    story.append(Paragraph(f"<b>Severity:</b> {alert.get('severity', 'Unknown')}", styles['Normal']))
                    story.append(Paragraph(f"<b>Description:</b> {alert.get('description', 'N/A')}", styles['Normal']))
                    story.append(Paragraph(f"<b>Recommendation:</b> {alert.get('recommendation', 'N/A')}", styles['Normal']))
                    story.append(Spacer(1, 0.2*inch))
        
        doc.build(story)
        return pdf_file
    
    def export_to_excel(self, output_path: str = "reports/") -> str:
        """Generate Excel report with multiple sheets"""
        os.makedirs(output_path, exist_ok=True)
        excel_file = f"{output_path}analysis_{self.timestamp}.xlsx"
        
        with pd.ExcelWriter(excel_file, engine='openpyxl') as writer:
            # Summary sheet
            summary_df = pd.DataFrame({
                'Metric': ['Total Packets', 'Unique IPs', 'Protocols', 'Alerts'],
                'Value': [
                    self.analysis.get('total_packets', 0),
                    len(self.analysis.get('top_ips', [])),
                    len(self.analysis.get('protocols', [])),
                    len(self.analysis.get('alerts', []))
                ]
            })
            summary_df.to_excel(writer, sheet_name='Summary', index=False)
            
            # Top IPs sheet
            if self.analysis.get('top_ips'):
                ips_df = pd.DataFrame(self.analysis['top_ips'], columns=['IP Address', 'Packet Count'])
                ips_df.to_excel(writer, sheet_name='Top IPs', index=False)
            
            # Protocols sheet
            if self.analysis.get('protocols'):
                protocols_df = pd.DataFrame(self.analysis['protocols'], columns=['Protocol', 'Count'])
                protocols_df.to_excel(writer, sheet_name='Protocols', index=False)
            
            # Alerts sheet
            if self.analysis.get('alerts'):
                alerts_data = []
                for alert in self.analysis['alerts']:
                    if isinstance(alert, dict):
                        alerts_data.append({
                            'Category': alert.get('category', 'Unknown'),
                            'Severity': alert.get('severity', 'Unknown'),
                            'Description': alert.get('description', 'N/A')
                        })
                if alerts_data:
                    alerts_df = pd.DataFrame(alerts_data)
                    alerts_df.to_excel(writer, sheet_name='Alerts', index=False)
        
        return excel_file
    
    def export_to_csv(self, output_path: str = "reports/") -> dict:
        """Generate multiple CSV files"""
        os.makedirs(output_path, exist_ok=True)
        files = {}
        
        # IPs CSV
        if self.analysis.get('top_ips'):
            ips_df = pd.DataFrame(self.analysis['top_ips'], columns=['IP Address', 'Packet Count'])
            ips_file = f"{output_path}ips_{self.timestamp}.csv"
            ips_df.to_csv(ips_file, index=False)
            files['ips'] = ips_file
        
        # Protocols CSV
        if self.analysis.get('protocols'):
            protocols_df = pd.DataFrame(self.analysis['protocols'], columns=['Protocol', 'Count'])
            protocols_file = f"{output_path}protocols_{self.timestamp}.csv"
            protocols_df.to_csv(protocols_file, index=False)
            files['protocols'] = protocols_file
        
        return files
