const PDFDocument = require('pdfkit');

// Color palette
const COLORS = {
  bg: '#0A0E1A',
  panel: '#131929',
  primary: '#00D4FF',
  danger: '#FF3B3B',
  warning: '#FFB800',
  success: '#00FF88',
  orange: '#FF6B35',
  text: '#E8EAF0',
  muted: '#6B7280',
  border: '#1E2D4A',
  white: '#FFFFFF',
};

function riskColor(score) {
  if (score <= 30) return COLORS.success;
  if (score <= 60) return COLORS.warning;
  if (score <= 80) return COLORS.orange;
  return COLORS.danger;
}

function riskLabel(score) {
  if (score <= 30) return 'SAFE';
  if (score <= 60) return 'MEDIUM RISK';
  if (score <= 80) return 'HIGH RISK';
  return 'CRITICAL';
}

/**
 * Generate a PDF report and pipe it to the response stream.
 */
async function generatePDF(apk, report, outputStream) {
  const doc = new PDFDocument({
    size: 'A4',
    margin: 0,
    info: {
      Title: `CyberShield Report — ${apk.originalName}`,
      Author: 'CyberShield Platform',
      Subject: 'APK Security Analysis',
    },
  });

  doc.pipe(outputStream);

  // ── Cover Page ──────────────────────────────────────────────────────────────
  doc.rect(0, 0, doc.page.width, doc.page.height).fill('#0A0E1A');

  // Accent bar
  doc.rect(0, 0, 6, doc.page.height).fill(COLORS.primary);

  // Header band
  doc.rect(0, 0, doc.page.width, 120).fill('#0D1526');

  doc.fontSize(28).fillColor(COLORS.primary).font('Helvetica-Bold').text('CYBERSHIELD', 30, 35);
  doc.fontSize(11).fillColor(COLORS.muted).font('Helvetica').text('Automated APK Security Analysis Platform', 30, 68);
  doc.fontSize(9).fillColor(COLORS.muted).text('CONFIDENTIAL SECURITY REPORT', 30, 86);

  // Date / page info (top right)
  const dateStr = new Date(apk.uploadDate).toLocaleDateString('en-IN', {
    year: 'numeric', month: 'long', day: 'numeric',
  });
  doc.fontSize(9).fillColor(COLORS.muted).text(`Generated: ${dateStr}`, 0, 50, { align: 'right', width: doc.page.width - 30 });

  // APK Name
  doc.fontSize(22).fillColor(COLORS.white).font('Helvetica-Bold').text(apk.originalName, 30, 155, { width: 400 });
  if (apk.packageName) {
    doc.fontSize(11).fillColor(COLORS.muted).font('Helvetica').text(apk.packageName, 30, 183);
  }

  // Risk score badge
  const score = report.securityScore ?? report.ruleBasedScore ?? 0;
  const scoreColor = riskColor(score);
  const scoreLabel = riskLabel(score);
  doc.rect(30, 215, 180, 80).fill('#131929');
  doc.rect(30, 215, 4, 80).fill(scoreColor);
  doc.fontSize(10).fillColor(COLORS.muted).font('Helvetica').text('RISK SCORE', 44, 225);
  doc.fontSize(44).fillColor(scoreColor).font('Helvetica-Bold').text(`${score}`, 44, 238);
  doc.fontSize(10).fillColor(scoreColor).font('Helvetica-Bold').text(scoreLabel, 44, 283);

  // Analysis metadata
  const meta = [
    ['Status', apk.status.toUpperCase()],
    ['Rule-Based Score', `${report.ruleBasedScore ?? 'N/A'}`],
    ['CVSS Score', `${report.cvssScore ?? 'N/A'}`],
    ['File Size', apk.fileSize ? `${(apk.fileSize / 1024 / 1024).toFixed(2)} MB` : 'N/A'],
    ['Category', (apk.category || 'unknown').toUpperCase()],
    ['Analysis Date', new Date(report.createdAt).toLocaleDateString()],
  ];

  let mx = 240, my = 215;
  for (const [label, val] of meta) {
    doc.rect(mx, my, 310, 26).fill('#131929');
    doc.fontSize(8).fillColor(COLORS.muted).font('Helvetica').text(label, mx + 10, my + 7);
    doc.fontSize(9).fillColor(COLORS.white).font('Helvetica-Bold').text(val, mx + 140, my + 7);
    my += 28;
  }

  // Divider
  doc.moveTo(30, 380).lineTo(doc.page.width - 30, 380).strokeColor(COLORS.border).lineWidth(1).stroke();

  // Executive Summary
  sectionTitle(doc, 'Executive Summary', 395);
  const summary = report.executiveSummary || report.llmAssessment?.substring(0, 500) || 'No executive summary available.';
  doc.fontSize(10).fillColor(COLORS.text).font('Helvetica').text(summary.substring(0, 600), 30, 420, {
    width: doc.page.width - 60,
    lineGap: 4,
  });

  // Threat Overview stats row
  const threats = [
    { label: 'Dangerous Perms', val: (report.permissions || []).filter(p => p.severity === 'dangerous').length, color: COLORS.danger },
    { label: 'Behaviors', val: (report.behaviors || []).length, color: COLORS.warning },
    { label: 'Hardcoded Secrets', val: (report.hardcodedSecrets || []).length, color: COLORS.orange },
    { label: 'Network Calls', val: (report.networkCalls || []).length, color: COLORS.primary },
  ];
  const tw = (doc.page.width - 60) / 4;
  threats.forEach((t, i) => {
    const tx = 30 + i * tw;
    const ty = doc.page.height - 140;
    doc.rect(tx + 2, ty, tw - 8, 70).fill('#131929');
    doc.rect(tx + 2, ty, tw - 8, 3).fill(t.color);
    doc.fontSize(26).fillColor(t.color).font('Helvetica-Bold').text(`${t.val}`, tx + 8, ty + 12);
    doc.fontSize(8).fillColor(COLORS.muted).font('Helvetica').text(t.label, tx + 8, ty + 45);
  });

  // Footer
  drawFooter(doc, 1);

  // ── Page 2: Permissions & Behaviors ─────────────────────────────────────────
  doc.addPage();
  darkPage(doc);

  sectionTitle(doc, 'Dangerous Permissions', 40);
  const dangerousPerms = (report.permissions || []).filter(p => p.severity === 'dangerous');

  if (dangerousPerms.length === 0) {
    doc.fontSize(10).fillColor(COLORS.muted).text('No dangerous permissions detected.', 30, 65);
  } else {
    let py = 65;
    for (const perm of dangerousPerms.slice(0, 18)) {
      doc.rect(30, py, doc.page.width - 60, 22).fill('#131929');
      doc.circle(38, py + 11, 4).fill(COLORS.danger);
      doc.fontSize(9).fillColor(COLORS.white).font('Helvetica-Bold').text(perm.name, 50, py + 7);
      if (perm.description) {
        doc.fontSize(8).fillColor(COLORS.muted).font('Helvetica').text(perm.description, 280, py + 7, { width: 260 });
      }
      py += 26;
    }
    if (dangerousPerms.length > 18) {
      doc.fontSize(8).fillColor(COLORS.muted).text(`…and ${dangerousPerms.length - 18} more`, 30, py + 4);
    }
  }

  // Behaviors table
  const behaviorsY = Math.min(65 + dangerousPerms.slice(0, 18).length * 26 + 40, 450);
  sectionTitle(doc, 'Suspicious Behaviors', behaviorsY);

  const behaviors = report.behaviors || [];
  if (behaviors.length === 0) {
    doc.fontSize(10).fillColor(COLORS.muted).text('No suspicious behaviors detected.', 30, behaviorsY + 25);
  } else {
    let by = behaviorsY + 25;
    // Header row
    doc.rect(30, by, doc.page.width - 60, 20).fill('#1E2D4A');
    doc.fontSize(8).fillColor(COLORS.primary).font('Helvetica-Bold')
      .text('TYPE', 40, by + 6)
      .text('DESCRIPTION', 130, by + 6)
      .text('SEVERITY', 440, by + 6);
    by += 22;

    for (const b of behaviors.slice(0, 12)) {
      doc.rect(30, by, doc.page.width - 60, 22).fill('#131929');
      const sc = b.severity === 'critical' ? COLORS.danger : b.severity === 'high' ? COLORS.orange : b.severity === 'medium' ? COLORS.warning : COLORS.success;
      doc.fontSize(8).fillColor(COLORS.muted).font('Helvetica').text(b.type || 'suspicious', 40, by + 7, { width: 80 });
      doc.fontSize(8).fillColor(COLORS.text).text((b.description || '').substring(0, 90), 130, by + 7, { width: 300 });
      doc.rect(440, by + 5, 60, 14).fill(sc + '33');
      doc.fontSize(7).fillColor(sc).font('Helvetica-Bold').text((b.severity || 'medium').toUpperCase(), 445, by + 8);
      by += 24;
    }
  }

  drawFooter(doc, 2);

  // ── Page 3: Secrets, Certs, Network, AI Assessment ────────────────────────
  doc.addPage();
  darkPage(doc);

  sectionTitle(doc, 'Hardcoded Secrets', 40);
  const secrets = report.hardcodedSecrets || [];
  if (secrets.length === 0) {
    doc.fontSize(10).fillColor(COLORS.success).text('✓ No hardcoded secrets detected.', 30, 65);
  } else {
    let sy = 65;
    for (const s of secrets.slice(0, 10)) {
      doc.rect(30, sy, doc.page.width - 60, 24).fill('#131929');
      doc.rect(30, sy, 3, 24).fill(COLORS.orange);
      doc.fontSize(8).fillColor(COLORS.orange).font('Helvetica-Bold').text(s.type || 'SECRET', 40, sy + 4);
      doc.fontSize(8).fillColor(COLORS.muted).font('Helvetica').text(
        (s.value || '').substring(0, 60) + (s.location ? ` — ${s.location}` : ''), 110, sy + 4, { width: 420 }
      );
      sy += 27;
    }
  }

  // Certificate Info
  const certY = Math.min(65 + secrets.slice(0, 10).length * 27 + 40, 320);
  sectionTitle(doc, 'Certificate Analysis', certY);
  const cert = report.certificateInfo || {};
  const certFields = [
    ['Issuer', cert.issuer || 'N/A'],
    ['Subject', cert.subject || 'N/A'],
    ['Valid From', cert.validFrom || 'N/A'],
    ['Valid To', cert.validTo || 'N/A'],
    ['Fingerprint', (cert.fingerprint || 'N/A').substring(0, 50)],
  ];
  let cy = certY + 25;
  for (const [label, value] of certFields) {
    doc.fontSize(8).fillColor(COLORS.muted).font('Helvetica').text(label + ':', 30, cy);
    doc.fontSize(8).fillColor(COLORS.text).text(value, 130, cy);
    cy += 16;
  }
  if ((cert.issues || []).length > 0) {
    cy += 6;
    doc.fontSize(9).fillColor(COLORS.danger).font('Helvetica-Bold').text('Certificate Issues:', 30, cy);
    cy += 14;
    for (const issue of cert.issues) {
      doc.fontSize(8).fillColor(COLORS.warning).font('Helvetica').text(`⚠ ${issue}`, 40, cy);
      cy += 14;
    }
  }

  // AI Assessment
  const aiY = Math.min(cy + 30, 520);
  sectionTitle(doc, 'AI Threat Assessment', aiY);
  const assessment = report.llmAssessment || 'No AI assessment available.';
  doc.rect(30, aiY + 22, doc.page.width - 60, 4).fill(COLORS.primary);
  doc.rect(30, aiY + 26, doc.page.width - 60, 160).fill('#131929');
  doc.rect(30, aiY + 26, 3, 160).fill(COLORS.primary);
  doc.fontSize(9).fillColor(COLORS.text).font('Helvetica').text(
    assessment.substring(0, 800),
    42, aiY + 35,
    { width: doc.page.width - 80, lineGap: 4 }
  );

  drawFooter(doc, 3);

  // ── Page 4: Recommendations & Appendix ──────────────────────────────────────
  doc.addPage();
  darkPage(doc);

  sectionTitle(doc, 'Recommendations & Mitigations', 40);
  const recs = report.recommendations || getDefaultRecommendations(report);
  let ry = 65;
  for (let i = 0; i < Math.min(recs.length, 12); i++) {
    doc.rect(30, ry, doc.page.width - 60, 28).fill('#131929');
    doc.circle(45, ry + 14, 9).fill(COLORS.primary + '33');
    doc.fontSize(8).fillColor(COLORS.primary).font('Helvetica-Bold').text(`${i + 1}`, 42, ry + 10);
    doc.fontSize(9).fillColor(COLORS.text).font('Helvetica').text(recs[i], 62, ry + 9, { width: 480 });
    ry += 32;
  }

  // Appendix: raw stats
  sectionTitle(doc, 'Appendix — Statistical Summary', ry + 20);
  const appRows = [
    ['Total Permissions', (report.permissions || []).length],
    ['Dangerous Permissions', (report.permissions || []).filter(p => p.severity === 'dangerous').length],
    ['Normal Permissions', (report.permissions || []).filter(p => p.severity !== 'dangerous').length],
    ['Suspicious Behaviors', (report.behaviors || []).length],
    ['Critical Behaviors', (report.behaviors || []).filter(b => b.severity === 'critical').length],
    ['API Calls Analyzed', (report.apis || []).length],
    ['Network Calls', (report.networkCalls || []).length],
    ['Suspicious Network Calls', (report.networkCalls || []).filter(n => n.suspicious).length],
    ['Hardcoded Secrets', (report.hardcodedSecrets || []).length],
    ['Rule-Based Score', report.ruleBasedScore ?? 'N/A'],
    ['AI Security Score', report.securityScore ?? 'N/A'],
    ['CVSS Score', report.cvssScore ?? 'N/A'],
  ];

  let ay = ry + 45;
  const colW = (doc.page.width - 60) / 2;
  appRows.forEach(([label, val], idx) => {
    const col = idx % 2;
    const row = Math.floor(idx / 2);
    const ax = 30 + col * colW;
    const rowY = ay + row * 24;
    doc.rect(ax + 2, rowY, colW - 8, 20).fill('#131929');
    doc.fontSize(8).fillColor(COLORS.muted).font('Helvetica').text(label, ax + 10, rowY + 6);
    doc.fontSize(8).fillColor(COLORS.white).font('Helvetica-Bold').text(`${val}`, ax + colW - 50, rowY + 6);
  });

  drawFooter(doc, 4);

  doc.end();
}

// ── Helpers ────────────────────────────────────────────────────────────────────

function darkPage(doc) {
  doc.rect(0, 0, doc.page.width, doc.page.height).fill('#0A0E1A');
  doc.rect(0, 0, 6, doc.page.height).fill(COLORS.primary);
}

function sectionTitle(doc, title, y) {
  doc.fontSize(13).fillColor(COLORS.primary).font('Helvetica-Bold').text(title, 30, y);
  doc.moveTo(30, y + 18).lineTo(doc.page.width - 30, y + 18).strokeColor(COLORS.border).lineWidth(0.5).stroke();
}

function drawFooter(doc, pageNum) {
  const y = doc.page.height - 30;
  doc.moveTo(30, y - 8).lineTo(doc.page.width - 30, y - 8).strokeColor(COLORS.border).lineWidth(0.5).stroke();
  doc.fontSize(7).fillColor(COLORS.muted).font('Helvetica')
    .text('CyberShield — Automated APK Malware Analysis | CONFIDENTIAL', 30, y - 2)
    .text(`Page ${pageNum}`, 0, y - 2, { align: 'right', width: doc.page.width - 30 });
}

function getDefaultRecommendations(report) {
  const recs = [];
  const dangerousPerms = (report.permissions || []).filter(p => p.severity === 'dangerous');
  if (dangerousPerms.length > 0) {
    recs.push('Review and remove unnecessary dangerous permissions, especially SMS and location access.');
  }
  if ((report.hardcodedSecrets || []).length > 0) {
    recs.push('Remove all hardcoded API keys, credentials, and secrets from the source code.');
    recs.push('Use secure vault solutions (Android Keystore, environment variables) for secret management.');
  }
  if ((report.certificateInfo?.issues || []).length > 0) {
    recs.push('Fix certificate issues and ensure the app is signed with a valid production certificate.');
  }
  recs.push('Enable ProGuard/R8 code obfuscation to prevent reverse engineering.');
  recs.push('Implement certificate pinning to prevent man-in-the-middle attacks.');
  recs.push('Use Android SafetyNet / Play Integrity API for device integrity checks.');
  recs.push('Audit all third-party SDKs and libraries for known vulnerabilities (CVE check).');
  recs.push('Encrypt all sensitive data stored on device using Android Keystore.');
  recs.push('Implement proper input validation and sanitization to prevent injection attacks.');
  recs.push('Set appropriate export=false for all components not intended for external access.');
  return recs;
}

module.exports = { generatePDF };