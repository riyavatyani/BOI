const express = require("express");
const router = express.Router();

const Apk = require("../models/Apk");
const Report = require("../models/Report");
const { generatePDF } = require("../services/pdfGenerator");

// ─── HELPERS ──────────────────────────────────────────────

const formatError = (message, code = "INTERNAL_ERROR", status = 500) => ({
  success: false,
  error: { message, code },
  status,
});

const formatSuccess = (data, meta = {}) => ({
  success: true,
  data,
  meta: {
    timestamp: new Date().toISOString(),
    ...meta,
  },
});

const sanitizeFilename = (name) => 
  name.replace(/[^a-zA-Z0-9.-]/g, "_").replace(".apk", "");

// ─── COMPARE REPORTS ──────────────────────────────────────

router.get("/compare", async (req, res) => {
  try {
    const { ids } = req.query;
    
    if (!ids) {
      return res.status(400).json(
        formatError("Provide report IDs as 'ids' query param (comma-separated)", "MISSING_IDS", 400)
      );
    }

    const idList = ids.split(",").slice(0, 3); // Max 3 comparisons
    if (idList.length < 2) {
      return res.status(400).json(
        formatError("Provide at least 2 IDs to compare", "INSUFFICIENT_IDS", 400)
      );
    }

    const results = await Promise.all(
      idList.map(async (id) => {
        const [apk, report] = await Promise.all([
          Apk.findById(id).select("-filePath").lean(),
          Report.findOne({ apkId: id }).lean(),
        ]);
        return { apk, report, id };
      })
    );

    const missing = results.filter((r) => !r.apk || !r.report);
    if (missing.length > 0) {
      return res.status(404).json(
        formatError(
          `Reports not found for IDs: ${missing.map((m) => m.id).join(", ")}`,
          "NOT_FOUND",
          404
        )
      );
    }

    // Compute comparison metrics
    const comparison = {
      riskScores: results.map((r) => ({
        id: r.id,
        name: r.apk.originalName,
        score: r.report.riskScore || 0,
        category: r.report.category || "Unknown",
      })),
      permissionsOverlap: computeOverlap(
        results.map((r) => r.report.permissions?.dangerous || [])
      ),
      commonThreats: findCommonThreats(results.map((r) => r.report)),
      differences: extractDifferences(results),
    };

    return res.json(formatSuccess(results, { comparison }));
  } catch (err) {
    console.error("Compare Error:", err);
    return res.status(500).json(formatError(err.message));
  }
});

// ─── REPORT STATUS ────────────────────────────────────────

router.get("/:id/status", async (req, res) => {
  try {
    const apk = await Apk.findById(req.params.id).select(
      "status riskScore category analysisStartedAt analysisCompletedAt progress"
    );

    if (!apk) {
      return res.status(404).json(formatError("APK not found", "NOT_FOUND", 404));
    }

    const phase = getAnalysisPhase(apk.status);
    const duration = apk.analysisCompletedAt && apk.analysisStartedAt
      ? Math.round((apk.analysisCompletedAt - apk.analysisStartedAt) / 1000)
      : null;

    return res.json(
      formatSuccess({
        id: apk._id,
        status: apk.status,
        statusLabel: phase.label,
        progress: apk.progress || phase.progress,
        riskScore: apk.riskScore,
        category: apk.category,
        duration: duration ? `${duration}s` : null,
        timestamps: {
          started: apk.analysisStartedAt,
          completed: apk.analysisCompletedAt,
        },
        isComplete: apk.status === "completed",
        isFailed: apk.status === "failed",
      })
    );
  } catch (err) {
    if (err.name === "CastError") {
      return res.status(400).json(formatError("Invalid ID format", "INVALID_ID", 400));
    }
    return res.status(500).json(formatError(err.message));
  }
});

// ─── GET FULL REPORT ──────────────────────────────────────

router.get("/:id", async (req, res) => {
  try {
    const apk = await Apk.findById(req.params.id)
      .select("-filePath -__v")
      .lean();

    if (!apk) {
      return res.status(404).json(formatError("APK not found", "NOT_FOUND", 404));
    }

    const report = await Report.findOne({ apkId: apk._id })
      .select("-__v")
      .lean();

    if (!report) {
      return res.status(202).json(
        formatSuccess(
          {
            apk: {
              ...apk,
              fileSize: formatBytes(apk.fileSize),
            },
            report: null,
          },
          {
            message: "Analysis in progress",
            status: apk.status,
            progress: apk.progress || 0,
            retryAfter: 5,
          }
        )
      );
    }

    // Enrich report with computed fields
    const enrichedReport = {
      ...report,
      riskLevel: getRiskLevel(report.riskScore),
      riskColor: getRiskColor(report.riskScore),
      summary: generateExecutiveSummary(report),
      stats: {
        totalPermissions: report.permissions?.all?.length || 0,
        dangerousPermissions: report.permissions?.dangerous?.length || 0,
        suspiciousApis: report.apis?.suspicious?.length || 0,
        networkEndpoints: report.network?.endpoints?.length || 0,
        hardcodedSecrets: report.secrets?.length || 0,
        certificateIssues: report.certificate?.issues?.length || 0,
      },
    };

    return res.json(
      formatSuccess(
        {
          apk: {
            ...apk,
            fileSize: formatBytes(apk.fileSize),
            uploadDate: apk.uploadDate,
          },
          report: enrichedReport,
        },
        {
          links: {
            self: `/api/report/${apk._id}`,
            pdf: `/api/report/${apk._id}/pdf`,
            json: `/api/report/${apk._id}/json`,
            compare: `/api/report/compare?ids=${apk._id}`,
          },
        }
      )
    );
  } catch (err) {
    if (err.name === "CastError") {
      return res.status(400).json(formatError("Invalid ID format", "INVALID_ID", 400));
    }
    console.error("Report Error:", err);
    return res.status(500).json(formatError(err.message));
  }
});

// ─── DOWNLOAD PDF ─────────────────────────────────────────

router.get("/:id/pdf", async (req, res) => {
  try {
    const apk = await Apk.findById(req.params.id);
    if (!apk) {
      return res.status(404).json(formatError("APK not found", "NOT_FOUND", 404));
    }

    const report = await Report.findOne({ apkId: apk._id });
    if (!report) {
      return res.status(404).json(formatError("Report not yet available", "PENDING", 404));
    }

    const filename = `CyberShield_${sanitizeFilename(apk.originalName)}_Report.pdf`;

    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    res.setHeader("X-Report-Id", apk._id.toString());
    res.setHeader("X-Generated-At", new Date().toISOString());

    await generatePDF(apk, report, res);
  } catch (err) {
    console.error("PDF Generation Error:", err);
    // If headers already sent, can't send JSON
    if (!res.headersSent) {
      return res.status(500).json(formatError("PDF generation failed", "PDF_ERROR"));
    }
  }
});

// ─── DOWNLOAD JSON ────────────────────────────────────────

router.get("/:id/json", async (req, res) => {
  try {
    const apk = await Apk.findById(req.params.id).lean();
    if (!apk) {
      return res.status(404).json(formatError("APK not found", "NOT_FOUND", 404));
    }

    const report = await Report.findOne({ apkId: apk._id }).lean();
    if (!report) {
      return res.status(404).json(formatError("Report not yet available", "PENDING", 404));
    }

    const filename = `CyberShield_${sanitizeFilename(apk.originalName)}_Report.json`;

    res.setHeader("Content-Type", "application/json");
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);

    return res.json(formatSuccess({ apk, report }));
  } catch (err) {
    if (err.name === "CastError") {
      return res.status(400).json(formatError("Invalid ID format", "INVALID_ID", 400));
    }
    return res.status(500).json(formatError(err.message));
  }
});

// ─── UTILITY FUNCTIONS ────────────────────────────────────

function formatBytes(bytes) {
  if (!bytes) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
}

function getRiskLevel(score) {
  if (score <= 30) return "Safe";
  if (score <= 60) return "Medium";
  if (score <= 80) return "High";
  return "Critical";
}

function getRiskColor(score) {
  if (score <= 30) return "#22c55e"; // green
  if (score <= 60) return "#eab308"; // yellow
  if (score <= 80) return "#f97316"; // orange
  return "#ef4444"; // red
}

function getAnalysisPhase(status) {
  const phases = {
    queued: { label: "Queued", progress: 0 },
    processing: { label: "Initializing", progress: 10 },
    static: { label: "Static Analysis", progress: 30 },
    dynamic: { label: "Dynamic Analysis", progress: 50 },
    scoring: { label: "Risk Scoring", progress: 70 },
    ai: { label: "AI Report Generation", progress: 85 },
    completed: { label: "Complete", progress: 100 },
    failed: { label: "Failed", progress: 0 },
  };
  return phases[status] || { label: "Unknown", progress: 0 };
}

function generateExecutiveSummary(report) {
  const parts = [];
  if (report.riskScore > 80) parts.push("CRITICAL RISK");
  else if (report.riskScore > 60) parts.push("HIGH RISK");
  else if (report.riskScore > 30) parts.push("MEDIUM RISK");
  else parts.push("LOW RISK");

  parts.push(`— Score ${report.riskScore}/100`);

  const threats = [];
  if (report.behaviors?.smsExfiltration) threats.push("SMS exfiltration");
  if (report.behaviors?.contactHarvesting) threats.push("contact harvesting");
  if (report.behaviors?.rootEscalation) threats.push("root escalation");
  if (report.behaviors?.dynamicLoading) threats.push("dynamic code loading");

  if (threats.length > 0) {
    parts.push(`Detected: ${threats.join(", ")}`);
  }

  return parts.join(" | ");
}

function computeOverlap(arrays) {
  if (arrays.length < 2) return [];
  const [first, ...rest] = arrays;
  return first.filter((item) => rest.every((arr) => arr.includes(item)));
}

function findCommonThreats(reports) {
  const allThreats = reports.map((r) => 
    Object.entries(r.behaviors || {})
      .filter(([, v]) => v === true)
      .map(([k]) => k)
  );
  return computeOverlap(allThreats);
}

function extractDifferences(results) {
  const diffs = [];
  for (let i = 0; i < results.length; i++) {
    for (let j = i + 1; j < results.length; j++) {
      const a = results[i].report;
      const b = results[j].report;
      diffs.push({
        pair: [results[i].id, results[j].id],
        riskDelta: (a.riskScore || 0) - (b.riskScore || 0),
        uniqueToA: (a.permissions?.dangerous || []).filter(
          (p) => !(b.permissions?.dangerous || []).includes(p)
        ),
        uniqueToB: (b.permissions?.dangerous || []).filter(
          (p) => !(a.permissions?.dangerous || []).includes(p)
        ),
      });
    }
  }
  return diffs;
}

module.exports = router;