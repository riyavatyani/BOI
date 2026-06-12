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

    const idList = ids.split(",").slice(0, 3);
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

    // FIX C: computeOverlap was called with report.permissions.dangerous which
    // doesn't exist — the schema stores permissions as a flat array of objects,
    // not {dangerous:[...], all:[...]}. Extract dangerous permission names first.
    const comparison = {
      riskScores: results.map((r) => ({
        id: r.id,
        name: r.apk.originalName,
        score: r.report.securityScore || 0,  // FIX D: was riskScore (not in Report schema)
        category: r.apk.category || "Unknown",
      })),
      permissionsOverlap: computeOverlap(
        results.map((r) =>
          (r.report.permissions || [])
            .filter((p) => p.severity === "dangerous")
            .map((p) => p.name)
        )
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
    const duration =
      apk.analysisCompletedAt && apk.analysisStartedAt
        ? Math.round((apk.analysisCompletedAt - apk.analysisStartedAt) / 1000)
        : null;

    return res.json(
      formatSuccess({
        id: apk._id,
        status: apk.status,
        statusLabel: phase.label,
        // Use real DB progress value; fall back to phase default only when null
        progress: apk.progress != null ? apk.progress : phase.progress,
        riskScore: apk.riskScore,
        category: apk.category,
        duration: duration ? `${duration}s` : null,
        timestamps: {
          started: apk.analysisStartedAt,
          completed: apk.analysisCompletedAt,
        },
        // FIX E: was `apk.status === "completed"` — the Apk schema enum value
        // is "complete" (no 'd'). This always returned false even when done,
        // so the frontend never knew the analysis had finished via this endpoint.
        isComplete: apk.status === "complete",
        isFailed:   apk.status === "failed",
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
            apk: { ...apk, fileSize: formatBytes(apk.fileSize) },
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

    // FIX F: enrichedReport.stats was reading from paths that don't exist in
    // the Report schema:
    //   report.permissions.all       → doesn't exist; permissions is a flat array
    //   report.permissions.dangerous → doesn't exist; same flat array
    //   report.apis.suspicious       → doesn't exist; apis is a flat array
    //   report.network.endpoints     → doesn't exist; field is networkCalls
    //   report.secrets               → doesn't exist; field is hardcodedSecrets
    //   report.certificate.issues    → doesn't exist; field is certificateInfo.issues
    // All of these evaluated to undefined/.length → 0 so stats were always 0.
    const dangerousPerms = (report.permissions || []).filter(
      (p) => p.severity === "dangerous"
    );
    const suspiciousApis = (report.apis || []).filter(
      (a) => a.risk === "high" || a.risk === "medium"
    );
    const suspiciousNetCalls = (report.networkCalls || []).filter(
      (n) => n.suspicious
    );

    // FIX G: generateExecutiveSummary was reading report.behaviors.smsExfiltration
    // etc. as boolean flags. The actual behaviors field is an array of objects
    // with a `type` string. Rewritten to match real schema shape.
    const enrichedReport = {
      ...report,
      riskLevel: getRiskLevel(report.securityScore),   // FIX D: was riskScore
      riskColor: getRiskColor(report.securityScore),   // FIX D: same
      summary: generateExecutiveSummary(report),
      stats: {
        totalPermissions:    (report.permissions || []).length,
        dangerousPermissions: dangerousPerms.length,
        suspiciousApis:      suspiciousApis.length,
        networkEndpoints:    (report.networkCalls || []).length,
        suspiciousNetCalls:  suspiciousNetCalls.length,
        hardcodedSecrets:    (report.hardcodedSecrets || []).length,
        certificateIssues:   (report.certificateInfo?.issues || []).length,
        totalBehaviors:      (report.behaviors || []).length,
        criticalBehaviors:   (report.behaviors || []).filter(
          (b) => b.severity === "critical"
        ).length,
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
            self:    `/api/report/${apk._id}`,
            pdf:     `/api/report/${apk._id}/pdf`,
            json:    `/api/report/${apk._id}/json`,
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
  if (!score) return "Unknown";
  if (score <= 30) return "Safe";
  if (score <= 60) return "Medium";
  if (score <= 80) return "High";
  return "Critical";
}

function getRiskColor(score) {
  if (!score) return "#6b7280"; // gray for unknown
  if (score <= 30) return "#22c55e"; // green
  if (score <= 60) return "#eab308"; // yellow
  if (score <= 80) return "#f97316"; // orange
  return "#ef4444";               // red
}

// FIX E: Status values aligned to the Apk schema enum:
//   uploaded | queued | running | complete | failed
// The original had "processing", "static", "dynamic", "scoring", "ai",
// "completed" — none of which match the actual enum, so this function always
// returned { label: "Unknown", progress: 0 } for every real status except
// "queued" and "failed". Now correctly maps all real statuses.
// Note: granular phase labels (Static Analysis, Dynamic Analysis, etc.) are
// not real statuses in the Apk schema — progress values from analyzer.js
// cover that granularity now. The label here is used for display only.
function getAnalysisPhase(status) {
  const phases = {
    uploaded:  { label: "Uploaded",  progress: 0   },
    queued:    { label: "Queued",    progress: 0   },
    running:   { label: "Analyzing", progress: 10  }, // fallback only; real value from DB
    complete:  { label: "Complete",  progress: 100 },
    failed:    { label: "Failed",    progress: 0   },
  };
  return phases[status] || { label: "Unknown", progress: 0 };
}

// FIX G: Was reading boolean flags on report.behaviors (e.g.
// report.behaviors.smsExfiltration) which don't exist — behaviors is an array
// of { type, description, severity, count } objects written by analyzer.js.
// Rewritten to scan the array for matching type strings.
function generateExecutiveSummary(report) {
  const parts = [];
  const score = report.securityScore;  // FIX D: was riskScore

  if (score > 80)      parts.push("CRITICAL RISK");
  else if (score > 60) parts.push("HIGH RISK");
  else if (score > 30) parts.push("MEDIUM RISK");
  else                 parts.push("LOW RISK");

  parts.push(`— Score ${score}/100`);

  const behaviorTypes = new Set(
    (report.behaviors || []).map((b) => b.type)
  );

  const threats = [];
  if (behaviorTypes.has("sms_ops"))           threats.push("SMS exfiltration");
  if (behaviorTypes.has("contact_harvest"))   threats.push("contact harvesting");
  if (behaviorTypes.has("root_checks"))       threats.push("root escalation");
  if (behaviorTypes.has("dynamic_code_load")) threats.push("dynamic code loading");
  if (behaviorTypes.has("keylogging"))        threats.push("keylogging");
  if (behaviorTypes.has("screen_capture"))    threats.push("screen capture");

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

// FIX H: findCommonThreats was doing Object.entries(r.behaviors) treating
// behaviors as a key→boolean map. It's actually an array of objects.
// Rewritten to extract type strings from the array.
function findCommonThreats(reports) {
  const allThreats = reports.map((r) =>
    (r.behaviors || []).map((b) => b.type).filter(Boolean)
  );
  return computeOverlap(allThreats);
}

// FIX C (continued): extractDifferences was accessing report.permissions.dangerous
// (doesn't exist) instead of filtering the flat permissions array.
function extractDifferences(results) {
  const diffs = [];
  for (let i = 0; i < results.length; i++) {
    for (let j = i + 1; j < results.length; j++) {
      const a = results[i].report;
      const b = results[j].report;

      const dangerousA = (a.permissions || [])
        .filter((p) => p.severity === "dangerous")
        .map((p) => p.name);
      const dangerousB = (b.permissions || [])
        .filter((p) => p.severity === "dangerous")
        .map((p) => p.name);

      diffs.push({
        pair: [results[i].id, results[j].id],
        riskDelta: (a.securityScore || 0) - (b.securityScore || 0),  // FIX D
        uniqueToA:  dangerousA.filter((p) => !dangerousB.includes(p)),
        uniqueToB:  dangerousB.filter((p) => !dangerousA.includes(p)),
      });
    }
  }
  return diffs;
}

module.exports = router;