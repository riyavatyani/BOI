const express = require("express");
const router = express.Router();
const multer = require("multer");
const path = require("path");
const fs = require("fs").promises;
const { v4: uuidv4 } = require("uuid");

const Apk = require("../models/Apk");
const { runAnalysis } = require('../services/analyzer');

// ─── CONFIG ───────────────────────────────────────────────
const UPLOAD_DIR = process.env.UPLOADS_DIR || "./uploads";
const MAX_SIZE = parseInt(process.env.MAX_FILE_SIZE_MB || "100") * 1024 * 1024;

(async () => {
  try {
    await fs.mkdir(UPLOAD_DIR, { recursive: true });
  } catch (err) {
    console.error("Failed to create upload directory:", err);
    process.exit(1);
  }
})();

// ─── MULTER CONFIG ────────────────────────────────────────
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => {
    const uniqueName = `${Date.now()}-${uuidv4().slice(0, 8)}${path.extname(file.originalname)}`;
    cb(null, uniqueName);
  },
});

const fileFilter = (req, file, cb) => {
  const ext = path.extname(file.originalname).toLowerCase();
  if (ext !== ".apk") {
    return cb(new Error("Only APK files are allowed"), false);
  }
  cb(null, true);
};

const upload = multer({ storage, fileFilter, limits: { fileSize: MAX_SIZE } });

// ─── ERROR HANDLER ──────────────────────────────────────
const handleMulterError = (err, req, res, next) => {
  if (err instanceof multer.MulterError) {
    const messages = {
      LIMIT_FILE_SIZE: `File too large. Max size: ${MAX_SIZE / 1024 / 1024}MB`,
      LIMIT_UNEXPECTED_FILE: "Unexpected field name. Use 'apk' field.",
    };
    return res.status(413).json({
      success: false,
      error: { message: messages[err.code] || err.message, code: err.code },
    });
  }
  if (err) {
    return res.status(400).json({
      success: false,
      error: { message: err.message, code: "INVALID_FILE" },
    });
  }
  next();
};

// ─── RESPONSE HELPERS ───────────────────────────────────
const formatSuccess = (data, meta = {}) => ({
  success: true,
  data,
  meta: { timestamp: new Date().toISOString(), ...meta },
});

const formatError = (message, code = "INTERNAL_ERROR", status = 500) => ({
  success: false,
  error: { message, code },
  status,
});

// ─── POST /api/upload ─────────────────────────────────────
router.post("/", upload.single("apk"), handleMulterError, async (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({
        success: false,
        error: { message: "No APK file uploaded", code: "MISSING_FILE" },
        hint: "Send file with field name 'apk' in multipart/form-data",
      });
    }

    // FIX #1 (effect): progress: 0 now actually persists because the schema
    // field exists. Previously this value was silently discarded by Mongoose.
    const apk = await Apk.create({
      filename: req.file.filename,
      originalName: req.file.originalname,
      filePath: req.file.path,
      fileSize: req.file.size,
      status: "uploaded",
      progress: 0,
      uploadDate: new Date(),
    });

    console.log(`📤 Upload created: ${apk._id} - ${apk.originalName}`);

    setTimeout(() => {
      console.log(`🚀 Starting real analysis for ${apk._id}`);
      runAnalysis(apk).catch(async (err) => {
        console.error(`❌ Analysis failed for ${apk._id}:`, err);
        try {
          await Apk.findByIdAndUpdate(apk._id, {
            status: "failed",
            errorMessage: err.message,
          });
        } catch (dbErr) {
          console.error("Failed to update DB with error status:", dbErr);
        }
      });
    }, 100);

    return res.status(202).json(formatSuccess({
      uploadId: apk._id,
      filename: apk.originalName,
      fileSize: formatBytes(apk.fileSize),
      status: "uploaded",
      progress: 0,
      estimatedTime: "2-5 minutes",
      links: {
        self: `/api/upload/${apk._id}`,
        status: `/api/upload/${apk._id}/progress`,
        report: `/api/report/${apk._id}`,
      },
      timestamps: {
        uploadedAt: apk.uploadDate,
        startedAt: null,
        completedAt: null,
      },
    }, { message: "APK uploaded successfully. Analysis is being processed." }));

  } catch (err) {
    console.error("Upload Error:", err);
    if (req.file?.path) {
      await fs.unlink(req.file.path).catch(() => {});
    }
    return res.status(500).json(formatError("Upload failed. Please try again."));
  }
});

// ─── GET /api/upload/:id ──────────────────────────────────
router.get("/:id", async (req, res) => {
  try {
    const apk = await Apk.findById(req.params.id)
      .select("-filePath -__v")
      .lean();

    if (!apk) {
      return res.status(404).json(formatError("Upload not found", "NOT_FOUND", 404));
    }

    return res.json(formatSuccess({
      ...apk,
      fileSize: formatBytes(apk.fileSize),
      statusLabel: getStatusLabel(apk.status),
      isComplete: ["complete", "failed"].includes(apk.status),
      links: {
        report: `/api/report/${apk._id}`,
        download: apk.status === "complete" ? `/api/report/${apk._id}/pdf` : null,
      },
    }));

  } catch (err) {
    if (err.name === "CastError") {
      return res.status(400).json(formatError("Invalid upload ID format", "INVALID_ID", 400));
    }
    return res.status(500).json(formatError("Failed to retrieve upload"));
  }
});

// ─── GET /api/upload/:id/progress ─────────────────────────
router.get("/:id/progress", async (req, res) => {
  try {
    const apk = await Apk.findById(req.params.id)
      .select("status progress errorMessage analysisStartedAt analysisCompletedAt riskScore")
      .lean();

    if (!apk) {
      return res.status(404).json(formatError("Not found", "NOT_FOUND", 404));
    }

    console.log("📊 PROGRESS CHECK:", {
      id: apk._id.toString().slice(-6),
      status: apk.status,
      progress: apk.progress,   // will now be a real number, not undefined
    });

    // FIX #3: getAnalysisPhase used to return a hardcoded progress of 10 for
    // the entire 'running' state, which meant the bar was glued at 10% from
    // start to finish regardless of what hack.py was actually doing.
    //
    // The fix is two-part:
    //   a) analyzer.js (FIX #2) now writes real progress values to MongoDB
    //      at each analysis stage (decode → smali → strings → score → save).
    //   b) Here, we ALWAYS prefer apk.progress from the DB.
    //      getAnalysisPhase is now only used for its label/step metadata;
    //      its hardcoded `progress` fallback is only used when the DB value
    //      is genuinely absent (e.g. the very first instant after upload
    //      before analyzer.js has run at all).
    const phase = getAnalysisPhase(apk.status);

    // Use the real DB value. Only fall back to the phase default when the DB
    // value is undefined/null — which should only happen on legacy documents
    // created before the schema fix.
    const progress = (apk.progress != null) ? apk.progress : phase.progress;

    const duration = apk.analysisCompletedAt && apk.analysisStartedAt
      ? Math.round((apk.analysisCompletedAt - apk.analysisStartedAt) / 1000)
      : null;

    return res.json(formatSuccess({
      status: apk.status,
      statusLabel: phase.label,
      progress,                  // real value from DB
      phase: {
        ...phase,
        progress,                // keep phase.progress in sync so the frontend has one source of truth
      },
      riskScore: apk.riskScore || null,
      error: apk.errorMessage || null,
      duration: duration ? `${duration}s` : null,
      isComplete: apk.status === "complete",
      isFailed: apk.status === "failed",
    }));

  } catch (err) {
    if (err.name === "CastError") {
      return res.status(400).json(formatError("Invalid ID format", "INVALID_ID", 400));
    }
    return res.status(500).json(formatError(err.message));
  }
});

// ─── HELPERS ──────────────────────────────────────────────
function formatBytes(bytes) {
  if (bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
}

function getStatusLabel(status) {
  const labels = {
    uploaded: "Uploaded",
    queued:   "In Queue",
    running:  "Analyzing",
    complete: "Complete",
    failed:   "Failed",
  };
  return labels[status] || status || "Unknown";
}

// FIX #3: This function now only provides label/step metadata.
// The `progress` value here is a last-resort fallback — the real progress
// always comes from apk.progress written by analyzer.js.
function getAnalysisPhase(status) {
  const phases = {
    uploaded: { step: 0, label: "Uploaded",  progress: 0   },
    queued:   { step: 0, label: "Queued",    progress: 0   },
    running:  { step: 1, label: "Analyzing", progress: 10  },  // fallback only
    complete: { step: 6, label: "Complete",  progress: 100 },
    failed:   { step: -1, label: "Failed",   progress: 0   },
  };

  if (!phases[status]) {
    console.warn(`⚠️ Unknown status: "${status}"`);
  }

  return phases[status] || { step: 0, label: `Unknown (${status || 'null'})`, progress: 0 };
}

module.exports = router;