const express = require("express");
const router = express.Router();
const multer = require("multer");
const path = require("path");
const fs = require("fs").promises;
const { v4: uuidv4 } = require("uuid");

const Apk = require("../models/Apk");

// ─── SAFE IMPORT: analyzer service ───────────────────────
let runAnalysis;
try {
  const analyzer = require("../services/analyzer");
  runAnalysis = analyzer.runAnalysis;
  if (typeof runAnalysis !== 'function') throw new Error("runAnalysis not exported");
  console.log("✅ Analyzer service loaded");
} catch (err) {
  console.warn("⚠️  Analyzer service not found, using mock analyzer");
  console.warn("   Error:", err.message);
  
  // Mock analyzer that simulates progress
  runAnalysis = async (apk) => {
    console.log(`[MOCK] Starting analysis for ${apk.originalName} (ID: ${apk._id})`);
    
    const updates = [
      { status: "processing", progress: 10, delay: 1000 },
      { status: "static", progress: 30, delay: 2000 },
      { status: "dynamic", progress: 50, delay: 2000 },
      { status: "scoring", progress: 70, delay: 1500 },
      { status: "ai", progress: 85, delay: 1500 },
      { status: "completed", progress: 100, delay: 1000 },
    ];
    
    for (const update of updates) {
      await new Promise(r => setTimeout(r, update.delay));
      
      const updateData = {
        status: update.status,
        progress: update.progress,
      };
      
      if (update.status === "processing") {
        updateData.analysisStartedAt = new Date();
      }
      if (update.status === "completed") {
        updateData.analysisCompletedAt = new Date();
        updateData.riskScore = 65;
        updateData.category = "Trojan";
      }
      
      await Apk.findByIdAndUpdate(apk._id, updateData);
      console.log(`[MOCK] ${apk._id} → ${update.status} (${update.progress}%)`);
    }
    
    console.log(`[MOCK] ✅ Analysis complete for ${apk.originalName}`);
  };
}

// ─── CONFIG ───────────────────────────────────────────────
const UPLOAD_DIR = process.env.UPLOADS_DIR || "./uploads";
const MAX_SIZE = parseInt(process.env.MAX_FILE_SIZE_MB || "100") * 1024 * 1024;

// Ensure upload directory exists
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

const upload = multer({
  storage,
  fileFilter,
  limits: { fileSize: MAX_SIZE },
});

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

    const apk = await Apk.create({
      filename: req.file.filename,
      originalName: req.file.originalname,
      filePath: req.file.path,
      fileSize: req.file.size,
      status: "queued",
      progress: 0,
      uploadDate: new Date(),
    });

    console.log(`📤 Upload created: ${apk._id} - ${apk.originalName}`);

    // Start analysis (non-blocking)
    setTimeout(() => {
      console.log(`🚀 Starting analysis for ${apk._id}`);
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
      status: "queued",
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
      isComplete: ["completed", "failed"].includes(apk.status),
      links: {
        report: `/api/report/${apk._id}`,
        download: apk.status === "completed" ? `/api/report/${apk._id}/pdf` : null,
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

    // ⭐ DEBUG: Log what we found
    console.log("📊 PROGRESS CHECK:", {
      id: apk._id.toString().slice(-6),
      status: apk.status,
      progress: apk.progress,
      hasStartedAt: !!apk.analysisStartedAt,
    });

    const phase = getAnalysisPhase(apk.status);
    const duration = apk.analysisCompletedAt && apk.analysisStartedAt
      ? Math.round((apk.analysisCompletedAt - apk.analysisStartedAt) / 1000)
      : null;

    return res.json(formatSuccess({
      status: apk.status,
      statusLabel: phase.label,
      progress: apk.progress !== undefined ? apk.progress : phase.progress,
      phase: phase,
      riskScore: apk.riskScore || null,
      error: apk.errorMessage || null,
      duration: duration ? `${duration}s` : null,
      isComplete: apk.status === "completed",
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
    queued: "In Queue",
    processing: "Analyzing",
    static: "Static Analysis",
    dynamic: "Dynamic Analysis",
    scoring: "Risk Scoring",
    ai: "AI Report Generation",
    completed: "Complete",
    failed: "Failed",
  };
  return labels[status] || status || "Unknown";
}

function getAnalysisPhase(status) {
  const phases = {
    queued: { step: 0, label: "Queued", progress: 0 },
    processing: { step: 1, label: "Initializing", progress: 10 },
    static: { step: 2, label: "Static Analysis", progress: 30 },
    dynamic: { step: 3, label: "Dynamic Analysis", progress: 50 },
    scoring: { step: 4, label: "Risk Scoring", progress: 70 },
    ai: { step: 5, label: "AI Report Generation", progress: 85 },
    completed: { step: 6, label: "Complete", progress: 100 },
    failed: { step: -1, label: "Failed", progress: 0 },
  };
  
  if (!phases[status]) {
    console.warn(`⚠️ Unknown status: "${status}"`);
  }
  
  return phases[status] || { step: 0, label: `Unknown (${status || 'null'})`, progress: 0 };
}

module.exports = router;