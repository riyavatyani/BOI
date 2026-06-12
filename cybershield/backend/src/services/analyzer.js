const { PythonShell } = require('python-shell');
const path = require('path');
const fs = require('fs');
const Apk = require('../models/Apk');
const Report = require('../models/Report');
const { wsManager } = require('./websocket');
const { calculateRuleBasedScore } = require('./riskScoring');

const HACK_PY =
  process.env.HACK_PY_PATH ||
  path.resolve(__dirname, '../../scripts/hack.py');

const REPORTS_DIR =
  process.env.REPORTS_DIR ||
  path.resolve(__dirname, '../../reports');

const PKL_READER =
  path.resolve(__dirname, '../../scripts/pkl_reader.py');

if (!fs.existsSync(REPORTS_DIR)) {
  fs.mkdirSync(REPORTS_DIR, { recursive: true });
}

console.log('================================');
console.log('CyberShield Analyzer');
console.log('HACK_PY:', HACK_PY);
console.log('PKL_READER:', PKL_READER);
console.log('REPORTS_DIR:', REPORTS_DIR);
console.log('================================');

// FIX #2: Central helper that writes progress to MongoDB AND broadcasts over
// WebSocket in one call. Previously, analyzer.js never wrote `progress` to the
// DB at all — only `status` was ever updated — so every progress poll read
// `undefined` from Mongo and the frontend bar never advanced past 10%.
async function setProgress(apk, progress, message) {
  apk.progress = progress;
  await Apk.findByIdAndUpdate(apk._id, { progress });
  wsManager.broadcast(apk._id.toString(), {
    event: 'progress',
    status: apk.status,
    progress,
    message,
  });
}

/**
 * Runs hack.py on the given APK file, then reads the pkl output.
 * Progress checkpoints are persisted to MongoDB at each stage so that the
 * polling endpoint always returns an accurate value.
 */
async function runAnalysis(apk) {
  const apkId = apk._id.toString();

  try {
    // ── Stage 1: start (5%) ───────────────────────────────────────────────
    apk.status = 'running';
    apk.analysisStartedAt = new Date();
    apk.progress = 5;
    await apk.save();

    wsManager.broadcast(apkId, {
      event: 'status',
      status: 'running',
      progress: 5,
      message: 'Analysis started',
    });

    // ── Stage 2: running hack.py static analysis (5% → 70%) ──────────────
    // Progress is advanced in steps as hack.py's stderr log lines arrive,
    // giving the frontend a live view of what the analyzer is doing.
    const pklPath = await runHackPy(apk, apkId);   // apk object passed so we can update progress inside

    // ── Stage 3: parsing results (70% → 85%) ─────────────────────────────
    await setProgress(apk, 75, 'Deserializing analysis results...');
    const rawReport = await readPickle(pklPath);

    // ── Stage 4: scoring (85% → 95%) ─────────────────────────────────────
    await setProgress(apk, 85, 'Calculating risk score...');
    // FIX: guard calculateRuleBasedScore — if it throws (e.g. riskScoring.js
    // missing or rawReport shape unexpected) fall back to 0 instead of crashing.
    let ruleScore = 0;
    try {
      ruleScore = calculateRuleBasedScore(rawReport) ?? 0;
    } catch (scoreErr) {
      console.warn('calculateRuleBasedScore threw, defaulting to 0:', scoreErr.message);
    }

    // ── Stage 5: persisting report (95%) ─────────────────────────────────
    await setProgress(apk, 95, 'Saving report...');
    // FIX: wrap mapRawReport — log clearly if it throws so we see exactly
    // which field caused the crash instead of a generic 75%-stuck mystery.
    let reportData;
    try {
      reportData = mapRawReport(rawReport, apkId, ruleScore);
    } catch (mapErr) {
      console.error('mapRawReport threw:', mapErr.stack || mapErr);
      throw new Error(`mapRawReport failed: ${mapErr.message}`);
    }
    reportData.apkId = apk._id;
    await Report.findOneAndUpdate({ apkId: apk._id }, reportData, { upsert: true, new: true });

    // ── Stage 6: done (100%) ──────────────────────────────────────────────
    const finalScore = reportData.securityScore ?? ruleScore ?? 0;
    // FIX: use findByIdAndUpdate for the completion write too — safer than
    // apk.save() on a document that has been mutated across many async stages.
    await Apk.findByIdAndUpdate(apkId, {
      status: 'complete',
      analysisCompletedAt: new Date(),
      riskScore: finalScore,
      ruleBasedScore: ruleScore,
      reportPath: pklPath,
      category: scoreToCategory(finalScore),
      packageName: rawReport.package_name || rawReport.packageName || null,
      progress: 100,
    });
    apk.progress = 100; // keep in-memory ref in sync for WebSocket broadcast below

    wsManager.broadcast(apkId, {
      event: 'complete',
      status: 'complete',
      progress: 100,
      riskScore: finalScore,
      category: apk.category,
      message: 'Analysis complete',
    });

    return { success: true, apkId, riskScore: finalScore };

  } catch (err) {
    // Log the full stack so we can see exactly where it crashed.
    console.error(`Analysis failed for ${apkId}:`, err.stack || err);

    // FIX: use findByIdAndUpdate instead of apk.save() — the apk document
    // may be stale (e.g. a Mongoose version conflict) which would cause
    // apk.save() to throw a second error and swallow the original one.
    try {
      await Apk.findByIdAndUpdate(apkId, {
        status: 'failed',
        errorMessage: err.message,
      });
    } catch (dbErr) {
      console.error('Failed to persist error status to DB:', dbErr.message);
    }

    // FIX: wrap WebSocket broadcast in try/catch — if wsManager throws it
    // would prevent the outer error from propagating correctly.
    try {
      wsManager.broadcast(apkId, {
        event: 'error',
        status: 'failed',
        progress: apk.progress ?? 0,
        message: err.message,
      });
    } catch (wsErr) {
      console.error('WebSocket broadcast failed:', wsErr.message);
    }

    throw err;
  }
}

/**
 * Executes hack.py with the APK file path.
 *
 * FIX #2 (continued): runHackPy now receives the full `apk` document so it
 * can write incremental progress values as hack.py's stderr log lines arrive.
 * Previously it only received `apkFilePath` and could never update progress.
 *
 * Progress mapping (these align with what hack.py logs to stderr):
 *   "Decoding"             →  10%
 *   "Parsing AndroidManifest" → 25%
 *   "Scanning smali"       →  40%
 *   "Extracting strings"   →  55%
 *   "Extracting certificate" → 60%
 *   "Building behavioral"  →  65%
 *   "Running Gemini"       →  68%
 *   "Analysis complete"    →  70%
 */
function runHackPy(apk, apkId) {
  return new Promise((resolve, reject) => {
    const apkFilePath = apk.filePath;
    const outputDir   = REPORTS_DIR;
    const expectedPkl = path.join(outputDir, `${apkId}.pkl`);

    const PYTHON_BIN = process.env.PYTHON_PATH || 'python3';

    const options = {
      mode: 'text',
      pythonPath: PYTHON_BIN,
      pythonOptions: ['-u'],
      scriptPath: path.dirname(HACK_PY),
      args: [apkFilePath, outputDir, apkId],
    };

    // Maps a fragment of a stderr log line to a progress value.
    // Checked in order — first match wins.
    const PROGRESS_MAP = [
      { match: 'Decoding',                progress: 10, message: 'Decoding APK with apktool...' },
      { match: 'Parsing AndroidManifest', progress: 25, message: 'Parsing AndroidManifest.xml...' },
      { match: 'Scanning smali',          progress: 40, message: 'Scanning smali bytecode...' },
      { match: 'Extracting strings',      progress: 55, message: 'Extracting strings & secrets...' },
      { match: 'Extracting certificate',  progress: 60, message: 'Extracting certificate info...' },
      { match: 'Building behavioral',     progress: 65, message: 'Building behavioral graph...' },
      { match: 'Running Gemini',          progress: 68, message: 'Running AI assessment...' },
      { match: 'Analysis complete',       progress: 70, message: 'Static analysis complete.' },
    ];

    let stdout = [];
    let stderr = [];

    const pyshell = new PythonShell(path.basename(HACK_PY), options);

    pyshell.on('message', msg => {
      stdout.push(msg);
      console.log(`[hack.py] ${msg}`);
    });

    pyshell.on('stderr', msg => {
      stderr.push(msg);
      console.error(`[hack.py stderr] ${msg}`);

      // Advance progress based on which stage hack.py just logged.
      for (const entry of PROGRESS_MAP) {
        if (msg.includes(entry.match)) {
          // Fire-and-forget — we don't need to await inside an event handler.
          setProgress(apk, entry.progress, entry.message).catch(e =>
            console.warn(`[progress update warn] ${e.message}`)
          );
          break;
        }
      }
    });

    pyshell.end(err => {
      if (err) {
        return reject(new Error(`hack.py failed: ${err.message}\n${stderr.join('\n')}`));
      }

      if (fs.existsSync(expectedPkl)) {
        return resolve(expectedPkl);
      }

      const fallbackPkl = path.resolve(__dirname, '../../scripts/cybershield_report.pkl');
      if (fs.existsSync(fallbackPkl)) {
        const destPkl = path.join(REPORTS_DIR, `${apkId}.pkl`);
        fs.copyFileSync(fallbackPkl, destPkl);
        return resolve(destPkl);
      }

      reject(new Error('hack.py completed but no .pkl output found'));
    });
  });
}

/**
 * Uses pkl_reader.py to deserialize the pkl and return JSON.
 * FIX: Use text mode + manual JSON parse so stray print()/warning lines
 * from pkl_reader don't crash PythonShell (which expects pure JSON in json mode).
 * FIX: Unified pythonPath — use same PYTHON_PATH env var as runHackPy.
 */
function readPickle(pklPath) {
  return new Promise((resolve, reject) => {
    const PYTHON_BIN = process.env.PYTHON_PATH || 'python3';
    const options = {
      mode: 'text',
      pythonPath: PYTHON_BIN,
      scriptPath: path.dirname(PKL_READER),
      args: [pklPath],
    };

    const lines = [];
    const errLines = [];
    const shell = new PythonShell(path.basename(PKL_READER), options);

    shell.on('message', msg => lines.push(msg));
    shell.on('stderr',  msg => {
      errLines.push(msg);
      console.error(`[pkl_reader stderr] ${msg}`);
    });

    shell.end(err => {
      if (err) {
        return reject(new Error(
          `pkl_reader failed: ${err.message}\nstderr: ${errLines.join('\n')}`
        ));
      }

      // Find first line that is a valid JSON object/array (skip log lines).
      for (const line of lines) {
        const t = line.trim();
        if (!t.startsWith('{') && !t.startsWith('[')) continue;
        try { return resolve(JSON.parse(t)); } catch (_) {}
      }

      // Fallback: join all lines and try as one blob (pretty-printed JSON).
      try { return resolve(JSON.parse(lines.join('\n').trim())); } catch (_) {}

      reject(new Error(
        `pkl_reader returned no valid JSON.\nstdout: ${lines.join('\n')}\nstderr: ${errLines.join('\n')}`
      ));
    });
  });
}

function mapRawReport(raw, apkId, ruleScore) {
  const permissions = (raw.permissions || []).map(p => {
    if (typeof p === 'string') {
      return { name: p, severity: isDangerousPermission(p) ? 'dangerous' : 'normal', description: '' };
    }
    return { name: p.name || p, severity: p.severity || 'normal', description: p.description || '' };
  });

  const behaviors = (raw.suspicious_behaviors || raw.behaviors || []).map(b => {
    if (typeof b === 'string') return { type: 'suspicious', description: b, severity: 'medium' };
    return b;
  });

  const secrets = (raw.hardcoded_secrets || raw.secrets || []).map(s => {
    if (typeof s === 'string') return { type: 'secret', value: s, location: '' };
    return s;
  });

  return {
    permissions,
    behaviors,
    hardcodedSecrets: secrets,
    apis: raw.apis || raw.suspicious_apis || [],
    networkCalls: raw.network_calls || raw.networkCalls || [],
    certificateInfo: raw.certificate_info || raw.certificate || {},
    llmAssessment: raw.llm_assessment || raw.ai_assessment || raw.gemini_response || '',
    executiveSummary: raw.executive_summary || raw.summary || '',
    securityScore: raw.security_score ?? raw.risk_score ?? null,
    cvssScore: raw.cvss_score ?? raw.cvss ?? null,
    ruleBasedScore: ruleScore,
    recommendations: raw.recommendations || raw.mitigations || [],
    behavioralGraph: raw.behavioral_graph || raw.graph || { nodes: [], edges: [] },
    rawData: raw,
  };
}

function isDangerousPermission(perm) {
  const dangerous = [
    'READ_CONTACTS', 'WRITE_CONTACTS', 'READ_CALL_LOG', 'WRITE_CALL_LOG',
    'CAMERA', 'RECORD_AUDIO', 'READ_FINE_LOCATION', 'ACCESS_FINE_LOCATION',
    'ACCESS_COARSE_LOCATION', 'READ_SMS', 'SEND_SMS', 'RECEIVE_SMS',
    'READ_PHONE_STATE', 'CALL_PHONE', 'READ_EXTERNAL_STORAGE',
    'WRITE_EXTERNAL_STORAGE', 'GET_ACCOUNTS', 'USE_BIOMETRIC',
    'PROCESS_OUTGOING_CALLS', 'RECEIVE_MMS',
  ];
  return dangerous.some(d => perm.toUpperCase().includes(d));
}

function scoreToCategory(score) {
  if (score <= 30) return 'safe';
  if (score <= 60) return 'medium';
  if (score <= 80) return 'high';
  return 'critical';
}

module.exports = { runAnalysis };