const { PythonShell } = require('python-shell');
const path = require('path');
const fs = require('fs');
const Apk = require('../models/Apk');
const Report = require('../models/Report');
const { wsManager } = require('./websocket');
const { calculateRuleBasedScore } = require('./riskScoring');

const HACK_PY =
  process.env.HACK_PY_PATH ||
  path.resolve(__dirname, "../../scripts/hack.py");

const REPORTS_DIR =
  process.env.REPORTS_DIR ||
  path.resolve(__dirname, "../../reports");

const PKL_READER =
  path.resolve(__dirname, "../../scripts/pkl_reader.py");

if (!fs.existsSync(REPORTS_DIR)) {
  fs.mkdirSync(REPORTS_DIR, { recursive: true });
}

console.log("================================");
console.log("CyberShield Analyzer");
console.log("HACK_PY:", HACK_PY);
console.log("PKL_READER:", PKL_READER);
console.log("REPORTS_DIR:", REPORTS_DIR);
console.log("================================");

/**
 * Runs hack.py on the given APK file, then reads the pkl output.
 */
async function runAnalysis(apk) {
  const apkId = apk._id.toString();

  try {
    // Update status to running
    apk.status = 'running';
    apk.analysisStartedAt = new Date();
    await apk.save();
    wsManager.broadcast(apkId, { event: 'status', status: 'running', message: 'Analysis started' });

    // Run hack.py
    const pklPath = await runHackPy(apk.filePath, apkId);

    wsManager.broadcast(apkId, { event: 'status', status: 'running', message: 'Parsing results...' });

    // Deserialize pkl -> JSON
    const rawReport = await readPickle(pklPath);

    // Compute rule-based score
    const ruleScore = calculateRuleBasedScore(rawReport);

    // Map raw report to schema
    const reportData = mapRawReport(rawReport, apkId, ruleScore);
    reportData.apkId = apk._id;

    // Persist report
    await Report.findOneAndUpdate({ apkId: apk._id }, reportData, { upsert: true, new: true });

    // Update APK record
    const finalScore = reportData.securityScore ?? ruleScore;
    apk.status = 'complete';
    apk.analysisCompletedAt = new Date();
    apk.riskScore = finalScore;
    apk.ruleBasedScore = ruleScore;
    apk.reportPath = pklPath;
    apk.category = scoreToCategory(finalScore);
    apk.packageName = rawReport.package_name || rawReport.packageName || null;
    await apk.save();

    wsManager.broadcast(apkId, {
      event: 'complete',
      status: 'complete',
      riskScore: finalScore,
      category: apk.category,
      message: 'Analysis complete',
    });

    return { success: true, apkId, riskScore: finalScore };
  } catch (err) {
    console.error(`Analysis failed for ${apkId}:`, err);
    apk.status = 'failed';
    apk.errorMessage = err.message;
    await apk.save();
    wsManager.broadcast(apkId, { event: 'error', status: 'failed', message: err.message });
    throw err;
  }
}

/**
 * Executes hack.py with the APK file path.
 * Expects hack.py to accept: python hack.py <apk_path> <output_dir>
 * and write <output_dir>/<uuid>.pkl
 */
function runHackPy(apkFilePath, apkId) {
  return new Promise((resolve, reject) => {
    const outputDir = REPORTS_DIR;
    const expectedPkl = path.join(outputDir, `${apkId}.pkl`);

    const options = {
      mode: 'text',
      pythonPath: process.env.PYTHON_PATH || 'python',
      pythonOptions: ['-u'],
      scriptPath: path.dirname(HACK_PY),
      args: [apkFilePath, outputDir, apkId],
    };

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
    });

    pyshell.end(err => {
      if (err) {
        return reject(new Error(`hack.py failed: ${err.message}\n${stderr.join('\n')}`));
      }

      // Check for pkl at expected path or fallback to cybershield_report.pkl
      if (fs.existsSync(expectedPkl)) {
        return resolve(expectedPkl);
      }
      const fallbackPkl = path.resolve(
  __dirname,
  "../../scripts/cybershield_report.pkl"
);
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
 * Uses a Python microservice script to deserialize the pkl and return JSON.
 */
function readPickle(pklPath) {
  return new Promise((resolve, reject) => {
    const options = {
      mode: 'json',
      pythonPath: process.env.PYTHON_PATH || 'python3',
      scriptPath: path.dirname(PKL_READER),
      args: [pklPath],
    };

    PythonShell.run(path.basename(PKL_READER), options, (err, results) => {
      if (err) return reject(new Error(`pkl_reader failed: ${err.message}`));
      if (!results || results.length === 0) return reject(new Error('pkl_reader returned empty output'));
      resolve(results[0]);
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