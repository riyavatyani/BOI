#!/usr/bin/env node
/**
 * CyberShield Database Seeder
 * Loads cybershield_report.pkl into MongoDB as a demo entry.
 *
 * Usage: node src/scripts/seed.js [path/to/cybershield_report.pkl]
 */
require('dotenv').config();
const mongoose = require('mongoose');
const path = require('path');
const fs = require('fs');
const { PythonShell } = require('python-shell');

const Apk = require('../models/Apk');
const Report = require('../models/Report');
const { calculateRuleBasedScore } = require('../services/riskScoring');

const PKL_READER = path.resolve(__dirname, 'pkl_reader.py');

async function readPickle(pklPath) {
  return new Promise((resolve, reject) => {
    const options = {
      mode: 'json',
      pythonPath: process.env.PYTHON_PATH || 'python3',
      scriptPath: path.dirname(PKL_READER),
      args: [pklPath],
    };
    PythonShell.run(path.basename(PKL_READER), options, (err, results) => {
      if (err) return reject(err);
      if (!results?.length) return reject(new Error('Empty pkl output'));
      resolve(results[0]);
    });
  });
}

function mapRawReport(raw) {
  const permissions = (raw.permissions || []).map(p => {
    if (typeof p === 'string') {
      const dangerous = ['READ_SMS', 'SEND_SMS', 'CAMERA', 'RECORD_AUDIO', 'ACCESS_FINE_LOCATION',
        'READ_CONTACTS', 'READ_CALL_LOG', 'READ_PHONE_STATE', 'CALL_PHONE'];
      const isDangerous = dangerous.some(d => p.toUpperCase().includes(d));
      return { name: p, severity: isDangerous ? 'dangerous' : 'normal', description: '' };
    }
    return p;
  });
  return {
    permissions,
    behaviors: raw.suspicious_behaviors || raw.behaviors || [],
    hardcodedSecrets: raw.hardcoded_secrets || raw.secrets || [],
    apis: raw.apis || [],
    networkCalls: raw.network_calls || [],
    certificateInfo: raw.certificate_info || {},
    llmAssessment: raw.llm_assessment || '',
    executiveSummary: raw.executive_summary || '',
    securityScore: raw.security_score,
    cvssScore: raw.cvss_score,
    ruleBasedScore: calculateRuleBasedScore(raw),
    recommendations: raw.recommendations || [],
    behavioralGraph: raw.behavioral_graph || { nodes: [], edges: [] },
    rawData: raw,
  };
}

async function seed() {
  const pklPath = process.argv[2] || path.resolve(process.cwd(), 'cybershield_report.pkl');

  if (!fs.existsSync(pklPath)) {
    console.error(`❌ PKL file not found: ${pklPath}`);
    console.error('Usage: node seed.js [path/to/cybershield_report.pkl]');
    process.exit(1);
  }

  await mongoose.connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/cybershield');
  console.log('✅ MongoDB connected');

  try {
    console.log(`📦 Reading: ${pklPath}`);
    const raw = await readPickle(pklPath);
    if (raw.error) throw new Error(raw.error);

    const reportData = mapRawReport(raw);
    const finalScore = reportData.securityScore ?? reportData.ruleBasedScore ?? 0;

    function scoreToCategory(score) {
      if (score <= 30) return 'safe';
      if (score <= 60) return 'medium';
      if (score <= 80) return 'high';
      return 'critical';
    }

    // Create APK record
    const apk = new Apk({
      filename: 'InsecureBankv2.apk',
      originalName: 'InsecureBankv2.apk',
      filePath: pklPath,
      fileSize: fs.statSync(pklPath).size,
      status: 'complete',
      riskScore: finalScore,
      ruleBasedScore: reportData.ruleBasedScore,
      reportPath: pklPath,
      category: scoreToCategory(finalScore),
      packageName: raw.package_name || 'com.android.insecurebankv2',
      uploadDate: new Date(),
      analysisStartedAt: new Date(Date.now() - 30000),
      analysisCompletedAt: new Date(),
    });

    await apk.save();
    console.log(`✅ APK record created: ${apk._id}`);

    const report = new Report({ apkId: apk._id, ...reportData });
    await report.save();
    console.log(`✅ Report record created: ${report._id}`);
    console.log(`📊 Risk Score: ${finalScore} | Category: ${apk.category}`);
    console.log(`📋 Permissions: ${reportData.permissions.length} | Behaviors: ${reportData.behaviors.length}`);
    console.log('\n🎉 Seeding complete! Your demo data is ready in MongoDB.');
  } catch (err) {
    console.error('❌ Seeding failed:', err.message);
    process.exit(1);
  } finally {
    await mongoose.disconnect();
  }
}

seed();