const express = require('express');
const router = express.Router();
const path = require('path');
const fs = require('fs');
const Apk = require('../models/Apk');
const Report = require('../models/Report');
const { runAnalysis } = require('../services/analyzer');
const { wsManager } = require('../services/websocket');

// POST /api/analyze/:id — trigger analysis
router.post('/:id', async (req, res) => {
  try {
    const apk = await Apk.findById(req.params.id);
    if (!apk) return res.status(404).json({ error: 'APK not found' });

    if (apk.status === 'running') {
      return res.status(409).json({ error: 'Analysis already in progress' });
    }
    if (apk.status === 'complete') {
      const report = await Report.findOne({ apkId: apk._id });
      return res.json({ message: 'Already analyzed', apkId: apk._id, reportId: report?._id });
    }

    apk.status = 'queued';
    await apk.save();

    // Respond immediately; analysis runs in background
    res.json({
      success: true,
      message: 'Analysis queued. Poll GET /api/analyze/:id/status or watch WebSocket for updates.',
      apkId: apk._id,
    });

    // Run async — don't await
    runAnalysis(apk).catch(err => console.error('Background analysis error:', err));
  } catch (err) {
    console.error('Analyze route error:', err);
    res.status(500).json({ error: err.message });
  }
});

// GET /api/analyze/:id/status — poll analysis status
router.get('/:id/status', async (req, res) => {
  try {
    const apk = await Apk.findById(req.params.id).select(
      'status riskScore category analysisStartedAt analysisCompletedAt errorMessage originalName'
    );
    if (!apk) return res.status(404).json({ error: 'APK not found' });

    const response = {
      apkId: apk._id,
      filename: apk.originalName,
      status: apk.status,
      riskScore: apk.riskScore,
      category: apk.category,
      startedAt: apk.analysisStartedAt,
      completedAt: apk.analysisCompletedAt,
    };

    if (apk.status === 'failed') {
      response.error = apk.errorMessage;
    }

    res.json(response);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/analyze — list all analyses
router.get('/', async (req, res) => {
  try {
    const { status, category, limit = 20, page = 1 } = req.query;
    const filter = {};
    if (status) filter.status = status;
    if (category) filter.category = category;

    const total = await Apk.countDocuments(filter);
    const apks = await Apk.find(filter)
      .sort({ uploadDate: -1 })
      .limit(parseInt(limit))
      .skip((parseInt(page) - 1) * parseInt(limit))
      .select('-filePath');

    res.json({ total, page: parseInt(page), limit: parseInt(limit), data: apks });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;