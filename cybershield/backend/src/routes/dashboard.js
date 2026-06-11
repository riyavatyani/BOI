const express = require('express');
const router = express.Router();
const Apk = require('../models/Apk');
const Report = require('../models/Report');

// GET /api/dashboard/stats
router.get('/stats', async (req, res) => {
  try {
    const [total, completed, failed, running] = await Promise.all([
      Apk.countDocuments(),
      Apk.countDocuments({ status: 'complete' }),
      Apk.countDocuments({ status: 'failed' }),
      Apk.countDocuments({ status: { $in: ['running', 'queued'] } }),
    ]);

    const categoryCounts = await Apk.aggregate([
      { $match: { status: 'complete' } },
      { $group: { _id: '$category', count: { $sum: 1 } } },
    ]);

    const avgScoreResult = await Apk.aggregate([
      { $match: { status: 'complete', riskScore: { $exists: true } } },
      { $group: { _id: null, avg: { $avg: '$riskScore' }, max: { $max: '$riskScore' }, min: { $min: '$riskScore' } } },
    ]);

    const avgScore = avgScoreResult[0] || { avg: 0, max: 0, min: 0 };

    // Risk distribution
    const riskDistribution = await Apk.aggregate([
      { $match: { status: 'complete', riskScore: { $exists: true } } },
      {
        $bucket: {
          groupBy: '$riskScore',
          boundaries: [0, 31, 61, 81, 101],
          default: 'unknown',
          output: { count: { $sum: 1 } },
        },
      },
    ]);

    // Trend: last 30 days (daily scan counts)
    const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
    const trend = await Apk.aggregate([
      { $match: { uploadDate: { $gte: thirtyDaysAgo } } },
      {
        $group: {
          _id: { $dateToString: { format: '%Y-%m-%d', date: '$uploadDate' } },
          count: { $sum: 1 },
          avgScore: { $avg: '$riskScore' },
        },
      },
      { $sort: { _id: 1 } },
    ]);

    // Top dangerous permissions across all reports
    const topPermissions = await Report.aggregate([
      { $unwind: '$permissions' },
      { $match: { 'permissions.severity': 'dangerous' } },
      { $group: { _id: '$permissions.name', count: { $sum: 1 } } },
      { $sort: { count: -1 } },
      { $limit: 10 },
    ]);

    // Recent scans
    const recentScans = await Apk.find({ status: 'complete' })
      .sort({ uploadDate: -1 })
      .limit(10)
      .select('originalName riskScore category uploadDate packageName');

    const malwareDetectionRate =
      completed > 0
        ? Math.round(
            (categoryCounts
              .filter(c => ['high', 'critical'].includes(c._id))
              .reduce((s, c) => s + c.count, 0) /
              completed) *
              100
          )
        : 0;

    res.json({
      overview: {
        total,
        completed,
        failed,
        running,
        malwareDetectionRate,
        avgRiskScore: Math.round(avgScore.avg) || 0,
        maxRiskScore: avgScore.max || 0,
        minRiskScore: avgScore.min || 0,
      },
      categoryCounts: categoryCounts.reduce((acc, c) => {
        acc[c._id || 'unknown'] = c.count;
        return acc;
      }, {}),
      riskDistribution: riskDistribution.map(b => ({
        range: b._id === 0 ? 'Safe (0-30)' : b._id === 31 ? 'Medium (31-60)' : b._id === 61 ? 'High (61-80)' : 'Critical (81-100)',
        count: b.count,
      })),
      trend,
      topPermissions: topPermissions.map(p => ({ name: p._id, count: p.count })),
      recentScans,
    });
  } catch (err) {
    console.error('Dashboard stats error:', err);
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;