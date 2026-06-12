const mongoose = require('mongoose');

const apkSchema = new mongoose.Schema({
  filename:     { type: String, required: true },
  originalName: { type: String, required: true },
  uploadDate:   { type: Date, default: Date.now },

  status: {
    type: String,
    enum: ['uploaded', 'queued', 'running', 'complete', 'failed'],
    default: 'uploaded',
  },

  // FIX #1: progress field was completely missing from the schema.
  // Mongoose silently drops fields not in the schema, so Apk.create({ progress: 0 })
  // stored nothing, and every subsequent read returned `undefined`.
  // Added here as a Number (0-100) with a default of 0.
  progress: { type: Number, min: 0, max: 100, default: 0 },

  filePath:    { type: String, required: true },
  reportPath:  { type: String },
  riskScore:   { type: Number, min: 0, max: 100 },
  ruleBasedScore: { type: Number, min: 0, max: 100 },

  category: {
    type: String,
    enum: ['safe', 'low', 'medium', 'high', 'critical', 'unknown'],
    default: 'unknown',
  },

  fileSize:    { type: Number },
  packageName: { type: String },
  errorMessage: { type: String },
  analysisStartedAt:   { type: Date },
  analysisCompletedAt: { type: Date },
});

apkSchema.virtual('analysisDuration').get(function () {
  if (this.analysisStartedAt && this.analysisCompletedAt) {
    return (this.analysisCompletedAt - this.analysisStartedAt) / 1000;
  }
  return null;
});

apkSchema.methods.getRiskCategory = function () {
  const score = this.riskScore ?? 0;
  if (score <= 30) return 'safe';
  if (score <= 60) return 'medium';
  if (score <= 80) return 'high';
  return 'critical';
};

module.exports = mongoose.model('Apk', apkSchema);