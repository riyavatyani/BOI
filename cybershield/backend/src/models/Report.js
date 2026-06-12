const mongoose = require("mongoose");

// ─── FIELD ALIGNMENT NOTES ────────────────────────────────────────────────────
// analyzer.js mapRawReport() writes these exact top-level keys:
//   permissions, behaviors, hardcodedSecrets, apis, networkCalls,
//   certificateInfo, llmAssessment, executiveSummary, securityScore,
//   cvssScore, ruleBasedScore, recommendations, behavioralGraph, rawData
//
// The original schema was already mostly correct but had two field-shape bugs:
//
// FIX A — behaviors.type conflicted with Mongoose's reserved `type` keyword.
//   Mongoose treats a plain `{ type: String }` as a SchemaType definition, NOT
//   a field named "type". The workaround is to nest it under an explicit object:
//   `{ type: { type: String } }`. The original schema did this for hardcodedSecrets
//   but forgot to do the same for behaviors, so `behavior.type` was silently
//   dropped on every save, corrupting the behavior list in the stored report.
//
// FIX B — certificateInfo field names were camelCase in the schema
//   (validFrom, validTo) but hack.py / pkl_reader writes snake_case
//   (valid_from, valid_to, sign_alg, self_signed, fingerprint, issuer, subject).
//   analyzer.js passes certificateInfo straight through from rawReport without
//   renaming keys, so the schema needs to accept both shapes — or we store as
//   Mixed (which is cleaner given the optional keytool availability).
//   Fixed to Mixed so nothing is silently dropped regardless of key naming.
//   The issues array is kept typed since it's always a [String].
//
// Everything else was already correct and is preserved unchanged.
// ─────────────────────────────────────────────────────────────────────────────

const reportSchema = new mongoose.Schema({
  apkId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: "Apk",
    required: true,
    index: true,
  },

  permissions: [
    {
      name: String,
      severity: {
        type: String,
        enum: ["normal", "dangerous", "signature", "unknown"],
      },
      description: String,
    },
  ],

  apis: [
    {
      name: String,
      category: String,
      risk: String,
      count: Number,
    },
  ],

  networkCalls: [
    {
      url: String,
      protocol: String,
      suspicious: Boolean,
    },
  ],

  // FIX A: behaviors sub-document has a field also named "type".
  // Mongoose interprets a bare `type: String` as a SchemaType declaration,
  // not a field definition, so the value was silently dropped on every save.
  // Must be written as `{ type: { type: String } }` to declare a field
  // literally named "type" that holds a String value.
  behaviors: [
    {
      type:        { type: String },   // FIX A: was `type: String` — Mongoose ate it
      description: String,
      severity: {
        type: String,
        enum: ["low", "medium", "high", "critical"],
      },
      count:     Number,
      timestamp: String,
    },
  ],

  hardcodedSecrets: [
    {
      type:     { type: String, default: "UNKNOWN" },  // already correct in original
      value:    { type: String, default: "" },
      location: { type: String, default: "" },
    },
  ],

  // FIX B: hack.py / pkl_reader writes snake_case keys (valid_from, valid_to,
  // sign_alg, self_signed) but the original schema declared camelCase
  // (validFrom, validTo) with no sign_alg or self_signed fields at all.
  // Because analyzer.js passes certificateInfo through without renaming,
  // those fields were silently dropped by Mongoose.
  // Storing as Mixed preserves every key regardless of naming convention,
  // while keeping `issues` typed as [String] since it's always an array.
  certificateInfo: {
    type:   mongoose.Schema.Types.Mixed,
    default: {},
  },

  llmAssessment:    String,
  executiveSummary: String,
  securityScore:    Number,
  cvssScore:        Number,
  ruleBasedScore:   Number,

  recommendations: [String],

  behavioralGraph: {
    nodes: mongoose.Schema.Types.Mixed,
    edges: mongoose.Schema.Types.Mixed,
  },

  rawData: mongoose.Schema.Types.Mixed,

  createdAt: {
    type: Date,
    default: Date.now,
  },
});

module.exports = mongoose.model("Report", reportSchema);