const mongoose = require("mongoose");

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
},
],

networkCalls: [
{
url: String,
protocol: String,
suspicious: Boolean,
},
],

behaviors: [
{
type: String,
description: String,
severity: {
type: String,
enum: ["low", "medium", "high", "critical"],
},
timestamp: String,
},
],

hardcodedSecrets: [
{
type: {
type: String,
default: "UNKNOWN",
},
value: {
type: String,
default: "",
},
location: {
type: String,
default: "",
},
},
],

certificateInfo: {
issuer: String,
subject: String,
validFrom: String,
validTo: String,
fingerprint: String,
issues: [String],
},

llmAssessment: String,

executiveSummary: String,

securityScore: Number,

cvssScore: Number,

ruleBasedScore: Number,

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
