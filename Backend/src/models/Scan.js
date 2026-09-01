const mongoose = require("mongoose");

const scanSchema = new mongoose.Schema(
  {
    user: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    url: { type: String, required: true },
    prediction: { type: String, enum: ["phishing", "legitimate"], required: true },
    confidence: { type: Number, required: true },
    riskScore: { type: Number, required: true },
    riskLevel: { type: String, enum: ["LOW", "MEDIUM", "HIGH", "CRITICAL"], required: true },
    suspiciousFactors: { type: [String], default: [] },
    recommendation: { type: String, default: "" },
    modelVersion: { type: String, default: "unknown" },
    isFallback: { type: Boolean, default: false },
    // When the scan actually ran (from the scan pipeline's own timestamp),
    // distinct from `createdAt` (when the history row was written).
    scannedAt: { type: Date, required: true, default: Date.now },
  },
  { timestamps: true }
);

// Most common query: "this user's scans, newest first".
scanSchema.index({ user: 1, scannedAt: -1 });

module.exports = mongoose.model("Scan", scanSchema);
