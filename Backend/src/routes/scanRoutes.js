const express = require("express");
const rateLimit = require("express-rate-limit");
const { postScan, getScanHistory } = require("../controllers/scanController");
const { optionalAuth, requireAuth } = require("../middleware/authMiddleware");
const requireDb = require("../middleware/requireDb");
const config = require("../config");

const router = express.Router();

const scanLimiter = rateLimit({
  windowMs: config.rateLimit.windowMs,
  max: config.rateLimit.max,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: { message: "Too many scan requests. Please slow down and try again shortly." },
  },
});

router.post("/scan", scanLimiter, optionalAuth, postScan);

router.get("/scan/history", requireDb, requireAuth, getScanHistory);

module.exports = router;
