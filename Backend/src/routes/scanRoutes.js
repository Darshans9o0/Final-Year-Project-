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

// optionalAuth: unauthenticated requests behave exactly as before (Chrome
// extension, public scanner page); a logged-in caller additionally gets
// the scan saved to their history — see scanController.postScan.
router.post("/scan", scanLimiter, optionalAuth, postScan);

// requireDb + requireAuth: history is meaningless without both a database
// and a known user, so this route fails clearly (503 / 401) rather than
// the core scan route, which never depends on either.
router.get("/scan/history", requireDb, requireAuth, getScanHistory);

module.exports = router;
