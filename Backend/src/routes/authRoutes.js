const express = require("express");
const rateLimit = require("express-rate-limit");
const { register, login, me } = require("../controllers/authController");
const { requireAuth } = require("../middleware/authMiddleware");
const requireDb = require("../middleware/requireDb");

const router = express.Router();

// Stricter than the general scan limiter — auth endpoints are a classic
// brute-force/credential-stuffing target.
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: { message: "Too many auth attempts. Please try again later.", code: "RATE_LIMITED" },
  },
});

router.post("/register", authLimiter, requireDb, register);
router.post("/login", authLimiter, requireDb, login);
router.get("/me", requireDb, requireAuth, me);

module.exports = router;
