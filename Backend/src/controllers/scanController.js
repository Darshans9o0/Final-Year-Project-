const scanService = require("../services/scanService");
const historyService = require("../services/historyService");
const AppError = require("../utils/AppError");

/**
 * POST /api/scan
 * body: { url: string }
 *
 * Works exactly as before for anonymous callers (the Chrome extension, the
 * public scanner page) — scanService itself is untouched. When a valid
 * Bearer token is attached (see middleware/authMiddleware.optionalAuth on
 * this route), the completed scan is additionally saved under that user as
 * a best-effort side effect: if saving fails, the scan response is still
 * returned normally, just with `savedToHistory: false`.
 */
async function postScan(req, res, next) {
  try {
    const { url } = req.body || {};

    if (!url || typeof url !== "string") {
      throw new AppError('Request body must include a "url" string field.', 400, "MISSING_URL");
    }

    const result = await scanService.scanUrl(url);

    let savedToHistory = false;
    if (req.user) {
      const saved = await historyService.saveScan(req.user.id, result);
      savedToHistory = Boolean(saved);
    }

    if (res.headersSent) return; // the request-timeout guard already responded

    res.status(200).json({
      success: true,
      data: { ...result, savedToHistory },
    });
  } catch (err) {
    next(err);
  }
}

/**
 * GET /api/scan/history?page=&limit=
 * Requires auth (see middleware/authMiddleware.requireAuth on this route) —
 * always scoped to req.user.id, so a user can only ever see their own scans.
 */
async function getScanHistory(req, res, next) {
  try {
    const { page, limit } = req.query;
    const history = await historyService.getHistory(req.user.id, { page, limit });
    res.status(200).json({ success: true, data: history });
  } catch (err) {
    next(err);
  }
}

module.exports = { postScan, getScanHistory };
