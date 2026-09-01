const scanService = require("../services/scanService");
const historyService = require("../services/historyService");
const AppError = require("../utils/AppError");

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

    if (res.headersSent) return;

    res.status(200).json({
      success: true,
      data: { ...result, savedToHistory },
    });
  } catch (err) {
    next(err);
  }
}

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
