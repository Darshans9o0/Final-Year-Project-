const AppError = require("../utils/AppError");

/**
 * Guards against a hung request (e.g. an upstream analysis step that never
 * resolves) by responding with 503 after `timeoutMs` if nothing else has
 * sent a response yet.
 */
function requestTimeout(timeoutMs) {
  return (req, res, next) => {
    const timer = setTimeout(() => {
      if (!res.headersSent) {
        next(new AppError("The request took too long to process.", 503, "REQUEST_TIMEOUT"));
      }
    }, timeoutMs);

    res.on("finish", () => clearTimeout(timer));
    res.on("close", () => clearTimeout(timer));

    next();
  };
}

module.exports = requestTimeout;
