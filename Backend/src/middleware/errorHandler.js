const logger = require("../utils/logger");

function notFound(req, res, next) {
  res.status(404).json({
    success: false,
    error: { message: `Route not found: ${req.method} ${req.originalUrl}`, code: "NOT_FOUND" },
  });
}

function errorHandler(err, req, res, next) {
  if (res.headersSent) {
    return next(err);
  }

  const statusCode = err.statusCode || 500;
  const isOperational = err.isOperational === true;

  if (!isOperational) {
    logger.error(err.stack || err.message);
  } else {
    logger.warn(`${err.code || "ERROR"}: ${err.message}`);
  }

  res.status(statusCode).json({
    success: false,
    error: {
      message: isOperational ? err.message : "An unexpected error occurred. Please try again.",
      code: err.code || "INTERNAL_ERROR",
    },
  });
}

module.exports = { notFound, errorHandler };
