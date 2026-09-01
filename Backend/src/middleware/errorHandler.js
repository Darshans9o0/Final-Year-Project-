const logger = require("../utils/logger");

/**
 * 404 handler for unmatched routes. Must be mounted after all routes.
 */
function notFound(req, res, next) {
  res.status(404).json({
    success: false,
    error: { message: `Route not found: ${req.method} ${req.originalUrl}`, code: "NOT_FOUND" },
  });
}

/**
 * Centralized error handler. Must be mounted last, with 4 args so Express
 * recognizes it as an error middleware.
 */
// eslint-disable-next-line no-unused-vars
function errorHandler(err, req, res, next) {
  if (res.headersSent) {
    // A response (e.g. the request-timeout guard) already went out; hand
    // off to Express's default handler, which just closes the connection.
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
