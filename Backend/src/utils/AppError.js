/**
 * Operational error with an HTTP status code attached. Thrown deliberately
 * (bad input, blocked host, upstream timeout) as opposed to a programming
 * bug, so the error handler can trust its message is safe to show clients.
 */
class AppError extends Error {
  constructor(message, statusCode = 500, code = "INTERNAL_ERROR") {
    super(message);
    this.name = "AppError";
    this.statusCode = statusCode;
    this.code = code;
    this.isOperational = true;
    Error.captureStackTrace(this, this.constructor);
  }
}

module.exports = AppError;
