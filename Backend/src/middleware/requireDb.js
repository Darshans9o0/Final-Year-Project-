const mongoose = require("mongoose");
const AppError = require("../utils/AppError");

/**
 * Guards routes that genuinely need the database (auth, scan history) with
 * a clear 503 instead of a slow/opaque failure when MongoDB isn't
 * connected. NOT applied to POST /api/scan — core scanning must keep
 * working regardless of database state.
 */
function requireDb(req, res, next) {
  if (mongoose.connection.readyState !== 1) {
    return next(new AppError("Database is currently unavailable. Please try again shortly.", 503, "DB_UNAVAILABLE"));
  }
  next();
}

module.exports = requireDb;
