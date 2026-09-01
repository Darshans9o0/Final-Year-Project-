const mongoose = require("mongoose");
const AppError = require("../utils/AppError");

function requireDb(req, res, next) {
  if (mongoose.connection.readyState !== 1) {
    return next(new AppError("Database is currently unavailable. Please try again shortly.", 503, "DB_UNAVAILABLE"));
  }
  next();
}

module.exports = requireDb;
