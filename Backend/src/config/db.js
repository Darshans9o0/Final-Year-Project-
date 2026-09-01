const mongoose = require("mongoose");
const config = require("./index");
const logger = require("../utils/logger");

// Fail fast instead of silently queueing operations when disconnected —
// historyService.saveScan relies on this to stay a true best-effort,
// non-blocking side effect of a scan rather than hanging for ~10s.
mongoose.set("bufferCommands", false);
mongoose.set("strictQuery", true);

/**
 * Connects to MongoDB using MONGODB_URI. Never throws — core URL scanning
 * (Phase 1) must keep working even if the database is unreachable or
 * unconfigured; only the auth/scan-history routes depend on it, and they
 * report a clear 503 (see middleware/requireDb.js) when it's down.
 */
async function connectDB() {
  if (!config.mongodb.uri) {
    logger.warn("MONGODB_URI is not set — authentication and scan history are disabled.");
    return false;
  }

  try {
    await mongoose.connect(config.mongodb.uri, { serverSelectionTimeoutMS: 8000 });
    logger.info(`Connected to MongoDB (${mongoose.connection.name}).`);

    mongoose.connection.on("error", (err) => logger.error(`MongoDB connection error: ${err.message}`));
    mongoose.connection.on("disconnected", () => logger.warn("MongoDB disconnected."));
    mongoose.connection.on("reconnected", () => logger.info("MongoDB reconnected."));

    return true;
  } catch (err) {
    logger.error(`Failed to connect to MongoDB: ${err.message}`);
    logger.warn("Continuing without a database — auth and scan-history endpoints will return 503.");
    return false;
  }
}

module.exports = { connectDB };
