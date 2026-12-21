const mongoose = require("mongoose");
const config = require("./index");
const logger = require("../utils/logger");

mongoose.set("bufferCommands", false);
mongoose.set("strictQuery", true);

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
    logger.warn(
      `Continuing without a database — auth and scan-history endpoints return 503. Retrying in ${RETRY_DELAY_MS / 1000}s.`
    );
    // mongoose does not retry an initial connection that failed, so keep trying
    // in the background instead of staying disconnected until a manual restart.
    setTimeout(connectDB, RETRY_DELAY_MS).unref();
    return false;
  }
}

const RETRY_DELAY_MS = 30000;

module.exports = { connectDB };
