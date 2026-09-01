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
    logger.warn("Continuing without a database — auth and scan-history endpoints will return 503.");
    return false;
  }
}

module.exports = { connectDB };
