const app = require("./app");
const config = require("./config");
const logger = require("./utils/logger");
const { connectDB } = require("./config/db");

let server;

async function start() {
  // Deliberately awaited but never fatal — see config/db.js: core URL
  // scanning must keep working even if MongoDB is unreachable or
  // unconfigured, only auth/scan-history depend on it.
  await connectDB();

  server = app.listen(config.port, () => {
    logger.info(`PhishCatcher backend listening on port ${config.port} (${config.env})`);
    logger.info(`ML service target: ${config.ml.predictUrl}`);
  });
}

start();

process.on("unhandledRejection", (reason) => {
  logger.error("Unhandled promise rejection:", reason);
});

process.on("SIGTERM", () => {
  logger.info("SIGTERM received, shutting down gracefully.");
  server?.close(() => process.exit(0));
});
