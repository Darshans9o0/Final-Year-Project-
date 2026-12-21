const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const helmet = require("helmet");
const morgan = require("morgan");

const config = require("./config");
const scanRoutes = require("./routes/scanRoutes");
const authRoutes = require("./routes/authRoutes");
const requestTimeout = require("./middleware/requestTimeout");
const { notFound, errorHandler } = require("./middleware/errorHandler");

const app = express();

app.disable("x-powered-by");
app.set("trust proxy", config.trustProxy);
app.use(helmet());
app.use(
  cors({
    origin(origin, callback) {
      // No Origin header (curl, server-to-server) — allow.
      if (!origin) return callback(null, true);
      // The Chrome extension popup's origin is chrome-extension://<id>. Unpacked
      // installs get a random <id>, so any extension is allowed unless
      // ALLOWED_EXTENSION_IDS pins the published ID(s).
      if (origin.startsWith("chrome-extension://")) {
        const id = origin.slice("chrome-extension://".length);
        const allowed = config.allowedExtensionIds.length === 0 || config.allowedExtensionIds.includes(id);
        return callback(null, allowed);
      }
      if (config.corsOrigin.includes(origin)) return callback(null, true);
      return callback(null, false);
    },
    methods: ["GET", "POST"],
  })
);
app.use(express.json({ limit: "100kb" }));
app.use(morgan(config.env === "production" ? "combined" : "dev"));
app.use(requestTimeout(config.requestTimeoutMs));

app.get("/api/health", (req, res) => {
  const database = mongoose.connection.readyState === 1 ? "connected" : "disconnected";
  res.status(200).json({ success: true, data: { status: "ok", database, uptime: process.uptime() } });
});

app.use("/api", scanRoutes);
app.use("/api/auth", authRoutes);

app.use(notFound);
app.use(errorHandler);

module.exports = app;
