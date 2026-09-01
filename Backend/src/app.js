const express = require("express");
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
app.use(helmet());
app.use(
  cors({
    origin: config.corsOrigin,
    methods: ["GET", "POST"],
  })
);
app.use(express.json({ limit: "100kb" }));
app.use(morgan(config.env === "production" ? "combined" : "dev"));
app.use(requestTimeout(config.requestTimeoutMs));

app.get("/api/health", (req, res) => {
  res.status(200).json({ success: true, data: { status: "ok", uptime: process.uptime() } });
});

app.use("/api", scanRoutes);
app.use("/api/auth", authRoutes);

app.use(notFound);
app.use(errorHandler);

module.exports = app;
