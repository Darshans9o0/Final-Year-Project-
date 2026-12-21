const fs = require("fs");
const path = require("path");
const { ZipArchive } = require("archiver");

const EXTENSION_DIR = path.resolve(__dirname, "..", "..", "extension");
const OUTPUT_DIR = path.resolve(__dirname, "..", "public");
const OUTPUT_FILE = path.join(OUTPUT_DIR, "phishcatcher-extension.zip");

const IS_PRODUCTION_BUILD = Boolean(process.env.VERCEL || process.env.CI || process.env.EXTENSION_REQUIRE_PRODUCTION);

function originOf(url) {
  const parsed = new URL(url);
  return `${parsed.protocol}//${parsed.host}`;
}

function isLocal(url) {
  return /^https?:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/i.test(url);
}

// API: EXTENSION_API_BASE_URL, else the same VITE_API_BASE_URL the website is built with.
// Website: EXTENSION_WEBSITE_URL, else Vercel's production domain.
function resolveTargets() {
  const api = (process.env.EXTENSION_API_BASE_URL || process.env.VITE_API_BASE_URL || "").trim().replace(/\/+$/, "");
  const vercelHost = (process.env.VERCEL_PROJECT_PRODUCTION_URL || "").trim();
  const website = (process.env.EXTENSION_WEBSITE_URL || (vercelHost ? `https://${vercelHost}` : "")).trim().replace(/\/+$/, "");
  return { api, website };
}

function main() {
  if (!fs.existsSync(EXTENSION_DIR)) {
    console.error(`[build-extension-zip] extension folder not found at ${EXTENSION_DIR}`);
    process.exit(1);
  }
  const manifestPath = path.join(EXTENSION_DIR, "manifest.json");
  if (!fs.existsSync(manifestPath)) {
    console.error(`[build-extension-zip] manifest.json not found in ${EXTENSION_DIR}`);
    process.exit(1);
  }

  fs.mkdirSync(OUTPUT_DIR, { recursive: true });

  const output = fs.createWriteStream(OUTPUT_FILE);
  const archive = new ZipArchive({ zlib: { level: 9 } });

  output.on("close", () => {
    console.log(
      `[build-extension-zip] wrote ${path.relative(process.cwd(), OUTPUT_FILE)} (${archive.pointer()} bytes)`
    );
  });
  archive.on("warning", (err) => {
    if (err.code !== "ENOENT") throw err;
    console.warn("[build-extension-zip]", err.message);
  });
  archive.on("error", (err) => {
    throw err;
  });

  archive.pipe(output);

  const { api, website } = resolveTargets();
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  if (api) {
    if (IS_PRODUCTION_BUILD && isLocal(api)) {
      console.error(`[build-extension-zip] refusing to package a production extension that points at ${api}`);
      process.exit(1);
    }
    manifest.host_permissions = [`${originOf(api)}/*`];
    const config = { API_BASE_URL: api, WEBSITE_URL: website || "http://localhost:5173" };
    archive.append(`const PHISHCATCHER_CONFIG = ${JSON.stringify(config, null, 2)};\n`, { name: "config.js" });
    console.log(`[build-extension-zip] API=${config.API_BASE_URL} website=${config.WEBSITE_URL}`);
  } else if (IS_PRODUCTION_BUILD) {
    console.error("[build-extension-zip] set VITE_API_BASE_URL (or EXTENSION_API_BASE_URL) for a production build");
    process.exit(1);
  } else {
    archive.file(path.join(EXTENSION_DIR, "config.js"), { name: "config.js" });
    console.log("[build-extension-zip] no API URL set — packaging local-development config (localhost)");
  }
  archive.append(JSON.stringify(manifest, null, 2), { name: "manifest.json" });

  const rootFiles = ["popup.html", "popup.js", "popup.css"];
  for (const file of rootFiles) {
    const filePath = path.join(EXTENSION_DIR, file);
    if (fs.existsSync(filePath)) {
      archive.file(filePath, { name: file });
    } else {
      console.warn(`[build-extension-zip] expected file missing, skipping: ${file}`);
    }
  }

  const iconsDir = path.join(EXTENSION_DIR, "icons");
  if (fs.existsSync(iconsDir)) {
    for (const entry of fs.readdirSync(iconsDir)) {
      if (entry.toLowerCase().endsWith(".png")) {
        archive.file(path.join(iconsDir, entry), { name: `icons/${entry}` });
      }
    }
  }

  archive.finalize();
}

main();
