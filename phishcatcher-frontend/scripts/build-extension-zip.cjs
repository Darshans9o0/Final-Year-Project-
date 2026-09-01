const fs = require("fs");
const path = require("path");
const { ZipArchive } = require("archiver");

const EXTENSION_DIR = path.resolve(__dirname, "..", "..", "extension");
const OUTPUT_DIR = path.resolve(__dirname, "..", "public");
const OUTPUT_FILE = path.join(OUTPUT_DIR, "phishcatcher-extension.zip");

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

  const rootFiles = ["manifest.json", "popup.html", "popup.js", "popup.css"];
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
