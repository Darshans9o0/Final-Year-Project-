/**
 * Zero-install local MongoDB for development/testing — downloads and runs a
 * real mongod binary (mongodb-memory-server) and prints its connection URI.
 * Not required if you already have MongoDB running somewhere; just point
 * MONGODB_URI at that instead and don't use this script.
 *
 * Usage: node scripts/start-dev-mongo.js
 * Data is in-memory/temp-dir only — it disappears when this process exits.
 */
const { MongoMemoryServer } = require("mongodb-memory-server");

async function main() {
  const mongod = await MongoMemoryServer.create({
    instance: { dbName: "phishcatcher" },
  });
  const uri = mongod.getUri("phishcatcher");

  console.log("Local dev MongoDB is running.");
  console.log(`MONGODB_URI=${uri}`);
  console.log("\nPut that in Backend/.env, then start the API normally.");
  console.log("Press Ctrl+C to stop this database.\n");

  const shutdown = async () => {
    await mongod.stop();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

main().catch((err) => {
  console.error("Failed to start dev MongoDB:", err);
  process.exit(1);
});
