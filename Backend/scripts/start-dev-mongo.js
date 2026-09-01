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
