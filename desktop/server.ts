// A directly invoked helper must never fall back to the web deployment's
// default bind address, initial-password file or working directory.
if (!process.env.HOMELAN_DESKTOP_KEY || !process.env.PORTWATCH_DATA_DIR) {
  console.error("Start Homelan with the homelan-desktop application.");
  process.exit(1);
}
await import("../web/src/server/main");
