import { cpSync, mkdirSync } from "node:fs";
import { resolve } from "node:path";

// Tauri adds the host triple when looking up an external binary, then
// installs it beside the application under its unqualified name.
const root = import.meta.dir;
const rust = Bun.spawnSync(["rustc", "-vV"]);
const target = rust.stdout.toString().match(/^host: (.+)$/m)?.[1]?.trim();
const arch = process.arch === "x64" ? "x86_64" : process.arch === "arm64" ? "aarch64" : undefined;
if (!arch || !target?.startsWith(arch + "-")) {
  throw new Error("Use Bun and Rust builds for the same CPU architecture (x64 or arm64).");
}
if (process.env.TAURI_ENV_TARGET_TRIPLE && process.env.TAURI_ENV_TARGET_TRIPLE !== target) {
  throw new Error("Build on the target OS and architecture to include a native Bun runtime.");
}
const binary = resolve(root, "src-tauri/binaries/homelan-server-" + target + (process.platform === "win32" ? ".exe" : ""));
const assets = resolve(root, "dist/public");
mkdirSync(resolve(root, "src-tauri/binaries"), { recursive: true });
mkdirSync(assets, { recursive: true });
cpSync(resolve(root, "public"), assets, { recursive: true });
cpSync(resolve(root, "icon.svg"), resolve(assets, "icon.svg"));

function build(...args: string[]) {
  const result = Bun.spawnSync([process.execPath, "build", ...args], {
    cwd: resolve(root, "../web"), stdout: "inherit", stderr: "inherit",
  });
  if (!result.success) process.exit(result.exitCode || 1);
}

build("src/frontend/main.ts", "--target=browser", "--minify", "--outdir=" + assets);
build("../desktop/server.ts", "--compile", "--no-compile-autoload-dotenv", "--no-compile-autoload-bunfig",
  "--asset=" + assets, "--asset=src/db/migrations", "--outfile=" + binary);
