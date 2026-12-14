import { existsSync } from "node:fs";
import { resolve } from "node:path";

const packages = {
  windows: { host: "win32", bundles: "nsis,msi" },
  macos: { host: "darwin", bundles: "app,dmg" },
  linux: { host: "linux", bundles: "deb,rpm,appimage" },
  deb: { host: "linux", bundles: "deb" },
  rpm: { host: "linux", bundles: "rpm" },
  appimage: { host: "linux", bundles: "appimage" },
  arch: { host: "linux", bundles: "pacman" },
} as const;

export function packagePlan(host: string, target?: string, archLinux = false) {
  const name = target ?? (host === "win32" ? "windows" : host === "darwin" ? "macos"
    : archLinux ? "arch" : "linux");
  if (!Object.hasOwn(packages, name)) throw new Error(`Unknown package target: ${name}`);
  const { host: required, bundles } = packages[name as keyof typeof packages];
  if (host !== required) {
    throw new Error(`Build ${name} on a ${required} host to bundle the matching native server.`);
  }
  // The default Arch build produces the tarball and PKGBUILD as before.
  return { bundles, makepkg: target === "arch" };
}

function run(command: string[], cwd = import.meta.dir) {
  const result = Bun.spawnSync(command, { cwd, stdin: "inherit", stdout: "inherit", stderr: "inherit" });
  if (!result.success) process.exit(result.exitCode || 1);
}

if (import.meta.main) {
  const { bundles, makepkg } = packagePlan(process.platform, process.argv[2], existsSync("/etc/arch-release"));
  if (makepkg && !Bun.which("makepkg")) throw new Error("Arch packaging requires makepkg from pacman.");
  if (bundles.includes("appimage")) {
    // Preserve the compiled Bun executable and support builders without FUSE.
    process.env.NO_STRIP ??= "1";
    process.env.APPIMAGE_EXTRACT_AND_RUN ??= "1";
  }
  run([process.execPath, "run", "tauri", "build", "--ci", "--bundles", bundles, "--", "--locked"]);
  if (makepkg) {
    const target = process.env.CARGO_TARGET_DIR ?? "src-tauri/target";
    run(["makepkg", "--force", "--noconfirm"], resolve(import.meta.dir, target, "release/bundle/pacman"));
  }
}
