import { expect, test } from "bun:test";
import { packagePlan } from "./package";

test("native builds select host formats and keep makepkg opt-in", () => {
  expect(packagePlan("win32").bundles).toBe("nsis,msi");
  expect(packagePlan("darwin").bundles).toBe("app,dmg");
  expect(packagePlan("linux").bundles).toBe("deb,rpm,appimage");
  expect(packagePlan("linux", undefined, true)).toEqual({ bundles: "pacman", makepkg: false });
  expect(packagePlan("linux", "arch")).toEqual({ bundles: "pacman", makepkg: true });
  for (const format of ["deb", "rpm", "appimage"] as const) {
    expect(packagePlan("linux", format, true).bundles).toBe(format);
  }
});

test("cannot package a server for the wrong OS", () => {
  expect(() => packagePlan("linux", "windows")).toThrow("win32");
  expect(() => packagePlan("win32", "macos")).toThrow("darwin");
  expect(() => packagePlan("darwin", "linux")).toThrow("linux");
  expect(() => packagePlan("linux", "unknown")).toThrow("Unknown package");
});
