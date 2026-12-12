#!/usr/bin/env bun
/**
 * Refreshes the vendored IEEE OUI database used by `portwatch-core::oui`.
 *
 * Source: IEEE Registration Authority — https://standards-oui.ieee.org/oui/oui.csv
 *
 * Output: crates/portwatch-core/data/ieee-oui.csv — two columns
 * (`Assignment,Organization Name`), MA-L rows only (24-bit OUIs; MA-M/MA-S
 * cover more than 24 bits and cannot be matched by exact prefix), deduplicated
 * (first registration wins — the registry reuses a few historic OUIs, e.g.
 * 080030), sorted by OUI so the Rust side can binary-search.
 *
 * Usage:
 *   bun scripts/refresh-oui.ts           # download, transform, write
 *   bun scripts/refresh-oui.ts --check   # same, but only report drift (exit 1 on change)
 */

const SOURCE_URL = "https://standards-oui.ieee.org/oui/oui.csv";
const OUT_PATH = new URL("../crates/portwatch-core/data/ieee-oui.csv", import.meta.url).pathname;

/** Minimal quote-aware CSV line splitter (RFC 4180 subset: `""` escapes). */
function splitCsvLine(line: string): string[] {
  const fields: string[] = [];
  let field = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"') {
        if (line[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      fields.push(field);
      field = "";
    } else {
      field += ch;
    }
  }
  fields.push(field);
  return fields;
}

/** Quotes a CSV field only when needed; escapes embedded quotes. */
function quoteCsvField(value: string): string {
  return /[",\n]/.test(value) ? `"${value.replaceAll('"', '""')}"` : value;
}

interface OuiRow {
  oui: string;
  name: string;
}

function transform(csv: string): { rows: OuiRow[]; duplicates: string[]; rejected: number } {
  const lines = csv.split("\n");
  const seen = new Set<string>();
  const duplicates: string[] = [];
  const rows: OuiRow[] = [];
  let rejected = 0;

  for (const line of lines) {
    if (line.trim() === "" || line.startsWith("Registry,")) continue;
    const fields = splitCsvLine(line.replace(/\r$/, ""));
    const [registry, assignment, name] = fields;
    if (registry !== "MA-L") continue; // MA-M/MA-S are wider than 24 bits — not exact-prefix matchable
    const oui = (assignment ?? "").trim().toUpperCase();
    if (!/^[0-9A-F]{6}$/.test(oui)) {
      rejected++;
      continue;
    }
    if (seen.has(oui)) {
      duplicates.push(oui);
      continue; // first registration wins
    }
    seen.add(oui);
    rows.push({ oui, name: (name ?? "").trim() });
  }

  rows.sort((a, b) => (a.oui < b.oui ? -1 : a.oui > b.oui ? 1 : 0));
  return { rows, duplicates, rejected };
}

function render(rows: OuiRow[]): string {
  const out = ["Assignment,Organization Name"];
  for (const row of rows) {
    out.push(`${row.oui},${quoteCsvField(row.name)}`);
  }
  return out.join("\n") + "\n";
}

const checkOnly = process.argv.includes("--check");
const response = await fetch(SOURCE_URL);
if (!response.ok) {
  console.error(`download failed: HTTP ${response.status}`);
  process.exit(1);
}
const csv = await response.text();
const { rows, duplicates, rejected } = transform(csv);
const rendered = render(rows);

let existing = "";
try {
  existing = await Bun.file(OUT_PATH).text();
} catch {
  // First run: the vendored file does not exist yet.
}
const unchanged = existing === rendered;

console.log(`source rows:        ${csv.split("\n").length - 1}`);
console.log(`kept (MA-L):        ${rows.length}`);
console.log(`duplicate OUIs:     ${duplicates.length}${duplicates.length ? ` (${[...new Set(duplicates)].join(", ")})` : ""}`);
console.log(`malformed rejected: ${rejected}`);
console.log(`output:             ${rendered.length} bytes -> ${OUT_PATH}`);

if (checkOnly) {
  if (unchanged) {
    console.log("OK — vendored database is up to date");
  } else {
    console.log("DRIFT — vendored database differs from the registry; run without --check to update");
    process.exit(1);
  }
} else {
  await Bun.write(OUT_PATH, rendered);
  console.log(unchanged ? "written (unchanged)" : "written");
}