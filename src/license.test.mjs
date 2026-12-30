import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const read = (file) => readFileSync(path.join(root, file), "utf8");

// Official text from https://www.apache.org/licenses/LICENSE-2.0.txt
const APACHE_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30";
const COPYLEFT = /\bA?L?GPL|GNU (?:Affero |Lesser )?General Public/i;
// Upstream texts may name other licenses; this file holds the pattern itself.
const UPSTREAM = [/^THIRD-PARTY-LICENSES\.txt$/, /^packaging\/licenses\//, /^src\/license\.test\.mjs$/];
// Build outputs, private notes that are never published, and the separately tested website.
const SKIPPED = new Set([".git", "node_modules", "target", "dist", "website", "src-tauri/gen", "__pycache__",
  ...read("scripts/public-export-exclude.txt").split("\n").filter((line) => line && !line.startsWith("#")).map((line) => line.replace(/\/$/, ""))]);

function* sources(folder = "") {
  for (const entry of readdirSync(path.join(root, folder), { withFileTypes: true })) {
    const relative = folder ? `${folder}/${entry.name}` : entry.name;
    if (SKIPPED.has(relative) || SKIPPED.has(entry.name)) continue;
    if (entry.isDirectory()) yield* sources(relative);
    else if (entry.isFile()) yield relative;
  }
}

test("LICENSE is the unmodified Apache License 2.0 and every manifest names it", () => {
  assert.equal(createHash("sha256").update(readFileSync(path.join(root, "LICENSE"))).digest("hex"), APACHE_SHA256);
  assert.match(read("Cargo.toml"), /^license = "Apache-2\.0"$/m);
  for (const manifest of ["crates/homeproxy-core", "crates/homeproxy-control", "crates/homeproxy-service", "crates/homeproxy-cli", "src-tauri"]) {
    assert.match(read(`${manifest}/Cargo.toml`), /^license\.workspace = true$/m, manifest);
  }
  assert.equal(JSON.parse(read("package.json")).license, "Apache-2.0");
  assert.equal(JSON.parse(read("package-lock.json")).packages[""].license, "Apache-2.0");
  assert.match(read("NOTICE"), /^HomeProxy\nCopyright \d{4} Theta Sigma\n/);
});

test("GPL is mentioned only for release 1.3.0 and in third-party texts", () => {
  const stale = [];
  let scanned = 0;
  for (const file of sources()) {
    if (UPSTREAM.some((pattern) => pattern.test(file))) continue;
    scanned += 1;
    read(file).split("\n").forEach((line, index) => {
      if (COPYLEFT.test(line) && !line.includes("1.3.0")) stale.push(`${file}:${index + 1}`);
    });
  }
  assert.ok(scanned > 100, `only ${scanned} files were scanned`);
  assert.deepEqual(stale, []);
});
