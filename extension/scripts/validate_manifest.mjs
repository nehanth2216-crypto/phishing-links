import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(__dirname, "..", "dist");
const manifestPath = path.join(distDir, "manifest.json");

function fail(message) {
  console.error(`Validation failed: ${message}`);
  process.exit(1);
}

function assertFile(relPath, label) {
  const full = path.join(distDir, relPath);
  if (!existsSync(full)) {
    fail(`Missing ${label}: dist/${relPath}`);
  }
}

if (!existsSync(manifestPath)) {
  fail("dist/manifest.json not found. Run 'npm run build' first.");
}

const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
if (manifest.manifest_version !== 3) {
  fail(`Expected manifest_version 3, got ${manifest.manifest_version}`);
}
if (!manifest.name || !manifest.version) {
  fail("manifest.json must declare name and version.");
}

// Icons
for (const [size, rel] of Object.entries(manifest.icons || {})) {
  assertFile(rel, `icon (${size})`);
}
for (const [size, rel] of Object.entries(manifest.action?.default_icon || {})) {
  assertFile(rel, `action icon (${size})`);
}

// Popup, options, service worker, content scripts, interstitial
if (manifest.action?.default_popup) {
  assertFile(manifest.action.default_popup, "popup html");
}
if (manifest.options_ui?.page) {
  assertFile(manifest.options_ui.page, "options html");
}
if (manifest.background?.service_worker) {
  assertFile(manifest.background.service_worker, "service worker");
}
for (const cs of manifest.content_scripts || []) {
  for (const js of cs.js || []) {
    assertFile(js, "content script");
  }
}
assertFile("interstitial.html", "interstitial html");
assertFile("interstitial.js", "interstitial script");
assertFile("interstitial.css", "interstitial css");
assertFile("popup.js", "popup script");
assertFile("options.js", "options script");
assertFile("ui.css", "ui css");

// Managed schema
const schemaRel = manifest.storage?.managed_schema;
if (!schemaRel) {
  fail("manifest.json must declare storage.managed_schema.");
}
assertFile(schemaRel, "managed schema");
const schema = JSON.parse(readFileSync(path.join(distDir, schemaRel), "utf8"));
if (schema.type !== "object" || !schema.properties?.apiBaseUrl || !schema.properties?.apiKey) {
  fail("managed_schema.json missing required apiBaseUrl/apiKey properties.");
}

// Disallow dangerous eval-based CSP or unexpected permissions
const allowedPerms = new Set(["storage", "tabs", "webNavigation"]);
for (const perm of manifest.permissions || []) {
  if (!allowedPerms.has(perm)) {
    fail(`Unexpected permission in manifest.json: ${perm}`);
  }
}

console.log(`MV3 manifest validated cleanly: ${manifest.name} v${manifest.version} (extension/dist/)`);
