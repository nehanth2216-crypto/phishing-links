import { cpSync, mkdirSync, rmSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.join(__dirname, "dist");

rmSync(distDir, { recursive: true, force: true });
mkdirSync(distDir, { recursive: true });

// Keep output unminified so every line in extension/dist/ is human-auditable.
await build({
  entryPoints: [
    path.join(__dirname, "src", "background.ts"),
    path.join(__dirname, "src", "content.ts"),
    path.join(__dirname, "src", "interstitial.ts"),
    path.join(__dirname, "src", "popup.ts"),
    path.join(__dirname, "src", "options.ts"),
  ],
  bundle: true,
  minify: false,
  format: "iife",
  target: ["chrome120"],
  outdir: distDir,
  legalComments: "none",
});

for (const file of ["manifest.json", "managed_schema.json"]) {
  cpSync(path.join(__dirname, file), path.join(distDir, file));
}
for (const file of [
  "interstitial.html",
  "interstitial.css",
  "popup.html",
  "options.html",
  "ui.css",
]) {
  cpSync(path.join(__dirname, "src", file), path.join(distDir, file));
}
cpSync(path.join(__dirname, "icons"), path.join(distDir, "icons"), { recursive: true });

console.log("Built readable MV3 extension bundle in extension/dist/");
