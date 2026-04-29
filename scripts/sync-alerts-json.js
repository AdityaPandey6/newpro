/*
  Sync alerts.json (repo root) -> public/alerts.json
  So the React dev server can fetch it at runtime via /alerts.json.
*/

const fs = require('fs');
const path = require('path');

const projectRoot = path.resolve(__dirname, '..');
const sourcePath = path.join(projectRoot, 'alerts.json');
const publicDir = path.join(projectRoot, 'public');
const targetPath = path.join(publicDir, 'alerts.json');

function main() {
  if (!fs.existsSync(sourcePath)) {
    console.warn(`[sync-alerts-json] Source not found: ${sourcePath}`);
    console.warn('[sync-alerts-json] Skipping copy.');
    return;
  }

  if (!fs.existsSync(publicDir)) {
    fs.mkdirSync(publicDir, { recursive: true });
  }

  const raw = fs.readFileSync(sourcePath, 'utf8');

  // Validate JSON so we fail early with a clear message.
  try {
    JSON.parse(raw);
  } catch (err) {
    console.error('[sync-alerts-json] alerts.json is not valid JSON.');
    console.error(String(err && err.message ? err.message : err));
    process.exitCode = 1;
    return;
  }

  fs.writeFileSync(targetPath, raw, 'utf8');
  console.log(`[sync-alerts-json] Copied ${path.relative(projectRoot, sourcePath)} -> ${path.relative(projectRoot, targetPath)}`);
}

main();
