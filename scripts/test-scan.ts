/**
 * Quick CLI runner for the analyzer — handy for testing without the web UI.
 *
 *   npm run scan -- example.com
 *   npm run scan -- https://github.com
 *
 * Does not call the AI layer; this is the deterministic grade only.
 */
import { scanUrl } from "../lib/analyzer";

const COLOR: Record<string, string> = {
  pass: "\x1b[32m",
  warn: "\x1b[33m",
  fail: "\x1b[31m",
  info: "\x1b[36m",
};
const RESET = "\x1b[0m";
const DIM = "\x1b[2m";

async function main() {
  const target = process.argv[2];
  if (!target) {
    console.error("Usage: npm run scan -- <url>");
    process.exit(1);
  }

  const result = await scanUrl(target);

  if (!result.reachable) {
    console.error(`\n  \u2717 ${result.error}\n`);
    process.exit(1);
  }

  console.log(`\n  ${result.finalUrl}`);
  console.log(
    `  Grade ${result.grade}  (${result.score}/100)  \u00b7  HTTP ${result.statusCode}  \u00b7  ${result.meta.durationMs} ms\n`,
  );

  for (const cat of result.categories) {
    const ratio = cat.max > 0 ? Math.round((cat.earned / cat.max) * 100) : null;
    console.log(`  ${cat.title}${ratio !== null ? `  ${DIM}${ratio}%${RESET}` : ""}`);
    for (const c of cat.checks) {
      const tag = (COLOR[c.status] ?? "") + c.status.toUpperCase().padEnd(4) + RESET;
      console.log(`    ${tag}  ${c.name}`);
    }
    console.log("");
  }
}

main();
