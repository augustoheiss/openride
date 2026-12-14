import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const REPO_ROOT = path.resolve(import.meta.dirname, "../..");
const IGNORED_DIRS = new Set([
  "node_modules",
  "dist",
  ".git",
  ".venv",
  "data",
  "master-plan",
]);

/**
 * Positive Clean-Room Gate (never embeds a blacklist of real PII — avoids the Sanitizer Paradox):
 * 1. Blocks bundled reference binaries (.pdf, .xlsx, .csv, .vcf, .sqlite) in tracked directories.
 * 2. Enforces RFC 2606 / synthetic-only domains for any email literal in source, HTML or tests.
 * 3. Blocks unmasked CPF literals (XXX.XXX.XXX-XX) or leaked API key prefixes.
 */
const ALLOWED_EMAIL_DOMAIN =
  /(?:^|\.)(?:example\.(?:com|org|net)|test|invalid|localhost|local|openride\.dev)$/i;
const EMAIL_REGEX = /\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;
const FORMATTED_CPF_REGEX = /\b\d{3}\.\d{3}\.\d{3}-\d{2}\b/;
const SECRET_REGEX =
  /AIza[0-9A-Za-z\-_]{35}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{36}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY/;

function walkTrackedSource(dir: string, acc: string[] = []): string[] {
  if (!fs.existsSync(dir)) return acc;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (IGNORED_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkTrackedSource(full, acc);
    } else {
      acc.push(full);
    }
  }
  return acc;
}

describe("Clean-Room Data & LGPD Hygiene Gate", () => {
  const files = walkTrackedSource(REPO_ROOT);

  it("never bundles reference PDFs, spreadsheets, contact lists or SQLite DBs in tracked directories", () => {
    const forbidden = files.filter((f) => /\.(pdf|xlsx|xls|csv|vcf|sqlite|db)$/i.test(f));
    expect(forbidden).toEqual([]);
  });

  it("uses exclusively RFC 2606 or synthetic domains for email literals across code, UI and tests", () => {
    const violations: string[] = [];
    for (const file of files) {
      if (!/\.(ts|tsx|js|html|json|py)$/i.test(file)) continue;
      if (path.basename(file) === "package-lock.json") continue;
      const content = fs.readFileSync(file, "utf-8");
      for (const match of content.matchAll(EMAIL_REGEX)) {
        const domain = match[1]!;
        if (!ALLOWED_EMAIL_DOMAIN.test(domain)) {
          violations.push(`${path.relative(REPO_ROOT, file)}: non-synthetic email '${match[0]}'`);
        }
      }
    }
    expect(violations).toEqual([]);
  });

  it("contains zero formatted CPF numbers and zero leaked API keys/private keys", () => {
    const violations: string[] = [];
    for (const file of files) {
      if (!/\.(ts|tsx|js|html|json|md|py)$/i.test(file)) continue;
      if (path.basename(file) === "package-lock.json") continue;
      const content = fs.readFileSync(file, "utf-8");
      if (FORMATTED_CPF_REGEX.test(content)) {
        violations.push(`${path.relative(REPO_ROOT, file)}: formatted CPF pattern detected`);
      }
      if (SECRET_REGEX.test(content)) {
        violations.push(`${path.relative(REPO_ROOT, file)}: potential secret/private key detected`);
      }
    }
    expect(violations).toEqual([]);
  });
});
