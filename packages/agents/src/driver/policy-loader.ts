import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DriverPolicySchema, type DriverPolicy } from "@openride/protocol";

export function loadDriverPolicyFromFile(filePath: string): DriverPolicy {
  const raw = fs.readFileSync(filePath, "utf-8");
  return DriverPolicySchema.parse(JSON.parse(raw));
}

/**
 * Validates policy strictly with Zod before writing to a sibling temp file
 * and atomically renaming into place so a failure never corrupts the existing file.
 */
export function saveDriverPolicyAtomic(filePath: string, candidate: unknown): DriverPolicy {
  const validated = DriverPolicySchema.parse(candidate);
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });

  const tmpPath = `${filePath}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(validated, null, 2)}\n`, "utf-8");
  fs.renameSync(tmpPath, filePath);
  return validated;
}

export function ensureDriverPolicyFile(filePath: string, fallbackPolicy: DriverPolicy): DriverPolicy {
  if (fs.existsSync(filePath)) {
    return loadDriverPolicyFromFile(filePath);
  }
  return saveDriverPolicyAtomic(filePath, fallbackPolicy);
}
