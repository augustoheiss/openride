import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

export interface BackupSqliteOptions {
  dataDir: string;
  backupRootDir?: string;
  retentionDays?: number;
  now?: Date;
}

export interface BackupSqliteResult {
  snapshotDir: string;
  backedUpFiles: Array<{ source: string; target: string; integrityOk: boolean }>;
  backedUpPolicies: string[];
  prunedDirectories: string[];
}

function escapeSqlStringLiteral(value: string): string {
  return value.replace(/'/g, "''");
}

function formatDateFolder(date: Date): string {
  const y = date.getUTCFullYear();
  const m = String(date.getUTCMonth() + 1).padStart(2, "0");
  const d = String(date.getUTCDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

/**
 * Performs an online atomic snapshot of every SQLite database under `<dataDir>/db`
 * using SQLite's native `VACUUM INTO` (safe while WAL mode is actively serving writes!),
 * verifies `PRAGMA integrity_check === 'ok'` on each backup, and prunes snapshots older
 * than `retentionDays`.
 */
export function backupSqliteDatabases(options: BackupSqliteOptions): BackupSqliteResult {
  const now = options.now ?? new Date();
  const rawRetention = options.retentionDays ?? 14;
  const retentionDays =
    Number.isFinite(rawRetention) && rawRetention >= 1 ? Math.floor(rawRetention) : 14;
  const dbDir = path.join(options.dataDir, "db");
  const backupRootDir = options.backupRootDir ?? path.join(options.dataDir, "backups");
  const todayFolder = formatDateFolder(now);
  const snapshotDir = path.join(backupRootDir, todayFolder);

  fs.mkdirSync(snapshotDir, { recursive: true });

  const backedUpFiles: Array<{ source: string; target: string; integrityOk: boolean }> = [];

  if (fs.existsSync(dbDir)) {
    const entries = fs
      .readdirSync(dbDir, { withFileTypes: true })
      .filter((e) => e.isFile() && e.name.endsWith(".sqlite"));

    for (const entry of entries) {
      const sourcePath = path.join(dbDir, entry.name);
      const targetPath = path.join(snapshotDir, entry.name);
      const tempPath = `${targetPath}.${process.pid}.${Date.now()}.tmp`;

      if (fs.existsSync(tempPath)) {
        fs.rmSync(tempPath, { force: true });
      }

      try {
        const srcDb = new DatabaseSync(sourcePath);
        try {
          srcDb.exec("PRAGMA busy_timeout = 5000;");
          srcDb.exec(`VACUUM INTO '${escapeSqlStringLiteral(tempPath)}';`);
        } finally {
          srcDb.close();
        }

        // Verify integrity on the temporary snapshot BEFORE replacing any previous good backup!
        const verifyDb = new DatabaseSync(tempPath, { readOnly: true });
        let integrityOk = false;
        try {
          const row = verifyDb.prepare("PRAGMA integrity_check;").get() as
            | { integrity_check?: string }
            | undefined;
          integrityOk = row?.integrity_check === "ok";
        } finally {
          verifyDb.close();
        }

        if (!integrityOk) {
          throw new Error(`Backup integrity check failed for ${targetPath}`);
        }

        // Atomic swap: preserves the existing good same-day backup if anything above failed
        fs.renameSync(tempPath, targetPath);
        backedUpFiles.push({ source: sourcePath, target: targetPath, integrityOk });
      } catch (err) {
        fs.rmSync(tempPath, { force: true });
        throw err;
      }
    }
  }

  // Copy driver policies/*.json atomically into snapshot (NEVER copies kyc-vault/ per LGPD!)
  const backedUpPolicies: string[] = [];
  const policiesDir = path.join(options.dataDir, "policies");
  if (fs.existsSync(policiesDir)) {
    const policyFiles = fs
      .readdirSync(policiesDir, { withFileTypes: true })
      .filter((e) => e.isFile() && e.name.endsWith(".json") && !e.name.endsWith(".tmp"));
    if (policyFiles.length > 0) {
      const targetPoliciesDir = path.join(snapshotDir, "policies");
      fs.mkdirSync(targetPoliciesDir, { recursive: true });
      for (const entry of policyFiles) {
        const src = path.join(policiesDir, entry.name);
        const dst = path.join(targetPoliciesDir, entry.name);
        const tmp = `${dst}.tmp`;
        fs.copyFileSync(src, tmp);
        fs.renameSync(tmp, dst);
        backedUpPolicies.push(dst);
      }
    }
  }

  // Prune old daily snapshot folders beyond retentionDays (never prune today's freshly created snapshot!)
  const prunedDirectories: string[] = [];
  const todayStartUtcMs = Date.parse(`${todayFolder}T00:00:00.000Z`);
  const cutoffMs = todayStartUtcMs - retentionDays * 24 * 3_600_000;
  if (fs.existsSync(backupRootDir)) {
    for (const entry of fs.readdirSync(backupRootDir, { withFileTypes: true })) {
      if (!entry.isDirectory() || !/^\d{4}-\d{2}-\d{2}$/.test(entry.name)) continue;
      if (entry.name === todayFolder) continue;
      const folderTimeMs = Date.parse(`${entry.name}T00:00:00.000Z`);
      if (Number.isFinite(folderTimeMs) && folderTimeMs < cutoffMs) {
        const full = path.join(backupRootDir, entry.name);
        fs.rmSync(full, { recursive: true, force: true });
        prunedDirectories.push(full);
      }
    }
  }

  return { snapshotDir, backedUpFiles, backedUpPolicies, prunedDirectories };
}

const isDirectEntry =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(import.meta.filename);

if (isDirectEntry) {
  const modeArg = process.argv.find((a) => a.startsWith("--mode="))?.slice("--mode=".length);
  const dataDirArg = process.argv.find((a) => a.startsWith("--data-dir="))?.slice("--data-dir=".length);
  const mode = (modeArg ?? process.env.OPENRIDE_MODE ?? "real").toLowerCase();
  const dataDir =
    dataDirArg ??
    path.resolve(import.meta.dirname, `../data/${mode === "real" ? "pilot-real" : "pilot"}`);
  const parsedRetention = Number(process.env.OPENRIDE_BACKUP_RETENTION_DAYS);
  const retentionDays =
    Number.isFinite(parsedRetention) && parsedRetention >= 1 ? Math.floor(parsedRetention) : 14;

  const result = backupSqliteDatabases({ dataDir, retentionDays });
  console.log(
    `[OpenRide Backup] ${result.backedUpFiles.length} banco(s) SQLite e ${result.backedUpPolicies.length} política(s) salvos atomicamente em ${result.snapshotDir} (PRAGMA integrity_check=ok).`,
  );
  if (result.prunedDirectories.length > 0) {
    console.log(`[OpenRide Backup] ${result.prunedDirectories.length} pasta(s) antiga(s) removida(s).`);
  }
}
