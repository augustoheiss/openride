import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { startDemoNetwork } from "./network-runner.js";

function resolveVenvPython(repoRoot: string): string {
  const candidates = [
    path.join(repoRoot, ".venv", "Scripts", "python.exe"),
    path.join(repoRoot, ".venv", "bin", "python"),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    `Python .venv not found under ${repoRoot}. Run: python -m venv .venv && .venv/Scripts/python -m pip install -r interop/python-passenger/requirements.txt`,
  );
}

async function main() {
  const repoRoot = path.resolve(import.meta.dirname, "../../..");
  const pythonExe = resolveVenvPython(repoRoot);
  const scriptPath = path.join(repoRoot, "interop", "python-passenger", "passenger_a2a_client.py");

  const net = await startDemoNetwork();
  try {
    console.log("====================================================================");
    console.log("  OpenRide Interop Test — TypeScript A2A v1.0 Servers <-> Python SDK");
    console.log("====================================================================");
    console.log(`TS Driver Alfa: ${net.alfa.url}`);
    console.log(`TS Driver Beta: ${net.beta.url}`);
    console.log(`Python runtime: ${pythonExe}\n`);

    const exitCode = await new Promise<number>((resolve, reject) => {
      const child = spawn(
        pythonExe,
        [scriptPath, "--alfa-url", net.alfa.url, "--beta-url", net.beta.url],
        { stdio: "inherit" },
      );
      child.on("error", reject);
      child.on("close", (code) => resolve(code ?? 1));
    });

    if (exitCode !== 0) {
      throw new Error(`Python interop client exited with code ${exitCode}`);
    }

    // Verify Beta's TypeScript SQLite ledger actually persisted the booking created by Python!
    const betaSlots = net.beta.ledger.listActiveSlots("driver-beta");
    if (betaSlots.length < 1) {
      throw new Error("Expected at least 1 persisted booking in TS driver-beta SQLite ledger!");
    }
    console.log(
      `\n[TS Server Verification] ✓ driver-beta SQLite ledger holds ${betaSlots.length} booking(s) confirmed by Python A2A client!`,
    );
  } finally {
    await net.close();
  }
}

main().catch((err) => {
  console.error("Interop test failed:", err);
  process.exit(1);
});
