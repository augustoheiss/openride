import fs from "node:fs";
import path from "node:path";
import {
  DriverPolicySchema,
  HmacJwtPeerAuth,
  type DriverPolicy,
} from "@openride/protocol";
import {
  PassengerAgentClient,
  startDriverAgentServer,
  type AgentTraceEvent,
  type RunningDriverAgentServer,
} from "@openride/agents";

interface NetworkFixture {
  networkName: string;
  busyBookingForAlfa: {
    passengerId: string;
    startAtIso: string;
    endAtIso: string;
    fareCents: number;
  };
  drivers: DriverPolicy[];
}

export interface RunningDemoNetwork {
  networkName: string;
  alfa: RunningDriverAgentServer;
  beta: RunningDriverAgentServer;
  gamma: RunningDriverAgentServer;
  all: RunningDriverAgentServer[];
  passenger: PassengerAgentClient;
  traces: AgentTraceEvent[];
  close(): Promise<void>;
}

export async function startDemoNetwork(options?: {
  onTrace?: (event: AgentTraceEvent) => void;
  basePort?: number;
}): Promise<RunningDemoNetwork> {
  const fixturePath = path.resolve(import.meta.dirname, "../fixtures/network-demo.json");
  const raw = JSON.parse(fs.readFileSync(fixturePath, "utf-8")) as NetworkFixture;
  const policies = raw.drivers.map((d) => DriverPolicySchema.parse(d));

  const secret =
    process.env.OPENRIDE_NETWORK_SECRET || "openride-sim-closed-network-secret-32-chars";
  const peerAuth = new HmacJwtPeerAuth(
    secret,
    policies.map((p) => p.driverId),
  );

  const traces: AgentTraceEvent[] = [];
  const handleTrace = (ev: AgentTraceEvent) => {
    traces.push(ev);
    options?.onTrace?.(ev);
  };

  const pAlfa = policies.find((p) => p.driverId === "driver-alfa")!;
  const pBeta = policies.find((p) => p.driverId === "driver-beta")!;
  const pGamma = policies.find((p) => p.driverId === "driver-gamma")!;

  const basePort = options?.basePort ?? 0;
  const beta = await startDriverAgentServer({
    policy: pBeta,
    port: basePort ? basePort + 1 : 0,
    peerAuth,
    onTrace: handleTrace,
  });
  const gamma = await startDriverAgentServer({
    policy: pGamma,
    port: basePort ? basePort + 2 : 0,
    peerAuth,
    onTrace: handleTrace,
  });

  // Wire Alfa's trusted peer network with bilateral referral credit (R$ 3,00)
  pAlfa.trustedPeers = [
    {
      agentId: beta.driverId,
      displayName: beta.policy.displayName,
      url: beta.url,
      referralCreditCents: 300,
    },
    {
      agentId: gamma.driverId,
      displayName: gamma.policy.displayName,
      url: gamma.url,
      referralCreditCents: 300,
    },
  ];

  const alfa = await startDriverAgentServer({
    policy: pAlfa,
    port: basePort || 0,
    peerAuth,
    onTrace: handleTrace,
  });

  // Seed Alfa's busy morning slot so handoff scenarios trigger immediately
  alfa.ledger.confirmSlot({
    driverId: alfa.driverId,
    passengerId: raw.busyBookingForAlfa.passengerId,
    quoteId: "q-seed-alfa-morning",
    requestId: "req-seed-alfa-morning",
    idempotencyKey: "idem-seed-alfa-morning",
    startAtIso: raw.busyBookingForAlfa.startAtIso,
    endAtIso: raw.busyBookingForAlfa.endAtIso,
    fareCents: raw.busyBookingForAlfa.fareCents,
    bookingId: "bk-seed-alfa-morning",
  });

  const all = [alfa, beta, gamma];
  const passenger = new PassengerAgentClient();

  return {
    networkName: raw.networkName,
    alfa,
    beta,
    gamma,
    all,
    passenger,
    traces,
    async close() {
      await Promise.all(all.map((srv) => srv.close()));
    },
  };
}
