import { describe, expect, it } from "vitest";
import {
  ALLOWED_RIDE_TRANSITIONS,
  InvalidStateTransitionError,
  assertRideStateTransition,
  canTransitionRideState,
  isTerminalRideState,
  mapRideStateToA2ATaskState,
  type RideState,
} from "@openride/protocol";

describe("OpenRide State Machine", () => {
  it("allows the canonical happy path REQUESTED -> EVALUATING -> QUOTED -> HELD -> CONFIRMED", () => {
    const chain: RideState[] = ["REQUESTED", "EVALUATING", "QUOTED", "HELD", "CONFIRMED"];
    for (let i = 0; i < chain.length - 1; i++) {
      const from = chain[i]!;
      const to = chain[i + 1]!;
      expect(canTransitionRideState(from, to)).toBe(true);
      expect(assertRideStateTransition(from, to)).toBe(to);
    }
  });

  it("allows handoff and counter-offer paths", () => {
    expect(assertRideStateTransition("EVALUATING", "HANDING_OFF")).toBe("HANDING_OFF");
    expect(assertRideStateTransition("HANDING_OFF", "QUOTED")).toBe("QUOTED");
    expect(assertRideStateTransition("QUOTED", "COUNTER_OFFERED")).toBe("COUNTER_OFFERED");
    expect(assertRideStateTransition("COUNTER_OFFERED", "QUOTED")).toBe("QUOTED");
  });

  it("rejects illegal jumps and transitions out of terminal states", () => {
    const illegalPairs: Array<[RideState, RideState]> = [
      ["REQUESTED", "CONFIRMED"],
      ["REQUESTED", "HELD"],
      ["EVALUATING", "CONFIRMED"],
      ["QUOTED", "CONFIRMED"],
      ["EXPIRED", "CONFIRMED"],
      ["REJECTED", "QUOTED"],
      ["CANCELLED", "HELD"],
      ["CONFIRMED", "HELD"],
    ];

    for (const [from, to] of illegalPairs) {
      expect(canTransitionRideState(from, to)).toBe(false);
      expect(() => assertRideStateTransition(from, to)).toThrowError(InvalidStateTransitionError);
    }
  });

  it("identifies terminal states and maps every state to A2A v1.0 TaskState", () => {
    const allStates = Object.keys(ALLOWED_RIDE_TRANSITIONS) as RideState[];
    expect(isTerminalRideState("REJECTED")).toBe(true);
    expect(isTerminalRideState("EXPIRED")).toBe(true);
    expect(isTerminalRideState("CANCELLED")).toBe(true);
    expect(isTerminalRideState("CONFIRMED")).toBe(false); // Can still be cancelled with audit

    expect(mapRideStateToA2ATaskState("REQUESTED")).toBe("TASK_STATE_SUBMITTED");
    expect(mapRideStateToA2ATaskState("QUOTED")).toBe("TASK_STATE_INPUT_REQUIRED");
    expect(mapRideStateToA2ATaskState("CONFIRMED")).toBe("TASK_STATE_COMPLETED");
    expect(mapRideStateToA2ATaskState("REJECTED")).toBe("TASK_STATE_REJECTED");
    expect(mapRideStateToA2ATaskState("EXPIRED")).toBe("TASK_STATE_FAILED");
    expect(mapRideStateToA2ATaskState("CANCELLED")).toBe("TASK_STATE_CANCELED");

    for (const st of allStates) {
      expect(mapRideStateToA2ATaskState(st)).toMatch(/^TASK_STATE_/);
    }
  });
});
