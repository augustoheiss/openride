export type RideState =
  | "REQUESTED"
  | "EVALUATING"
  | "QUOTED"
  | "HANDING_OFF"
  | "COUNTER_OFFERED"
  | "HELD"
  | "CONFIRMED"
  | "COMPLETED"
  | "REJECTED"
  | "EXPIRED"
  | "CANCELLED";

export type A2ATaskLifecycleState =
  | "TASK_STATE_SUBMITTED"
  | "TASK_STATE_WORKING"
  | "TASK_STATE_INPUT_REQUIRED"
  | "TASK_STATE_COMPLETED"
  | "TASK_STATE_FAILED"
  | "TASK_STATE_REJECTED"
  | "TASK_STATE_CANCELED";

export const ALLOWED_RIDE_TRANSITIONS: Readonly<Record<RideState, readonly RideState[]>> = {
  REQUESTED: ["EVALUATING", "REJECTED", "CANCELLED"],
  EVALUATING: ["QUOTED", "HANDING_OFF", "REJECTED"],
  HANDING_OFF: ["QUOTED", "REJECTED", "EXPIRED"],
  QUOTED: ["COUNTER_OFFERED", "HELD", "EXPIRED", "CANCELLED", "REJECTED"],
  COUNTER_OFFERED: ["QUOTED", "REJECTED", "EXPIRED", "CANCELLED"],
  HELD: ["CONFIRMED", "EXPIRED", "CANCELLED"],
  CONFIRMED: ["COMPLETED", "CANCELLED"],
  COMPLETED: [],
  REJECTED: [],
  EXPIRED: [],
  CANCELLED: [],
};

export class InvalidStateTransitionError extends Error {
  readonly code = "INVALID_STATE_TRANSITION";
  readonly from: RideState;
  readonly to: RideState;

  constructor(from: RideState, to: RideState) {
    super(`Invalid OpenRide state transition: ${from} -> ${to}`);
    this.name = "InvalidStateTransitionError";
    this.from = from;
    this.to = to;
  }
}

export function canTransitionRideState(from: RideState, to: RideState): boolean {
  return ALLOWED_RIDE_TRANSITIONS[from].includes(to);
}

export function assertRideStateTransition(from: RideState, to: RideState): RideState {
  if (!canTransitionRideState(from, to)) {
    throw new InvalidStateTransitionError(from, to);
  }
  return to;
}

export function isTerminalRideState(state: RideState): boolean {
  return ALLOWED_RIDE_TRANSITIONS[state].length === 0;
}

export function mapRideStateToA2ATaskState(state: RideState): A2ATaskLifecycleState {
  switch (state) {
    case "REQUESTED":
      return "TASK_STATE_SUBMITTED";
    case "EVALUATING":
    case "HANDING_OFF":
    case "COUNTER_OFFERED":
    case "HELD":
      return "TASK_STATE_WORKING";
    case "QUOTED":
      return "TASK_STATE_INPUT_REQUIRED";
    case "CONFIRMED":
    case "COMPLETED":
      return "TASK_STATE_COMPLETED";
    case "REJECTED":
      return "TASK_STATE_REJECTED";
    case "EXPIRED":
      return "TASK_STATE_FAILED";
    case "CANCELLED":
      return "TASK_STATE_CANCELED";
  }
}
