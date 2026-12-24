// What both screens for moving accounts need.
import { badge, t } from "../kit/dom.js";

const STATES = {
  PENDING: ["info", "server.transfers.waiting"],
  RUNNING: ["info", "server.transfers.running"],
  PAUSED: ["warn", "server.transfers.paused"],
  COMPLETED: ["good", "server.transfers.completed"],
  ABORTED: ["bad", "server.transfers.aborted"],
  FAILED: ["bad", "server.transfers.failed"],
};

/** The state of a whole transfer, as a badge. */
export const stateOf = (s) => badge(STATES[s.state][0], t(STATES[s.state][1]));
