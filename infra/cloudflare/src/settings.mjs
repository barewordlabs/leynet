/**
 * What an operator can set, as text variables of the Worker. A mistake there must not
 * open the meeting point to everybody, so nothing works until it is corrected.
 */
import { Passes } from "./pass.mjs";
import { LIMITS_DEFAULT } from "./switch.mjs";

/**
 * The smallest and the largest value of each limit. The Rust switch has the same, but it
 * can hold more connections than a Durable Object, which accepts 32,768 WebSockets.
 */
const RANGES = {
  connections: [8, 32768],
  handshakes: [2, 32768],
  perSource: [2, 32768],
  attemptsPerMinute: [4, 60000],
  offersPerSource: [1, 1024],
  bytesPerSecond: [16384, 268435456],
  perPass: [1, 65536],
  relayAllowance: [0, 4294967295],
  relayAllowancePerSecond: [0, 4294967295],
};

const list = (text) => (text ?? "").split(",").map((part) => part.trim()).filter(Boolean);

function readLimits(text) {
  const given = text ? JSON.parse(text) : {};
  if (given === null || typeof given !== "object" || Array.isArray(given)) {
    throw new Error("LEYNET_LIMITS takes a JSON object");
  }
  for (const [name, value] of Object.entries(given)) {
    const [least, most] = Object.hasOwn(RANGES, name) ? RANGES[name] : [];
    if (!Number.isInteger(value) || !(value >= least && value <= most)) {
      throw new Error(`LEYNET_LIMITS: ${name} is unknown or out of range`);
    }
  }
  const limits = { ...LIMITS_DEFAULT, ...given };
  const { connections, handshakes, perSource, relayAllowance, relayAllowancePerSecond } = limits;
  if (handshakes > connections || perSource > connections) {
    throw new Error("LEYNET_LIMITS: handshakes and perSource have to fit into connections");
  }
  const back = relayAllowancePerSecond;
  // Less would not carry the heartbeats of a few devices.
  const fine =
    relayAllowance === 0
      ? back === 0
      : relayAllowance >= 262144 && back >= 1024 && back <= relayAllowance;
  if (!fine) {
    throw new Error("LEYNET_LIMITS: relayAllowance and relayAllowancePerSecond do not fit");
  }
  return limits;
}

export function readSettings(env) {
  const keys = list(env.LEYNET_PASS_KEYS);
  const blocked = list(env.LEYNET_BLOCKED_HOLDERS);
  if (keys.length === 0 && blocked.length > 0) {
    throw new Error("LEYNET_BLOCKED_HOLDERS needs LEYNET_PASS_KEYS");
  }
  const instances = Number(env.LEYNET_INSTANCES || 1);
  if (!Number.isInteger(instances) || instances < 1 || instances > 256) {
    throw new Error("LEYNET_INSTANCES takes a number from 1 to 256");
  }
  return {
    limits: readLimits(env.LEYNET_LIMITS),
    passes: keys.length > 0 ? new Passes(keys, blocked) : null,
    instances,
  };
}

/**
 * The name of the instance behind a door. Both sides of a room come through the same
 * door. Devices that do not know doors all go to the first one.
 */
export function instanceName(door, instances) {
  const at = door === null ? 0 : door % instances;
  return at === 0 ? "primary" : `instance-${at}`;
}
