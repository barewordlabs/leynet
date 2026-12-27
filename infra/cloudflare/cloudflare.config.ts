import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "./src/index.mjs" with { type: "cf-worker" };

const domains = (process.env.LEYNET_DOMAINS ?? "")
  .split(",")
  .map((d) => d.trim())
  .filter(Boolean);

// Section 7.6 and 7.7 of `specs/leynet-v1.md`, and the README here.
const settings = Object.fromEntries(
  ["LEYNET_PASS_KEYS", "LEYNET_BLOCKED_HOLDERS", "LEYNET_LIMITS", "LEYNET_INSTANCES"].flatMap(
    (name) => (process.env[name] ? [[name, bindings.text(process.env[name])]] : []),
  ),
);

export default defineConfig({
  worker: {
    name: "leynet-meet",
    entrypoint,
    compatibilityDate: "2026-12-20",
    ...(domains.length > 0 ? { domains } : {}),
    observability: {
      enabled: true,
      logs: {
        enabled: true,
        invocationLogs: false,
      },
      traces: {
        enabled: false,
      },
    },
    exports: {
      LeyNetMeetingSwitch: exports.durableObject({ storage: "sqlite" }),
    },
    env: {
      ...settings,
      MEETING_SWITCH: bindings.durableObject({
        worker: "leynet-meet",
        exportName: "LeyNetMeetingSwitch",
      }),
    },
  },
});
