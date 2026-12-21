import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "./src/index.mjs" with { type: "cf-worker" };

const domains = (process.env.LEYNET_DOMAINS ?? "")
  .split(",")
  .map((d) => d.trim())
  .filter(Boolean);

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
      MEETING_SWITCH: bindings.durableObject({
        worker: "leynet-meet",
        exportName: "LeyNetMeetingSwitch",
      }),
    },
  },
});
