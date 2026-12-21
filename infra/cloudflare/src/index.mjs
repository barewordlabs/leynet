/**
 * Cloudflare Worker + Durable Object entrypoint for the LeyNet v1
 * `/v1/meet` LNR1 multi-app meeting-point switch.
 */
import { DurableObject } from "cloudflare:workers";
import { LIMITS_DEFAULT, MeetingSwitchCore, validateUpgradeRequest } from "./switch.mjs";

const SWITCH_INSTANCE_NAME = "primary";

export class LeyNetMeetingSwitch extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.core = new MeetingSwitchCore(
      {
        getWebSockets: () => this.ctx.getWebSockets(),
        acceptWebSocket: (ws) => this.ctx.acceptWebSocket(ws),
        getAlarm: () => this.ctx.storage.getAlarm(),
        setAlarm: (ts) => this.ctx.storage.setAlarm(ts),
        now: () => Date.now(),
        newId: () => crypto.randomUUID(),
        log: (event, fields = {}) => {
          console.log(JSON.stringify({ event, ...fields }));
        },
      },
      LIMITS_DEFAULT,
    );
  }

  async fetch(request) {
    const check = validateUpgradeRequest(request);
    if (!check.ok) {
      return new Response(null, { status: check.status });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const sourceIp = request.headers.get("cf-connecting-ip") ?? "";

    const accepted = await this.core.acceptSocket(server, sourceIp);
    if (!accepted) {
      return new Response(null, { status: 503 });
    }

    return new Response(null, {
      status: 101,
      webSocket: client,
    });
  }

  async webSocketMessage(ws, message) {
    await this.core.handleMessage(ws, message);
  }

  async webSocketClose(ws, code, reason) {
    this.core.handleClose(ws, code, reason);
  }

  async webSocketError(ws) {
    this.core.handleError(ws);
  }

  async alarm() {
    await this.core.handleAlarm();
  }
}

export default {
  async fetch(request, env) {
    const check = validateUpgradeRequest(request);
    if (!check.ok) {
      return new Response(null, { status: check.status });
    }
    const stub = env.MEETING_SWITCH.getByName(SWITCH_INSTANCE_NAME);
    return stub.fetch(request);
  },
};
