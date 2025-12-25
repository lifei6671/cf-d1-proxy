export class GatekeeperDO {
  state: DurableObjectState;

  // token bucket state
  tokens = 0;
  lastRefill = 0;

  // replay window seconds
  nonceTTL = 180; // 3 minutes

  // rate limit: 60 req/min 默认
  capacity = 60;
  refillPerSec = 1; // 60/min

  constructor(state: DurableObjectState) {
    this.state = state;
  }

  async fetch(request: Request): Promise<Response> {
    if (request.method !== "POST") return new Response("method not allowed", { status: 405 });

    const body = await request.json().catch(() => null) as any;
    const keyId = String(body?.keyId || "");
    const ts = Number(body?.ts);
    const nonce = String(body?.nonce || "");
    const cost = Math.max(1, Math.min(Number(body?.cost ?? 1), 10));

    if (!keyId || !Number.isFinite(ts) || !nonce) {
      return new Response(JSON.stringify({ ok: false, error: { msg: "bad gate request" } }), { status: 400 });
    }

    // 防重放：nonceKey = nonce + ts（可选：仅 nonce 也行）
    // 使用 storage 记录已见 nonce，短 TTL
    const nonceKey = `n:${ts}:${nonce}`;
    const seen = await this.state.storage.get<number>(nonceKey);
    if (seen) {
      return new Response(JSON.stringify({ ok: false, error: { msg: "replay detected" } }), { status: 409 });
    }

    // 写入 nonce，并设置过期
    // Durable Objects 的 storage 支持 put with expirationTtl
    await this.state.storage.put(nonceKey, 1, { expirationTtl: this.nonceTTL } as any);

    // 限流：token bucket
    const now = Math.floor(Date.now() / 1000);
    await this.refill(now);

    if (this.tokens < cost) {
      return new Response(JSON.stringify({ ok: false, error: { msg: "rate limited" } }), { status: 429 });
    }
    this.tokens -= cost;
    await this.persist(now);

    return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "Content-Type": "application/json" } });
  }

  async refill(nowSec: number) {
    // lazy load
    if (this.lastRefill === 0) {
      const st = await this.state.storage.get<any>("tb");
      if (st) {
        this.tokens = st.tokens ?? this.capacity;
        this.lastRefill = st.lastRefill ?? nowSec;
      } else {
        this.tokens = this.capacity;
        this.lastRefill = nowSec;
      }
    }

    const delta = Math.max(0, nowSec - this.lastRefill);
    if (delta > 0) {
      this.tokens = Math.min(this.capacity, this.tokens + delta * this.refillPerSec);
      this.lastRefill = nowSec;
    }
  }

  async persist(nowSec: number) {
    // 每次都存，简单可靠；若你想更省 IO，可以每 N 秒存一次
    await this.state.storage.put("tb", { tokens: this.tokens, lastRefill: this.lastRefill }, { expirationTtl: 3600 } as any);
  }
}
