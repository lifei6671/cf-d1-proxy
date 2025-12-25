/* ============================================================
 * Cloudflare Worker: D1 Universal SQL Proxy
 * - HMAC authentication
 * - Anti-replay (nonce)
 * - Rate limit (Durable Object)
 * ============================================================ */

export interface Env {
  DB: D1Database;
  GATE: DurableObjectNamespace;
  HMAC_KEYS_JSON: string;
}

/* ====================== 工具函数 ====================== */

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function normalizeSql(sql: string) {
  return sql.trim().replace(/;+\s*$/g, "");
}

function enforceLimit(sql: string, maxRows: number) {
  const upper = sql.toUpperCase();
  if (!upper.includes("LIMIT")) {
    return `${sql} LIMIT ${maxRows}`;
  }
  return sql.replace(/LIMIT\s+(\d+)/i, (m, n) => {
    const v = parseInt(n, 10);
    return Number.isFinite(v) && v > maxRows ? `LIMIT ${maxRows}` : m;
  });
}

function isSafeSql(sql: string, allowWrite: boolean) {
  const s = sql.toUpperCase();

  if (s.includes(";")) return { ok: false, reason: "multi-statement not allowed" };

  const deny = [
    "ATTACH", "DETACH", "PRAGMA", "VACUUM", "REINDEX",
    "ALTER", "DROP", "CREATE", "TRIGGER", "VIEW",
    "BEGIN", "COMMIT", "ROLLBACK",
  ];
  for (const k of deny) {
    if (s.includes(k)) return { ok: false, reason: `keyword not allowed: ${k}` };
  }

  const isSelect = s.startsWith("SELECT") || s.startsWith("WITH");
  const isInsert = s.startsWith("INSERT");
  const isUpdate = s.startsWith("UPDATE");
  const isDelete = s.startsWith("DELETE");

  if (!(isSelect || isInsert || isUpdate || isDelete)) {
    return { ok: false, reason: "statement type not allowed" };
  }
  if (!allowWrite && !isSelect) {
    return { ok: false, reason: "readonly key: write not allowed" };
  }

  return { ok: true, isSelect };
}

function hex(buf: ArrayBuffer) {
  return [...new Uint8Array(buf)].map(x => x.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(data: ArrayBuffer) {
  return hex(await crypto.subtle.digest("SHA-256", data));
}

async function hmacVerify(secretB64: string, msg: string, sigB64: string) {
  const secret = Uint8Array.from(atob(secretB64), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey(
    "raw",
    secret,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"]
  );
  const sig = Uint8Array.from(atob(sigB64), c => c.charCodeAt(0));
  return crypto.subtle.verify("HMAC", key, sig, new TextEncoder().encode(msg));
}

/* ====================== Durable Object ====================== */

export class GatekeeperDO {
  state: DurableObjectState;

  capacity = 60;
  refillPerSec = 1;
  nonceTTL = 180;

  tokens = 0;
  lastRefill = 0;

  constructor(state: DurableObjectState) {
    this.state = state;
  }

  async fetch(req: Request): Promise<Response> {
    const body = await req.json().catch(() => null) as any;
    const nonceKey = `n:${body?.ts}:${body?.nonce}`;

    if (!body?.nonce || !body?.ts) {
      return json({ ok: false, error: { msg: "bad gate request" } }, 400);
    }

    // replay protection
    if (await this.state.storage.get(nonceKey)) {
      return json({ ok: false, error: { msg: "replay detected" } }, 409);
    }
    await this.state.storage.put(nonceKey, 1, { expirationTtl: this.nonceTTL });

    const now = Math.floor(Date.now() / 1000);
    await this.refill(now);

    if (this.tokens < 1) {
      return json({ ok: false, error: { msg: "rate limited" } }, 429);
    }
    this.tokens -= 1;
    await this.persist();

    return json({ ok: true });
  }

  async refill(now: number) {
    if (this.lastRefill === 0) {
      const st = await this.state.storage.get<any>("tb");
      if (st) {
        this.tokens = st.tokens;
        this.lastRefill = st.lastRefill;
        return;
      }
      this.tokens = this.capacity;
      this.lastRefill = now;
    }
    const delta = Math.max(0, now - this.lastRefill);
    if (delta > 0) {
      this.tokens = Math.min(this.capacity, this.tokens + delta * this.refillPerSec);
      this.lastRefill = now;
    }
  }

  async persist() {
    await this.state.storage.put(
      "tb",
      { tokens: this.tokens, lastRefill: this.lastRefill },
      { expirationTtl: 3600 }
    );
  }
}

/* ====================== 主 Worker ====================== */

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method !== "POST") {
      return json({ ok: false, error: { msg: "method not allowed" } }, 405);
    }

    const url = new URL(request.url);
    if (url.pathname !== "/v1/sql") {
      return json({ ok: false, error: { msg: "not found" } }, 404);
    }

    const raw = await request.arrayBuffer();
    if (!raw.byteLength) {
      return json({ ok: false, error: { msg: "empty body" } }, 400);
    }

    const keyId = request.headers.get("X-Key-Id") || "";
    const ts = request.headers.get("X-Timestamp") || "";
    const nonce = request.headers.get("X-Nonce") || "";
    const sig = request.headers.get("X-Signature") || "";

    if (!keyId || !ts || !nonce || !sig) {
      return json({ ok: false, error: { msg: "missing auth headers" } }, 401);
    }

    const keys = JSON.parse(env.HMAC_KEYS_JSON || "{}");
    const cfg = keys[keyId];
    if (!cfg) {
      return json({ ok: false, error: { msg: "unknown key" } }, 401);
    }

    const tsNum = parseInt(ts, 10);
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isFinite(tsNum) || Math.abs(now - tsNum) > 120) {
      return json({ ok: false, error: { msg: "timestamp out of window" } }, 401);
    }

    const bodyHash = await sha256Hex(raw);
    const canonical = `v1\nPOST\n/v1/sql\n${ts}\n${nonce}\n${bodyHash}`;

    if (!(await hmacVerify(cfg.secret, canonical, sig))) {
      return json({ ok: false, error: { msg: "bad signature" } }, 401);
    }

    // Gatekeeper DO
    const id = env.GATE.idFromName(`k:${keyId}`);
    const gate = env.GATE.get(id);
    const gateResp = await gate.fetch("https://gate", {
      method: "POST",
      body: JSON.stringify({ keyId, ts: tsNum, nonce }),
    });
    if (!gateResp.ok) {
      return json({ ok: false, error: { msg: "gate rejected" } }, gateResp.status);
    }

    // execute sql
    const body = JSON.parse(new TextDecoder().decode(raw));
    const params = Array.isArray(body.params) ? body.params : [];
    const mode = body.mode === "all" ? "all" : "raw";
    const maxRows = Math.max(1, Math.min(body.maxRows ?? 200, 1000));

    let sql = normalizeSql(body.sql);
    const safe = isSafeSql(sql, cfg.mode === "rw");
    if (!safe.ok) {
      return json({ ok: false, error: { msg: safe.reason } }, 400);
    }
    if (safe.isSelect) {
      sql = enforceLimit(sql, maxRows);
    }

    try {
      const stmt = env.DB.prepare(sql).bind(...params);
      if (safe.isSelect) {
        if (mode === "all") {
          const r = await stmt.all();
          return json({ ok: true, results: r.results, meta: r.meta });
        }
        const r = await stmt.raw();
        return json({ ok: true, results: r });
      }
      const r = await stmt.run();
      return json({ ok: true, meta: r.meta });
    } catch (e: any) {
      return json({ ok: false, error: { msg: e?.message || String(e) } }, 500);
    }
  },
};
