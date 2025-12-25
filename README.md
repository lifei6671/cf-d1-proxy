# CF D1 Proxy

一个基于 Cloudflare Workers 的 D1 SQL 代理，提供安全的请求鉴权与防护能力：

- HMAC 请求签名（防止重放、可控过期时间）
- 避免将 `API_KEY` 暴露给多个服务（通过签名服务统一生成签名）
- 每调用方维度的限流与并发限制
- SQL 安全检查（只读/写入控制、语句类型白名单、强制行数上限）

## 快速开始

- 安装依赖：`npm i`
- 部署：`npx wrangler deploy`

## 项目结构

- `src/index.ts`：Worker 主入口，包含
  - HMAC 校验、防重放、可控过期时间
  - 每调用方的速率/并发限制（内置内存计数器 + 可选 D1 防重放持久化）
  - D1 SQL 执行与安全检查（限制语句类型、行数上限）
- `src/gatekeeper_do.ts`：可选的 Durable Object 限流实现（令牌桶 + 防重放），更适合跨实例共享状态
- `wrangler.jsonc`：Wrangler 配置与绑定
- `package.json`：脚本与开发依赖

## Wrangler 配置

`wrangler.jsonc` 中需要按照你的环境调整以下项：

- D1 绑定

  ```jsonc
  "d1_databases": [{
    "binding": "DB",               // 与 Env 中的 DB 一致
    "database_name": "你的D1名称",
    "database_id": "Cloudflare分配的ID"
  }]
  ```
- Durable Object（可选）

  ```jsonc
  "durable_objects": {
    "bindings": [{
      "name": "GATE",
      "class_name": "GatekeeperDO"
    }]
  },
  "migrations": [{
    "tag": "v1",
    "new_sqlite_classes": ["GatekeeperDO"]
  }]
  ```

  若启用 DO 方案，建议在 `src/index.ts` 中按需接入该 DO（当前默认使用内置限流）。

## 环境变量与密钥

Worker 运行时从 `Env` 读取以下变量：

- `API_KEY`（secret）：管理员签名/直连密钥，允许写操作
- `READONLY_KEY`（secret，可选）：只读签名/直连密钥，仅允许查询
- `RL_MAX_PER_MIN`（vars，可选，默认 60）：每调用方每分钟最大请求数
- `RL_MAX_CONCURRENT`（vars，可选，默认 5）：每调用方最大并发
- `HMAC_WINDOW_SEC`（vars，可选，默认 60）：签名允许的时间窗口（秒）

设置示例：

```bash
wrangler secret put API_KEY
wrangler secret put READONLY_KEY
wrangler kv:key put RL_MAX_PER_MIN 120    # 或 wrangler.toml vars，按你的习惯
wrangler kv:key put RL_MAX_CONCURRENT 10
wrangler kv:key put HMAC_WINDOW_SEC 60
```

> 注：Wrangler 的 `vars` 建议在 `wrangler.toml/jsonc` 里配置为字符串，运行时会被转换并在代码中用 `Number(...)` 处理。

## API

- 方法：`POST`
- 路径：默认根路径（例如本地 `http://localhost:8787/`），你也可在边缘路由配置中映射至具体路径
- 请求体（JSON）：
  ```json
  {
    "sql": "SELECT * FROM t",
    "params": [],
    "mode": "raw",        // "raw" | "all"，默认 raw
    "readonly": false,    // 管理员密钥下可强制只读
    "maxRows": 200        // 仅在 SELECT 时生效，默认 200，上限 1000
  }
  ```

### 认证模式一：API Key 直连

- 请求头：`X-API-Key: <API_KEY或READONLY_KEY>`
- 行为：`API_KEY` 允许写入；`READONLY_KEY` 强制只读。

### 认证模式二：HMAC 签名（推荐）

- 请求头：

  - `X-Key-Id`: `admin` | `readonly`（选择密钥类型）
  - `X-Timestamp`: Unix 秒
  - `X-Expires`: 过期时间窗口（秒），例如 60
  - `X-Nonce`: 随机字符串，每次请求唯一
  - `X-Caller`: 调用方标识（用于限流维度，建议由签名服务下发）
  - `X-Signature`: HMAC-SHA256（hex）
- 签名规范串（Canonical String）：

  ```text
  METHOD \n PATH \n SHA256(body) \n TIMESTAMP \n NONCE \n EXPIRES
  ```

  例如对 `POST /`：`POST\n/\n<sha256Body>\n<ts>\n<nonce>\n<expires>`
- 密钥选择：

  - `X-Key-Id=admin` 使用 `API_KEY`
  - `X-Key-Id=readonly` 使用 `READONLY_KEY`
- 防重放：

  - 通过 `X-Timestamp + X-Expires + X-Nonce` 控制窗口与唯一性
  - 可选在 D1 中持久化 `nonce`，避免跨实例重复

#### 生成签名示例（伪代码）

```js
const canonical = [method, path, sha256Hex(body), String(ts), nonce, String(expires)].join("\n");
const signature = hmacSha256Hex(secret, canonical); // 16进制字符串
```

## SQL 安全与行数限制

- 仅允许：`SELECT`/`WITH`/`INSERT`/`UPDATE`/`DELETE`
- 禁止：`ATTACH/DETACH/PRAGMA/VACUUM/REINDEX/ALTER/DROP/CREATE/TRIGGER/VIEW/BEGIN/COMMIT/ROLLBACK` 等危险操作
- 强制单语句，不允许多个分号
- 对 `SELECT/CTE` 自动追加或收敛 `LIMIT`（默认 200，最大 1000）

## 限流与并发限制

- 内置按调用方维度的限流与并发控制：

  - 每分钟请求数：`RL_MAX_PER_MIN`（默认 60）
  - 并发数：`RL_MAX_CONCURRENT`（默认 5）
  - 调用方 ID 来源：HMAC 模式用 `X-Caller`；直连模式用 `admin/readonly`
- 可选 Durable Object 方案（`src/gatekeeper_do.ts`）：

  - 令牌桶+防重放由 DO 状态管理，适合多实例共享
  - 需要在 Worker 中调用 DO 接口以生效（当前默认未接入）

## 防重放持久化（可选）

在 D1 中创建 `nonce_log` 表以跨实例追踪 `nonce`：

```sql
CREATE TABLE IF NOT EXISTS nonce_log (
  nonce TEXT PRIMARY KEY,
  ts INTEGER NOT NULL
);
```

## 本地开发与测试

- 启动：`npm run dev`
- 单测（示例模板存在，需根据你的接口更新）：`npm test`

## 许可协议

MIT License（见 `LICENSE`）。
