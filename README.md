# x-purge

Paced deletion of an X account's posts, using only the official X API v2 with OAuth 2.0 PKCE, running on Cloudflare Workers + one SQLite-backed Durable Object.

- **One deployment = one X account.** To reuse it for another account, add a wrangler env with its own vars and secrets.
- **Slow by design.** The default spreads the run over 7 days, active 07:00–23:00, at about 5% of X's delete limit (50 / 15 min / user).
- **Keeps the N oldest original posts** (`KEEP_OLDEST`, default 10). Reposts never count toward the kept set.
- **Deletes everything else**, including replies, quotes and reposts. Reposts go to `DELETE /2/users/:id/retweets/:source_id`.
- **Survives restarts.** The Durable Object alarm loop is the scheduler, so there's no cron and nothing has to keep a browser open.
- **Fails safe.**

| Signal | Action |
|---|---|
| 403 | Hard halt; needs a manual resume |
| 429 | Sleep until `x-rate-limit-reset` + 5–15 min |
| `x-rate-limit-remaining` below the floor | Wait for the reset |
| 401 after token refresh | Reconnect required |
| Credits or usage cap reached | Pause |
| 3 errors in a row | Auto-pause |

- Tokens are AES-GCM encrypted inside the Durable Object and never reach the browser. Only the allowed `@username` can sign in, and the first account that connects becomes the only account this deployment will accept.

## Flow

1. **Sign in with X** as the target account.
2. **Sync posts.** Reads `GET /2/users/:id/tweets` 100 at a time, waiting 20–45 s between pages.
3. Check the **Kept** list (the N oldest originals). If the sync found fewer posts than the profile count, import `data/tweets.js` from the X archive first.
4. Type `DELETE <n>` to start.
5. Monitor, pause, resume or cancel from the dashboard. Export the deletion log as CSV at `/api/log.csv`.
6. **Reset queue** (type `RESET`) if posts changed outside the tool, e.g. X removed some. It wipes pending/failed/kept rows and run state, and keeps the deleted-post log, sign-in and rate-limit memory. Then sync again; the kept set is recomputed from posts that still exist.

## Config

| Var | Default | Meaning |
|---|---|---|
| `ALLOWED_X_USERNAME` | — | **Secret.** Only this account can sign in; never rendered on public pages |
| `PUBLIC_URL` | — | e.g. `https://temp.ayomide.co`. The callback is `${PUBLIC_URL}/auth/callback` |
| `KEEP_OLDEST` | `10` | Oldest original posts to keep (reposts excluded) |
| `PACE_MODE` | `spread` | `spread`: stretch the run over `TARGET_DAYS`. `cap`: run at `MAX_PER_15MIN`; `TARGET_DAYS` is only an upper bound |
| `TARGET_DAYS` | `7` | Spread the run over this many days (spread mode) |
| `MAX_PER_15MIN` | `5` | Hard cap on deletes per rolling 15 min |
| `ACTIVE_HOURS` | `07-23` | Local hours to run in; empty means 24h |
| `TIMEZONE` | `Africa/Lagos` | IANA timezone for `ACTIVE_HOURS` |
| `RATE_REMAINING_FLOOR` | `48 - MAX_PER_15MIN` | Wait for the window reset if X reports fewer remaining than this |
| `COST_PER_DELETE` / `COST_PER_READ` | `0.01` / `0.001` | Used only for the dashboard cost estimate |
| `AUTH_FAIL_LIMIT` / `AUTH_FAIL_WINDOW_MIN` | `10` / `15` | Sign-in starts + failures per IP per window before HTTP 429 |
| `AUTH_BLOCK_LIMIT` / `AUTH_BLOCK_HOURS` | `30` / `24` | Attempts per IP in 24h before that IP is blocked (HTTP 403) for this many hours |
| `X_API_BASE` | `https://api.x.com` | **Dev/test only** (mock server) |

Secrets: `ALLOWED_X_USERNAME`, `X_CLIENT_ID`, `X_CLIENT_SECRET`, `TOKEN_ENC_KEY` (32 random bytes, base64url), `SESSION_SECRET`.

## X App setup (developer console of the target account)

1. **User authentication settings:** OAuth 2.0 **on**, type **Web App (confidential client)**, permissions **Read and write**.
2. **Callback URI:** `https://<host>/auth/callback`. **Website:** `https://<host>`.
3. Copy the OAuth 2.0 **Client ID** and **Client Secret** into the worker secrets.
4. Make sure the account has credits and set a spending limit.

## Deploy (new account)

```bash
npm i
# 1. copy the env.mannuferrero block in wrangler.jsonc -> env.<slug>; edit name, routes, vars
# 2. secrets
openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' | npx wrangler secret put TOKEN_ENC_KEY --env <slug>
openssl rand -hex 32 | npx wrangler secret put SESSION_SECRET --env <slug>
npx wrangler secret put ALLOWED_X_USERNAME --env <slug>
npx wrangler secret put X_CLIENT_ID --env <slug>
npx wrangler secret put X_CLIENT_SECRET --env <slug>
# 3. ship
npx wrangler deploy --env <slug>
```

**Never rotate `TOKEN_ENC_KEY` during a run.** The stored tokens become unreadable and you'll have to reconnect.

## Local test against a mock X API

```bash
cp .dev.vars.example .dev.vars   # fill with any values
npm run mock &                   # 30 fake posts on :9999
npx wrangler dev --env mannuferrero --local \
  --var X_API_BASE:http://127.0.0.1:9999 --var PUBLIC_URL:http://127.0.0.1:8787 \
  --var TARGET_DAYS:0.0001 --var MAX_PER_15MIN:1000 --var ACTIVE_HOURS:
```

Without `NOERR=1`, the mock returns a 403 on the 2nd delete and a 429 on the 4th, to exercise the halt and back-off paths.

## Notes

- The timeline endpoint only reaches the latest 3,200 posts. Use the archive import for anything older.
- Deleted posts leave the profile and X search. Quotes, screenshots and copies others made remain.
- 404 on delete is treated as already gone.
