# Percival

<!-- mcp-name: io.github.RijinRaju/percivalhq -->

Find and fix security holes in your AI-built app before you deploy.

Percival is a free, local security scanner for apps built with Claude Code, Cursor, Windsurf, Lovable,
Bolt and v0. It catches leaked API keys (including Supabase `service_role`), users reading each other's
data (IDOR), unprotected API routes, injection, AI-invented packages and vulnerable dependencies, and it
works as an MCP server so your coding agent can fix what it finds. Website and guides: [percivalhq.dev](https://percivalhq.dev).

```bash
uvx percivalhq scan
```

`uvx percival scan` works too: the [`percival`](https://pypi.org/project/percival/) package installs this one.

Percival runs on your machine. Your code and your keys never leave it, and it never calls an AI model.
When it finds a problem, it gives you proof and a fix, and your own coding agent (Claude Code, Cursor,
Windsurf and others) makes the change over MCP.

## What it checks

| Check | What it catches | Needs |
| --- | --- | --- |
| Leaked keys | Stripe, OpenAI, Anthropic, AWS, GitHub and Supabase `service_role` keys in client code or build output, secrets in `NEXT_PUBLIC_` / `VITE_` vars, env files committed to git | nothing |
| Fake packages | dependencies that don't exist on npm or PyPI (AI-invented names), typosquats of popular packages, brand-new unknown packages | internet (package names only) |
| Cross-user leaks (IDOR) | user A can read user B's data, or anyone can with no login | a running app (started for you), two test users |
| Open endpoints | API routes that return data with no login | a running app (started for you) |
| Error leaks | stack traces and database errors sent to the browser | a running app (started for you) |
| Secret echo | the server returns one of your secrets in a response | started for you (not `--url`) |
| Private key files | `.pem`, `.key`, SSH keys, `.p12`/`.pfx`/`.jks` keystores and cloud service-account JSON holding a private key, when committed to git, served from `public/`, or missing from `.gitignore` | nothing |
| Known CVEs | the exact dependency versions in your lockfile (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, pinned requirements) checked against GitHub / OSV advisories, with the version to upgrade to. Dev-only and indirect packages are rated lower | internet (names and versions only) |
| Risky code | SQL built from strings, Mongo filters from raw request objects, `dangerouslySetInnerHTML` / `v-html`, HTML built from request input, `fetch(userUrl)`, shell commands with input, CORS `origin: true` with credentials, no CSRF protection on cookie sessions, `jwt.decode` without verify, `alg: none`, guessable JWT / session secrets, MD5/SHA password hashes | nothing |
| Injection | SQL injection (database errors, and `OR 1=1` vs `AND 1=2` changing results), NoSQL operator injection (`?email[$ne]=`), reflected XSS, SSRF (the app fetching a URL Percival gives it), open redirects | a running app (started for you) |
| Headers and CORS | missing CSP / X-Frame-Options / nosniff / Referrer-Policy / HSTS, version banners, CORS that reflects any origin or `null` with credentials | a running app (started for you) |
| Sessions and JWT | session cookies without HttpOnly / SameSite / Secure, guessable session values, JWTs signed with a common secret, servers that accept `alg: none` or a broken signature | a running app; the JWT forgery test uses your test users' tokens |

The injection probes put harmless marker values into the query parameters and path segments each route
reads (found in your code). They never send POST, PUT or DELETE, never send destructive SQL, and never
send query-widening payloads (`OR 1=1`, `$ne`) to routes whose names suggest they change data.

### Where your app runs during the attack scan

Static results print within a few seconds. Then Percival starts your app and attacks it:

- **Docker installed and running:** your app is copied into a fresh container. Every value from your env
  files is replaced with a fake canary value (`prcv_…`) so real keys never enter it, and the port is
  published on `127.0.0.1` only. Dependencies are installed once and kept as a local image, so later scans
  only copy your code and start it; they reinstall only when a manifest or lockfile changes.
- **No Docker:** Percival starts your app the normal way (`npm run dev`, `uvicorn` …) on `127.0.0.1` with
  the same fake keys, and removes secret-looking variables inherited from your shell. Your dependencies
  must already be installed. This is not isolated like the container, but the probes only send GET, HEAD
  and OPTIONS requests and the app is stopped afterwards.
- **An app you already run, or a preview deploy:** `uvx percivalhq scan --url http://127.0.0.1:3000`

Pick one yourself with `--mode sandbox` or `--mode local`. If the sandbox can't install your dependencies
(a proxy or a private registry), the default mode falls back to running the app on this machine. Probes run in
parallel, and npm/PyPI answers are cached for a day.

Python apps use the project's `.venv` (also one in a parent folder, as in uv and poetry workspaces), or
`uv run` / `poetry run` when the project has a `uv.lock` / `poetry.lock`. Routes come from your code, including
Express `app.use('/api/notes', router)` and FastAPI router prefixes, plus the app's OpenAPI schema when it
serves one (`/openapi.json`, `/api/v1/openapi.json` …).

### Apps that need a database

Database URLs that point at your own machine (`mongodb://localhost…`, `postgresql://…@127.0.0.1…`) are kept,
so the app can reach your dev database; in the sandbox `localhost` becomes the host machine. Any other database
URL is replaced with a fake one, and the app may only answer errors. To test against a throwaway or dev
database somewhere else, list its variables in `percival.toml` (never production):

```toml
[app]
keep_env = ["MONGO_URI"]
```

Or start the app yourself and run `uvx percivalhq scan --url http://127.0.0.1:5000`.

## Try it on the demo app

`examples/vulnerable-shop` is a small Express app with every one of these holes planted (Node 22.13+):

```bash
cd examples/vulnerable-shop && npm install && node make-percival-toml.js
uvx percivalhq scan . --mode local
```

## Fix it with your coding agent (MCP server)

Add the MCP server, for example in Claude Code:

```bash
claude mcp add percival -- uvx percivalhq mcp
```

or in Cursor (`.cursor/mcp.json`):

```json
{ "mcpServers": { "percival": { "command": "uvx", "args": ["percivalhq", "mcp"] } } }
```

Then ask: *"Run a Percival scan and fix what it finds."* The agent gets three tools: `scan`,
`list_findings` and `retest`. It fixes each finding and calls `retest` to prove the fix worked.

## Cross-user (IDOR) check

Run `uvx percivalhq init` and fill in two **test** users in `percival.toml`, with the URLs of objects
each one owns:

```toml
[[users]]
name = "alice"
cookie = "sb-access-token=..."   # or: bearer = "eyJ..."
owns = ["/api/notes/1"]

[[users]]
name = "bob"
cookie = "sb-access-token=..."
owns = ["/api/notes/2"]
```

Percival requests each object as the other user and with no login, and reports any that leak.
Use test accounts on a local or staging database, never production ones.

## Before you deploy

`scan` exits with code 1 when it finds anything rated high or critical (change with `--fail-on`), so it
can gate a deploy script or CI job:

```bash
uvx percivalhq scan --static-only --fail-on high
```

## Free

Percival is free: every check, unlimited scans and retests, no account and no key.

If you want to hear about new checks and the team features we're building (PR checks in CI, scan history),
leave your email once with `uvx percivalhq signup you@example.com`. It's optional, and the CLI asks only once.

## Commands

```
percivalhq scan [PATH] [--url URL] [--mode auto|sandbox|local] [--static-only] [--offline] [--json] [--fail-on LEVEL]
percivalhq retest [FINDING_ID] [--path PATH] [--url URL] [--json]
percivalhq init [PATH]
percivalhq signup [EMAIL]
percivalhq telemetry [on|off|status]
percivalhq mcp
```

Results are saved in `.percival/last-scan.json` (git-ignored automatically).

## What it sends over the network

- The names and installed versions of your dependencies, to `registry.npmjs.org`, `api.npmjs.org` and
  `pypi.org`. Use `--offline` to skip that.
- Anonymous usage counts, after each `scan` or `retest`: a random install id made on your machine, the
  command, Percival / Python / OS versions, whether it ran in CI or through MCP, the stack kind (node or
  python) and framework name, how the app ran (sandbox, local, url) and the number of findings per severity.
  Never code, file names, paths, URLs, finding details or secrets. They go to [Umami](https://umami.is), the
  cookie-free analytics our website uses, so we can tell real users from PyPI download bots. Turn them off with
  `percivalhq telemetry off`, `DO_NOT_TRACK=1` or `PERCIVAL_TELEMETRY=0`.
- Your email, only if you run `percivalhq signup` or type it at the one-time prompt.

## Guides

- [Vibe coding security checklist](https://percivalhq.dev/vibe-coding-security-checklist/)
- [Supabase service role key exposed: how to check and fix it](https://percivalhq.dev/supabase-service-role-key-exposed/)
- [Is my Lovable app secure?](https://percivalhq.dev/lovable-app-security/)
- [Security MCP server for Claude Code, Cursor and Windsurf](https://percivalhq.dev/security-mcp-server/)
- [How to check if users can see other users' data (IDOR)](https://percivalhq.dev/idor-check/)
- [AI-hallucinated packages and slopsquatting](https://percivalhq.dev/ai-hallucinated-packages/)
