# Percival

Find and fix security holes in your AI-built app before you deploy.

```bash
uvx percivalhq scan
```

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

### Where your app runs during the attack scan

Static results print within a few seconds. Then Percival starts your app and attacks it:

- **Docker installed and running:** your app is copied into a fresh container. Every value from your env
  files is replaced with a fake canary value (`prcv_…`) so real keys never enter it, and the port is
  published on `127.0.0.1` only. Dependencies are installed once and kept as a local image, so later scans
  only copy your code and start it; they reinstall only when a manifest or lockfile changes.
- **No Docker:** Percival starts your app the normal way (`npm run dev`, `uvicorn` …) on `127.0.0.1` with
  the same fake keys, and removes secret-looking variables inherited from your shell. Your dependencies
  must already be installed. This is not isolated like the container, but the probes only send read-only
  GET requests and the app is stopped afterwards.
- **An app you already run, or a preview deploy:** `uvx percivalhq scan --url http://127.0.0.1:3000`

Pick one yourself with `--mode sandbox` or `--mode local`. Probes run in parallel, and npm/PyPI answers
are cached for a day.

## Fix it with your coding agent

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

## Plans

| Plan | Price | What you get |
| --- | --- | --- |
| Free | $0 | Unlimited static checks and retests, 3 attack scans a month. No account, no key. |
| Launch Pass | $9 once | Unlimited attack scans on one project for 14 days. |
| Pro | $12/mo or $99/yr | Unlimited attack scans on every project. |

An attack scan is a `scan` that boots the sandbox or probes `--url`. Activate a paid plan with
`uvx percivalhq activate <licence key>` and check where you stand with `uvx percivalhq plan`.
Payments and licence keys are handled by [Polar](https://polar.sh). A Launch Pass is tied to a hash of
your project's first commit, so your path and code are never sent. Percival re-checks the key at most once
a day and keeps working offline for up to 7 days.

## Commands

```
percivalhq scan [PATH] [--url URL] [--mode auto|sandbox|local] [--static-only] [--offline] [--json] [--fail-on LEVEL]
percivalhq retest [FINDING_ID] [--path PATH] [--url URL] [--json]
percivalhq init [PATH]
percivalhq activate KEY [--path PATH]
percivalhq plan [--path PATH]
percivalhq mcp
```

Results are saved in `.percival/last-scan.json` (git-ignored automatically).

## What it sends over the network

Only the names of your dependencies, to `registry.npmjs.org`, `api.npmjs.org` and `pypi.org`. Use
`--offline` to skip that. Paid plans also check the licence key with `api.polar.sh`, sending only the
key and a project hash. There is no telemetry.
