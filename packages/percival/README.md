# Percival

Find and fix security holes in your AI-built app before you deploy.

```bash
uvx percival scan
```

Percival is a free, local security scanner for apps built with Claude Code, Cursor, Windsurf, Lovable,
Bolt and v0. It catches leaked API keys, users reading each other's data (IDOR), unprotected API routes,
injection, AI-invented packages and vulnerable dependencies. It runs on your machine, so your code and
your keys never leave it. Needs Python 3.11 or newer.

## `percival` or `percivalhq`?

Either one. `percival` installs [`percivalhq`](https://pypi.org/project/percivalhq/) at the same version and
adds a `percival` command, so `uvx percival scan` and `uvx percivalhq scan` run the same tool.

## Fix it with your coding agent (MCP server)

For example, in Claude Code:

```bash
claude mcp add percival -- uvx percival mcp
```

Then ask: *"Run a Percival scan and fix what it finds."*

The [full documentation](https://pypi.org/project/percivalhq/) lists every check and command, and exactly
what is sent over the network. Guides are at [percivalhq.dev](https://percivalhq.dev/guides/).

## Used the old Celery `percival`?

Up to 0.1.3, this name was a Celery helper library, which is no longer maintained. To keep using it, pin it:

```bash
pip install "percival<0.2"
```
