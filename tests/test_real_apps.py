"""Fixes from testing real apps: router prefixes, OpenAPI routes, dev databases, Python virtualenvs."""

import os
import sys
from pathlib import Path

import httpx

from percivalhq.local import _python_venv_bin, app_environment
from percivalhq.project import Config, Stack, discover_params, discover_routes, load_config, routes_from_openapi
from percivalhq.sandbox import build_canary_env, database_note, is_local_database_url

ENV_NAME = "." + "env"


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def test_express_router_mount_prefixes(tmp_path):
    _write(tmp_path, "package.json", '{"dependencies": {"express": "4"}}')
    _write(tmp_path, "src/index.js", """
const express = require('express');
const noteRoutes = require('./routes/notes');
import adminRouter from './routes/admin.js';
const app = express();
app.use('/api/notes', protect, noteRoutes);
app.use('/api/admin', adminRouter);
app.use('/api/health', require('./routes/health'));
app.get('/', (req, res) => res.json({ ok: true }));
""")
    _write(tmp_path, "src/routes/notes.js", """
const router = require('express').Router();
router.get('/', async (req, res) => res.json([]));
router.get('/filter', async (req, res) => res.json(await Note.find({ tag: req.query.tag })));
router.get('/:id', async (req, res) => res.json(await Note.findById(req.params.id)));
module.exports = router;
""")
    _write(tmp_path, "src/routes/admin.ts", "router.get('/users', (req, res) => res.json([]));\n")
    _write(tmp_path, "src/routes/health.js", "router.get('/', (req, res) => res.json({}));\n")
    routes = discover_routes(tmp_path)
    assert {"/api/notes/", "/api/notes/filter", "/api/notes/{id}", "/api/admin/users", "/api/health/", "/"} <= set(routes)
    assert "/{id}" not in routes and "/filter" not in routes
    assert discover_params(tmp_path)["/api/notes/filter"] == ["tag"]


def test_fastapi_router_prefixes(tmp_path):
    _write(tmp_path, "pyproject.toml", '[project]\ndependencies = ["fastapi"]\n')
    _write(tmp_path, "app/__init__.py", "")
    _write(tmp_path, "app/main.py", """
from fastapi import FastAPI
from app.api import main as api_main
app = FastAPI()
app.include_router(api_main.api_router, prefix="/api/v1")
""")
    _write(tmp_path, "app/api/__init__.py", "")
    _write(tmp_path, "app/api/main.py", """
from fastapi import APIRouter
from app.api.routes import items, users as people
api_router = APIRouter()
api_router.include_router(items.router)
api_router.include_router(people.router, prefix="/people")
""")
    _write(tmp_path, "app/api/routes/__init__.py", "")
    _write(tmp_path, "app/api/routes/items.py", """
router = APIRouter(prefix="/items", tags=["items"])
@router.get("/{id}")
def read_item(id: str, session: SessionDep): ...
@router.get("/")
def read_items(skip: int = 0, limit: int = 100): ...
""")
    _write(tmp_path, "app/api/routes/users.py", """
router = APIRouter()
@router.get("/me")
def me(): ...
""")
    routes = set(discover_routes(tmp_path))
    assert {"/api/v1/items/{id}", "/api/v1/items/", "/api/v1/people/me"} <= routes
    assert discover_params(tmp_path)["/api/v1/items/"] == ["limit", "skip"]


def test_routes_from_openapi(monkeypatch):
    spec = {
        "servers": [{"url": "/backend"}],
        "paths": {
            "/api/v1/items/": {"get": {"parameters": [{"name": "skip", "in": "query"}, {"name": "x", "in": "header"}]},
                               "post": {}},
            "/api/v1/items/{id}": {"get": {}},
            "/api/v1/login": {"post": {}},
        },
    }

    def fake_get(url, timeout=5.0):
        if url.endswith("/api/v1/openapi.json"):
            return httpx.Response(200, json=spec, request=httpx.Request("GET", url))
        return httpx.Response(404, text="nope", request=httpx.Request("GET", url))

    monkeypatch.setattr(httpx, "get", fake_get)
    routes, params = routes_from_openapi("http://127.0.0.1:9")
    assert routes == ["/backend/api/v1/items/", "/backend/api/v1/items/{id}"]
    assert params == {"/backend/api/v1/items/": ["skip"]}


def test_local_database_urls_are_kept_and_remote_ones_replaced(tmp_path):
    # Built from parts so secret scanners don't flag this made-up test value as a real connection string.
    remote = "mongodb+srv://" + "me:" + "hunter2" + "@" + "cluster0.example.invalid/prod"
    (tmp_path / ENV_NAME).write_text(
        "MONGO_URI=mongodb://localhost:27017/notes\n"
        "DATABASE_URL=postgresql://postgres:changethis@127.0.0.1:5432/app\n"
        f"PROD_MONGO_URI={remote}\n"
        "DB_HOST=localhost\n"
        "JWT_SECRET=abcdef0123456789abcdef\n"
    )
    env, canaries = build_canary_env(tmp_path)
    assert env["MONGO_URI"] == "mongodb://localhost:27017/notes"
    assert env["DATABASE_URL"].endswith("@127.0.0.1:5432/app")
    assert env["DB_HOST"] == "localhost"
    assert "hunter2" not in env["PROD_MONGO_URI"] and "PROD_MONGO_URI" in canaries
    assert env["JWT_SECRET"].startswith("prcv_")
    note = database_note(canaries)
    assert "PROD_MONGO_URI" in note and "keep_env" in note

    env, canaries = build_canary_env(tmp_path, container=True)
    assert env["MONGO_URI"] == "mongodb://host.docker.internal:27017/notes"
    assert env["DATABASE_URL"] == "postgresql://postgres:changethis@host.docker.internal:5432/app"

    env, canaries = build_canary_env(tmp_path, keep=["PROD_MONGO_URI"])
    assert env["PROD_MONGO_URI"] == remote and "PROD_MONGO_URI" not in canaries
    assert database_note(canaries) == ""


def test_is_local_database_url():
    assert is_local_database_url("redis://localhost:6379/0")
    assert is_local_database_url("postgresql+asyncpg://u:p@[::1]:5432/db")
    assert not is_local_database_url("postgresql://u:p@db.supabase.co:5432/postgres")
    assert not is_local_database_url("https://localhost:3000")


def test_keep_env_in_percival_toml(tmp_path):
    (tmp_path / "percival.toml").write_text('[app]\nkeep_env = ["DATABASE_URL"]\n')
    assert load_config(tmp_path).keep_env == ["DATABASE_URL"]


def test_python_venv_found_in_parent_and_percivals_own_bin_dropped(tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()
    bindir = tmp_path / ".venv" / ("Scripts" if os.name == "nt" else "bin")
    bindir.mkdir(parents=True)
    (bindir / ("python.exe" if os.name == "nt" else "python")).write_text("")
    backend = tmp_path / "backend"
    backend.mkdir()
    assert _python_venv_bin(backend) == bindir

    own = os.path.dirname(sys.executable)
    monkeypatch.setenv("PATH", own + os.pathsep + "/usr/bin")
    monkeypatch.setenv("VIRTUAL_ENV", str(Path(sys.prefix)))
    env = app_environment(backend, Stack("python", "fastapi", "uvicorn main:app"), {}, 8000)
    parts = env["PATH"].split(os.pathsep)
    assert parts[0] == str(bindir) and own not in parts
    assert env["VIRTUAL_ENV"] == str(tmp_path / ".venv")


def test_python_venv_search_stops_at_the_repository(tmp_path):
    outer = tmp_path / ".venv" / ("Scripts" if os.name == "nt" else "bin")
    outer.mkdir(parents=True)
    (outer / ("python.exe" if os.name == "nt" else "python")).write_text("")
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    assert _python_venv_bin(repo) is None


def _code_rules(tmp_path, source):
    from percivalhq.checks.code_patterns import scan_code

    _write(tmp_path, "server.js", source)
    return {f.rule for f in scan_code(tmp_path)}


def test_escaped_reflection_and_allowlisted_fetch_are_not_reported(tmp_path):
    """False positives the fix loop hit: the agent's correct fixes were reported as new findings."""
    rules = _code_rules(tmp_path, """
const PREVIEW_HOSTS = new Set(["example.com"]);
app.get("/search", (req, res) => {
  res.send(`<h2>Results for ${escapeHtml(req.query.q || "")}</h2>`);
});
app.get("/api/preview", async (req, res) => {
  const url = new URL(String(req.query.url));
  if (url.protocol !== "https:" || !PREVIEW_HOSTS.has(url.hostname)) return res.status(400).end();
  const r = await fetch(url);
  res.json({ preview: await r.text() });
});
""")
    assert "code.xss-reflected" not in rules and "code.ssrf" not in rules


def test_unescaped_reflection_and_unchecked_fetch_are_still_reported(tmp_path):
    rules = _code_rules(tmp_path, """
app.get("/search", (req, res) => {
  res.send(`<h2>${escapeHtml(req.query.a)} and ${req.query.q}</h2>`);
});
app.get("/api/preview", async (req, res) => {
  const url = req.query.url;
  const r = await fetch(url);
  res.json({ preview: await r.text() });
});
""")
    assert {"code.xss-reflected", "code.ssrf"} <= rules
