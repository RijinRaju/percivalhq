"""Static code check: the injection, CSRF, CORS, session and JWT mistakes AI assistants write most often.

Line-based patterns with a light per-file taint pass: a variable assigned from request input
(`const url = req.query.url`, `q = request.args.get("q")`, `searchParams.get("q")`) counts as user input.
A pattern that uses user input directly is reported as definite; one that only builds a query from a
variable is reported as possible. No network, no LLM.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from percivalhq.checks.attacks import WEAK_SECRETS
from percivalhq.findings import Finding
from percivalhq.project import CLIENT_BUILD_DIRS, iter_files

CODE_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".vue", ".svelte", ".html"}
TEST_PATH_RE = re.compile(r"(^|/)(tests?|__tests__|spec|cypress|e2e|fixtures|mocks?)/|\.(test|spec)\.\w+$")

USER_INPUT = (r"(?:req|request|ctx\.request|event)\.(?:query|body|params|args|form|json|values|GET|POST|"
              r"query_params|path_params)\b|searchParams\.get\(|formData\.get\(|c\.req\.(?:query|param|json)\(|"
              r"useSearchParams\(|location\.(?:search|hash)|await\s+req(?:uest)?\.json\(\)")
USER_INPUT_RE = re.compile(USER_INPUT)
ASSIGN_RES = [
    re.compile(r"(?:const|let|var)\s+(\w+)\s*=\s*(?:await\s+)?[^;\n]*(?:" + USER_INPUT + ")"),
    re.compile(r"(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(?:await\s+)?[^;\n]*(?:" + USER_INPUT + ")"),
    re.compile(r"^\s*(\w+)\s*(?::\s*[\w\[\], |]+)?=\s*(?:await\s+)?[^\n]*(?:" + USER_INPUT + ")"),
]

SQL_START = r"(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|WITH)\s"
SQL_CALL = r"(?:query|execute|exec|executemany|raw|run|all|get|prepare|\$queryRawUnsafe|\$executeRawUnsafe|text)"
def _both_quotes(template: str) -> list[str]:
    """Expand Q (a quote) and N (anything but that quote) for "..." and '...' strings."""
    return [template.replace("N", f"[^{q}\\n]").replace("Q", q) for q in ('"', "'")]


SQL_INTERP_RES = [
    re.compile(SQL_CALL + r"\(\s*`[^`]*?" + SQL_START + r"[^`]*\$\{([^}]+)\}", re.I | re.S),  # JS template literal
    *[re.compile(SQL_CALL + r"\(\s*f" + t, re.I)  # Python f-string
      for t in _both_quotes(r"QN*" + SQL_START + r"N*\{([^}]+)\}")],
    *[re.compile(SQL_CALL + r"\(\s*" + t, re.I)  # "SELECT ... " + x  /  "..." % x
      for t in _both_quotes(r"QN*" + SQL_START + r"N*Q\s*(?:\+|%)\s*\(?\s*([\w.\[\]'\"]+)")],
    *[re.compile(SQL_CALL + r"\(\s*" + t, re.I)  # "...".format(x)
      for t in _both_quotes(r"QN*" + SQL_START + r"N*Q\s*\.format\(([^)]*)\)")],
]
SQL_VAR_RE = re.compile(
    r"(?:const|let|var)?\s*(\w+)\s*=\s*(?:`[^`]*" + SQL_START + r"[^`]*\$\{([^}]+)\}|"
    + "|".join(f"f{t}" for t in _both_quotes(r"QN*" + SQL_START + r"N*\{([^}]+)\}")) + "|"
    + "|".join(_both_quotes(r"QN*" + SQL_START + r"N*Q\s*\+\s*([\w.]+)")) + ")", re.I)

# Request input passed through an escaping function right where it is written into HTML.
ESCAPED_INPUT_RE = re.compile(
    r"(?:escape\w*|\w*[Ee]scape\w*|sanitize\w*|\w*[Ss]anitize\w*|encode\w*|\w*[Ee]ncode\w*|purify|"
    r"DOMPurify\.sanitize|he\.encode|validator\.escape|html\.escape|markupsafe\.escape)\(\s*(?:String\()?\s*"
    r"req\.(?:query|params|body)")
# A host allowlist check on the URL before it is fetched.
HOST_CHECK_RE = re.compile(
    r"\.(?:hostname|host|origin|netloc)\b[^\n]*(?:\.has\(|\.includes\(|===|!==|==|!=|\bnot in\b|\bin\b|startsWith|endswith)"
    r"|(?:\.has|\.includes|\.indexOf)\(\s*[\w.]*\.(?:hostname|host|origin|netloc)\b"
    r"|\bin\s+ALLOWED\w*|isAllowed\w*\(|allowlist|whitelist", re.I)
PURIFY_RE = re.compile(r"DOMPurify|sanitize|purify|xss\(|escapeHtml|sanitizeHtml|bleach", re.I)


@dataclass
class Rule:
    rule: str
    severity: str
    title: str
    regex: re.Pattern[str]
    fix: str
    needs: re.Pattern[str] | None = None  # file must also match this
    unless: re.Pattern[str] | None = None  # file must not match this
    exts: tuple[str, ...] = ()
    tainted_only: bool = False  # report only if the matched line uses user input
    line_unless: re.Pattern[str] | None = None  # the matched line must not match this (input escaped in place)


SQL_FIX = ("Use parameterised queries: `db.query('SELECT * FROM t WHERE id = $1', [id])`, "
           "`cursor.execute('... WHERE id = %s', (id,))`, Prisma's tagged `$queryRaw` (not `$queryRawUnsafe`), or the "
           "ORM's query builder. Never put user input into the SQL string itself.")
JWT_FIX = ("Verify tokens with `jwt.verify(token, secret, { algorithms: ['HS256'] })` (or PyJWT "
           "`jwt.decode(token, key, algorithms=['HS256'])`) and keep the secret in a server-only env var.")

RULES = [
    Rule("code.nosql-whole-object", "high", "NoSQL injection: request object passed straight into a Mongo query",
         re.compile(r"\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|"
                    r"countDocuments|exists)\(\s*(?:req|request)\.(?:body|query|params)\s*[,)]"),
         "Build the filter from typed fields: `{ email: String(req.body.email) }`, validate input with zod, and add "
         "express-mongo-sanitize or `mongoose.set('sanitizeFilter', true)`.",
         needs=re.compile(r"mongoose|mongodb|MongoClient|\.collection\("), unless=re.compile(r"mongo-sanitize|sanitizeFilter")),
    Rule("code.nosql-field", "high", "NoSQL injection: request values used as Mongo filter fields without a type check",
         re.compile(r"\.(?:find|findOne|findOneAndUpdate|updateOne|deleteOne|deleteMany|countDocuments)\(\s*\{[^}]*:\s*"
                    r"(?:req|request)\.(?:body|query)\.\w+"),
         "Cast each value (`String(req.body.email)`) or validate with zod; a JSON body like "
         "`{\"password\": {\"$ne\": \"\"}}` otherwise logs in without a password. Add express-mongo-sanitize.",
         needs=re.compile(r"mongoose|mongodb|MongoClient|\.collection\("), unless=re.compile(r"mongo-sanitize|sanitizeFilter")),
    Rule("code.nosql-where", "high", "NoSQL injection: `$where` runs JavaScript inside the database",
         re.compile(r"['\"]?\$where['\"]?\s*:"),
         "Remove `$where`; express the filter with normal query operators.",
         needs=re.compile(r"mongoose|mongodb|MongoClient|\.collection\(")),
    Rule("code.xss-dangerously-set", "medium", "Possible XSS: HTML rendered from a variable with dangerouslySetInnerHTML",
         re.compile(r"dangerouslySetInnerHTML=\{\{\s*__html:\s*(?!['\"`])"),
         "Render the value as text, or sanitise it first: `{ __html: DOMPurify.sanitize(html) }`.",
         unless=PURIFY_RE),
    Rule("code.xss-v-html", "medium", "Possible XSS: v-html / {@html} renders a variable as HTML",
         re.compile(r"v-html=\"|\{@html\s"), "Render as text (`{{ value }}` / `{value}`) or sanitise with DOMPurify.",
         unless=PURIFY_RE),
    Rule("code.xss-inner-html", "medium", "Possible XSS: innerHTML / outerHTML / document.write with a variable",
         re.compile(r"\.(?:innerHTML|outerHTML)\s*\+?=\s*(?!['\"]\s*;?\s*$)[^;\n]*[\w`]|document\.write\("),
         "Use `textContent` for text, or sanitise with DOMPurify before assigning HTML.", unless=PURIFY_RE),
    Rule("code.xss-reflected", "high", "Reflected XSS: request input written straight into an HTML response",
         re.compile(r"res\.(?:send|write|end)\([^;\n]*(?:\$\{[^}]*(?:req\.(?:query|params|body))|\+\s*req\.(?:query|params|body))"
                    r"|render_template_string\([^)\n]*(?:request\.|f['\"])|Markup\(\s*f['\"]|HTMLResponse\(\s*f['\"]"),
         "Escape the value before putting it into HTML, or return JSON and render it on the client as text. With "
         "Flask use `render_template` with auto-escaping, never `render_template_string` with user input.",
         line_unless=ESCAPED_INPUT_RE),
    Rule("code.xss-safe-filter", "medium", "Possible XSS: template output marked safe",
         re.compile(r"\|\s*safe\b|\{\{\{\s*\w+|autoescape\s+(?:false|off)|autoescape=False"),
         "Remove `|safe` / triple braces / disabled autoescape for anything that can contain user input.",
         exts=(".html", ".py", ".hbs", ".jinja", ".j2")),
    Rule("code.command-injection", "critical", "Command injection: user input reaches a shell command",
         re.compile(r"(?:exec|execSync|spawn|spawnSync)\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)|"
                    r"os\.system\(\s*(?:f['\"]|['\"][^'\"]*['\"]\s*[+%])|"
                    r"subprocess\.\w+\([^)\n]*shell\s*=\s*True|os\.popen\("),
         "Call the program with an argument list and no shell (`execFile('convert', [file])`, "
         "`subprocess.run(['convert', file])`) and validate the input against an allowlist.", tainted_only=True),
    Rule("code.cors-credentials-any", "high", "CORS lets any website read logged-in users' data",
         re.compile(r"origin\s*:\s*(?:true|['\"]\*['\"]|\(?\s*origin\s*,\s*(?:cb|callback)\s*\)?\s*=>\s*(?:cb|callback)\(null,\s*true)"
                    r"|allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\][^\n]*allow_credentials\s*=\s*True"
                    r"|allow_credentials\s*=\s*True[^\n]*allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]"
                    r"|CORS\([^)]*supports_credentials\s*=\s*True"
                    r"|Access-Control-Allow-Origin['\"]\s*,\s*req\.headers\.origin"),
         "Allow only your own origins: `cors({ origin: ['https://yourapp.com'], credentials: true })` / "
         "`allow_origins=['https://yourapp.com']`. Never reflect the request's Origin or use `*` with credentials.",
         needs=re.compile(r"credentials|supports_credentials|Allow-Credentials|allow_credentials|req\.headers\.origin")),
    Rule("code.jwt-alg-none", "critical", "JWT verification accepts the `none` algorithm",
         re.compile(r"algorithms\s*[:=]\s*\[[^\]]*['\"]none['\"]", re.I), JWT_FIX),
    Rule("code.jwt-no-verify", "critical", "JWT signature verification is turned off",
         re.compile(r"verify_signature['\"]?\s*:\s*False|jwt\.decode\([^)\n]*verify\s*=\s*False|ignoreSignature\s*:\s*true"),
         JWT_FIX),
    Rule("code.jwt-decode-only", "high", "JWT is decoded but never verified (jwt.decode trusts any token)",
         re.compile(r"\bjwt\.decode\(|\bjwtDecode\(|\bdecodeJwt\("), JWT_FIX,
         needs=re.compile(r"jsonwebtoken|jwt-decode|from ['\"]jose['\"]|require\(['\"]jose['\"]\)"),
         unless=re.compile(r"jwt\.verify\(|jwtVerify\(|getToken\("), exts=(".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")),
    Rule("code.jwt-ignore-expiration", "medium", "JWT expiry is ignored",
         re.compile(r"ignoreExpiration\s*:\s*true|verify_exp['\"]?\s*:\s*False"),
         "Remove ignoreExpiration / verify_exp=False so stolen tokens stop working when they expire."),
    Rule("code.session-cookie-flags", "medium", "Session cookie set without HttpOnly or with SameSite=None",
         re.compile(r"httpOnly\s*:\s*false|SESSION_COOKIE_HTTPONLY\s*=\s*False|sameSite\s*:\s*['\"]none['\"]|"
                    r"SESSION_COOKIE_SAMESITE\s*=\s*(?:None|['\"]None['\"])|httponly\s*=\s*False", re.I),
         "Use `httpOnly: true, secure: true, sameSite: 'lax'` for session cookies."),
    Rule("code.weak-password-hash", "high", "Passwords hashed with a fast hash (MD5/SHA) instead of bcrypt/argon2",
         re.compile(r"createHash\(\s*['\"](?:md5|sha1|sha256|sha512)['\"]\s*\)\s*\.update\([^)]*pass|"
                    r"hashlib\.(?:md5|sha1|sha256|sha512)\([^)]*pass|md5\([^)]*pass", re.I),
         "Hash passwords with bcrypt, scrypt or argon2 (`bcrypt.hash(password, 12)`, `argon2-cffi`), which are slow "
         "on purpose. Re-hash existing passwords at next login."),
]

HARDCODED_SECRET_RES = [
    (re.compile(r"\bjwt\.(?:sign|verify)\([^)\n]*,\s*['\"]([^'\"]{0,64})['\"]"), "JWT secret"),
    (re.compile(r"\bjwt\.encode\([^)\n]*,\s*['\"]([^'\"]{0,64})['\"]"), "JWT secret"),
    (re.compile(r"\bsession\(\s*\{[^}]*secret\s*:\s*['\"]([^'\"]{0,64})['\"]", re.S), "session secret"),
    (re.compile(r"^\s*secret\s*:\s*['\"]([^'\"]{0,64})['\"]"), "session secret"),
    (re.compile(r"(?:JWT_SECRET|SESSION_SECRET|TOKEN_SECRET|AUTH_SECRET|NEXTAUTH_SECRET)\s*(?:\|\||\?\?|or)\s*['\"]([^'\"]{0,64})['\"]"),
     "fallback secret"),
    (re.compile(r"(?:app\.secret_key|(?<![A-Za-z_])(?:SECRET_KEY|JWT_SECRET(?:_KEY)?|SESSION_SECRET))\s*[:=]\s*['\"]([^'\"]{0,64})['\"]"),
     "app secret"),
]

CSRF_LIB_RE = re.compile(r"csurf|csrf-csrf|lusca|tiny-csrf|csrf-sync|@fastify/csrf|CSRFProtect|flask_wtf|csrf_token|"
                         r"CsrfViewMiddleware|sameSite\s*:\s*['\"](?:strict|lax)['\"]|SESSION_COOKIE_SAMESITE\s*=\s*['\"](?:Strict|Lax)",
                         re.I)
COOKIE_SESSION_RE = re.compile(r"express-session|cookie-session|from flask import[^\n]*\bsession\b|flask_login|"
                               r"res\.cookie\(\s*['\"](?:token|session|auth|jwt|sid)", re.I)
STATE_ROUTE_RE = re.compile(r"\.(?:post|put|patch|delete)\(\s*['\"`]/|methods\s*=\s*\[[^\]]*['\"](?:POST|PUT|PATCH|DELETE)")


def _tainted_names(text: str) -> set[str]:
    names: set[str] = set()
    for line in text.splitlines():
        for rx in ASSIGN_RES:
            m = rx.search(line)
            if m:
                for part in m.group(1).split(","):
                    name = part.split(":")[-1].split("=")[0].strip()
                    if re.fullmatch(r"\w+", name):
                        names.add(name)
    return names


def _uses_input(fragment: str, tainted: set[str]) -> bool:
    if USER_INPUT_RE.search(fragment):
        return True
    return any(re.search(rf"\b{re.escape(n)}\b", fragment) for n in tainted)


def scan_code(root: Path) -> list[Finding]:
    root = root.resolve()
    findings: list[Finding] = []
    csrf_sources: list[str] = []
    csrf_guarded = False
    state_routes = False
    for path in iter_files(root, include_build=False):
        rel = path.relative_to(root).as_posix()
        if path.suffix not in CODE_EXTS or TEST_PATH_RE.search(rel):
            continue
        if any(rel == d or rel.startswith(d + "/") for d in CLIENT_BUILD_DIRS):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if ".min." in path.name or (text.count("\n") < 3 and len(text) > 5000):
            continue  # minified bundles
        tainted = _tainted_names(text)
        lines = text.splitlines()
        findings += _sql(rel, text, lines, tainted)
        for rule in RULES:
            if rule.exts and path.suffix not in rule.exts:
                continue
            if rule.needs and not rule.needs.search(text):
                continue
            if rule.unless and rule.unless.search(text):
                continue
            for lineno, line in enumerate(lines, 1):
                if not rule.regex.search(line) or line.lstrip().startswith(("//", "#", "*")):
                    continue
                if rule.tainted_only and not _uses_input(line, tainted):
                    continue
                if rule.line_unless and rule.line_unless.search(line) and not _unescaped_input(line):
                    continue
                findings.append(_finding(rule.rule, rule.severity, rule.title, rel, lineno, line, rule.fix))
                break  # one per rule per file keeps the report readable
        findings += _ssrf(rel, lines, tainted)
        findings += _secrets(rel, lines)
        if COOKIE_SESSION_RE.search(text):
            csrf_sources.append(rel)
        if CSRF_LIB_RE.search(text):
            csrf_guarded = True
        if STATE_ROUTE_RE.search(text):
            state_routes = True
        for lineno, line in enumerate(lines, 1):
            if "csrf_exempt" in line and not line.lstrip().startswith("#"):
                findings.append(_finding("code.csrf-exempt", "medium", "CSRF protection switched off for a view",
                                         rel, lineno, line, "Remove @csrf_exempt, or require a non-cookie auth "
                                         "header (Authorization: Bearer) on this view."))
    if csrf_sources and state_routes and not csrf_guarded:
        findings.append(Finding(
            check="code", rule="code.csrf-missing", severity="medium",
            title="Cookie-based login with no CSRF protection on state-changing routes",
            location=csrf_sources[0],
            evidence="sessions are kept in cookies and POST/PUT/DELETE routes exist, but no CSRF middleware or "
                     "SameSite=Lax/Strict cookie setting was found",
            proof="Another site can submit a form to your POST routes and the browser attaches the user's cookie.",
            fix="Set the session cookie to `sameSite: 'lax'` (or 'strict'), and add CSRF tokens for forms: "
                "csrf-csrf / csrf-sync for Express, Flask-WTF CSRFProtect for Flask. Also check the Origin header on "
                "POST requests.",
        ))
    return findings


def _sql(rel: str, text: str, lines: list[str], tainted: set[str]) -> list[Finding]:
    out: list[Finding] = []
    sql_vars: dict[str, str] = {}
    for m in SQL_VAR_RE.finditer(text):
        sql_vars[m.group(1)] = next(g for g in m.groups()[1:] if g)
    seen: set[int] = set()
    for rx in SQL_INTERP_RES:
        for m in rx.finditer(text):
            lineno = text.count("\n", 0, m.start()) + 1
            if lineno in seen:
                continue
            seen.add(lineno)
            tainted_here = _uses_input(m.group(1), tainted)
            if not tainted_here and re.match(r"[^`'\"]*[`'\"]\s*,\s*[\[(]", text[m.end():m.end() + 400]):
                continue  # placeholders built in code, values passed separately as parameters
            out.append(_sql_finding(rel, lineno, lines[lineno - 1], tainted_here))
    for name, fragment in sql_vars.items():
        call = re.search(rf"{SQL_CALL}\(\s*{re.escape(name)}\s*[,)]", text)
        if call:
            lineno = text.count("\n", 0, call.start()) + 1
            if lineno not in seen:
                seen.add(lineno)
                out.append(_sql_finding(rel, lineno, lines[lineno - 1], _uses_input(fragment, tainted)))
    for lineno, line in enumerate(lines, 1):
        if re.search(r"\$(?:queryRawUnsafe|executeRawUnsafe)\(", line) and lineno not in seen:
            out.append(_sql_finding(rel, lineno, line, _uses_input(line, tainted)))
    return out


def _sql_finding(rel: str, lineno: int, line: str, tainted: bool) -> Finding:
    return _finding("code.sql-injection", "critical" if tainted else "medium",
                    "SQL injection: request input is pasted into a SQL string" if tainted
                    else "Possible SQL injection: SQL string built from a variable", rel, lineno, line, SQL_FIX)


SSRF_CALL_RE = re.compile(r"\b(?:fetch|axios(?:\.(?:get|post|request))?|got(?:\.get)?|request(?:\.get)?|"
                          r"http\.get|https\.get|requests\.(?:get|post|request)|httpx\.(?:get|post|request|AsyncClient\(\)\.get)|"
                          r"urlopen|urllib\.request\.urlopen|client\.get|session\.get)\(\s*([^,)\n]+)")


def _unescaped_input(line: str) -> bool:
    """True when the line also writes request input that is not inside an escaping call."""
    stripped = ESCAPED_INPUT_RE.sub("SAFE(", line)
    return bool(re.search(r"\$\{\s*req\.(?:query|params|body)|\+\s*req\.(?:query|params|body)", stripped))


SSRF_LOOKBACK = 30  # lines before the fetch where a host allowlist check counts


def _ssrf(rel: str, lines: list[str], tainted: set[str]) -> list[Finding]:
    for lineno, line in enumerate(lines, 1):
        m = SSRF_CALL_RE.search(line)
        if not m:
            continue
        arg = m.group(1).strip()
        if arg.startswith(("'", '"')) or arg.startswith("`/") or arg.startswith("f\"/") or arg.startswith("f'/"):
            continue  # a fixed URL or a path on the same site
        first = re.match(r"[`f]?['\"`]?(?:\$\{)?\{?([\w.\[\]'\"()]+)", arg)
        head = first.group(1) if first else arg
        if any(HOST_CHECK_RE.search(prev) for prev in lines[max(0, lineno - 1 - SSRF_LOOKBACK): lineno - 1]):
            continue  # the URL's host is checked against an allowlist first
        if _uses_input(head, tainted) and not re.match(r"[`f]?['\"`]https?://[\w.-]+/", arg):
            return [_finding("code.ssrf", "high", "SSRF: the server fetches a URL taken from the request", rel, lineno,
                             line, "Validate the URL against an allowlist of hosts, require https, and block private, "
                                   "loopback and link-local addresses (169.254.169.254 is the cloud metadata "
                                   "endpoint) after resolving DNS.")]
    return []


def _secrets(rel: str, lines: list[str]) -> list[Finding]:
    out = []
    for lineno, line in enumerate(lines, 1):
        for rx, kind in HARDCODED_SECRET_RES:
            m = rx.search(line)
            if not m:
                continue
            value = m.group(1)
            if value.startswith(("process.env", "os.environ")) or "${" in value or value.isupper() and "_" in value and len(value) < 40 and value not in WEAK_SECRETS:
                continue
            weak = value in WEAK_SECRETS or value.startswith("django-insecure") or len(value) < 16
            out.append(_finding(
                "code.weak-secret" if weak else "code.hardcoded-secret", "critical" if weak and "JWT" in kind else "high",
                f"{'Guessable' if weak else 'Hardcoded'} {kind} in source" + (": anyone can forge sessions" if weak else ""),
                rel, lineno, line.replace(value, value[:3] + "…") if len(value) > 6 else line,
                "Generate a long random secret (`openssl rand -base64 48`), read it from a server-only env var with no "
                "fallback value (fail at startup if it is missing), and rotate it."))
            break
    return out


def _finding(rule: str, severity: str, title: str, rel: str, lineno: int, line: str, fix: str) -> Finding:
    return Finding(check="code", rule=rule, severity=severity, title=title, location=f"{rel}:{lineno}",
                   evidence=line.strip()[:160], proof=f"See {rel} line {lineno}.", fix=fix)
