// Vulnerable Shop: a deliberately insecure Express app for testing Percival.
// Every route below has a hole an AI assistant commonly writes. NEVER deploy this.
//
//   npm install && npm start            (Node 22.13+, uses the built-in node:sqlite)
//   uvx percivalhq scan .               (or: percivalhq scan . --url http://127.0.0.1:3000)

const express = require("express");
const session = require("express-session");
const cookieParser = require("cookie-parser");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const { Query } = require("mingo");
const { DatabaseSync } = require("node:sqlite");

const app = express();
const JWT_SECRET = process.env.JWT_SECRET || "secret"; // guessable fallback secret

// CORS that reflects any origin and allows cookies
app.use(cors({ origin: true, credentials: true }));
app.use(express.json());
app.use(cookieParser());
app.use(
  session({
    secret: "keyboard cat", // tutorial secret
    resave: false,
    saveUninitialized: true,
    cookie: { httpOnly: false }, // readable from JavaScript, no SameSite
  })
);
app.use(express.static("public"));

const db = new DatabaseSync(":memory:");
db.exec(`
  CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price INTEGER);
  INSERT INTO products (name, price) VALUES ('red mug', 12), ('blue mug', 14), ('poster', 20);
  CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password TEXT);
`);
const members = [
  { name: "alice", role: "admin", email: "alice@example.com" },
  { name: "bob", role: "member", email: "bob@example.com" },
];
const notes = {
  1: { id: 1, owner: "alice", body: "alice's private note about her bank login" },
  2: { id: 2, owner: "bob", body: "bob's private note about the launch plan" },
};

app.get("/", (req, res) => {
  req.session.visits = (req.session.visits || 0) + 1;
  res.send("<html><body><h1>Vulnerable Shop</h1><a href='/search?q=mug'>search</a></body></html>");
});

// SQL injection: search term pasted into the SQL string, database errors returned to the client
app.get("/api/products", (req, res) => {
  const q = req.query.q || "";
  try {
    const rows = db.prepare(`SELECT name, price FROM products WHERE name LIKE '%${q}%'`).all();
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: String(err) });
  }
});

// Blind SQL injection: errors hidden, but the id still goes into the SQL string
app.get("/api/products/:id", (req, res) => {
  try {
    const rows = db.prepare("SELECT name, price FROM products WHERE id = " + req.params.id).all();
    if (!rows.length) return res.status(404).json({ error: "not found" });
    res.json(rows);
  } catch {
    res.status(400).json({ error: "bad request" });
  }
});

// Reflected XSS
app.get("/search", (req, res) => {
  res.send(`<html><body><h2>Results for ${req.query.q}</h2></body></html>`);
});

// NoSQL operator injection: ?role[$ne]=x becomes { role: { $ne: "x" } }
app.get("/api/members", (req, res) => {
  const found = new Query({ role: req.query.role }).find(members).all();
  res.json(found);
});

// SSRF: fetches any URL the caller names and returns the body
app.get("/api/preview", async (req, res) => {
  const url = req.query.url;
  try {
    const r = await fetch(url);
    res.json({ preview: (await r.text()).slice(0, 200) });
  } catch {
    res.status(502).json({ error: "fetch failed" });
  }
});

// Open redirect
app.get("/login", (req, res) => {
  res.redirect(req.query.next || "/");
});

// Weak password hashing and a JWT signed with a guessable secret, no expiry
app.post("/api/login", (req, res) => {
  const hash = crypto.createHash("md5").update(req.body.password).digest("hex");
  const user = db.prepare("SELECT id, email FROM users WHERE email = ? AND password = ?").get(req.body.email, hash);
  if (!user) return res.status(401).json({ error: "bad login" });
  res.json({ token: jwt.sign({ sub: user.email }, JWT_SECRET) });
});

// JWT decoded but never verified: any token, even unsigned, is accepted
function currentUser(req) {
  const token = (req.headers.authorization || "").replace("Bearer ", "");
  const payload = jwt.decode(token);
  return payload && payload.sub;
}

app.get("/api/me", (req, res) => {
  const user = currentUser(req);
  if (!user) return res.status(401).json({ error: "login required" });
  res.json({ user, email: `${user}@example.com`, plan: "pro" });
});

// IDOR: checks login, never checks ownership
app.get("/api/notes/:id", (req, res) => {
  if (!currentUser(req)) return res.status(401).json({ error: "login required" });
  const note = notes[req.params.id];
  if (!note) return res.status(404).json({ error: "not found" });
  res.json(note);
});

// State-changing route with cookie sessions and no CSRF protection
app.post("/api/notes", (req, res) => {
  const id = Object.keys(notes).length + 1;
  notes[id] = { id, owner: req.session.user || "anonymous", body: String(req.body.body || "") };
  res.json(notes[id]);
});

const port = Number(process.env.PORT || 3000);
app.listen(port, process.env.HOST || "127.0.0.1", () => console.log(`vulnerable-shop on http://127.0.0.1:${port}`));
