# Vulnerable Shop

A deliberately insecure Express app for testing Percival. **Never deploy it.**

```bash
npm install
node make-percival-toml.js   # writes the two test users
npm start                          # http://127.0.0.1:3000 (Node 22.13+)
uvx percivalhq scan . --mode local # or: uvx percivalhq scan . --url http://127.0.0.1:3000
```

What Percival should find: SQL injection (error and blind), NoSQL operator injection, reflected XSS, SSRF,
an open redirect, CORS that trusts every origin with cookies, missing security headers, a weak session
cookie, JWTs signed with "secret" that the server never verifies (alg none and broken signatures accepted),
cross-user note access (IDOR), MD5 password hashes, no CSRF protection, and known CVEs in the pinned
old versions of express, lodash and jsonwebtoken.

To see the private key file check, drop any throwaway private key file into this folder. It is not in
`.gitignore`, so Percival reports it.
