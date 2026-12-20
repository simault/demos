#!/usr/bin/env node
/**
 * Protected local services for the "Everything Goes Through Simault" Antigravity demo.
 *
 * Hosts 6 loopback HTTP services using only Node.js built-ins (zero third-party deps):
 *
 *   1. LLM Gateway        (127.0.0.1:19101) — OpenAI-compatible /v1/chat/completions
 *                                             Protected by Bearer token (held ONLY in Simault)
 *   2. GitHub / SCM API   (127.0.0.1:19102) — Repos, PRs, and /v1/echo credential-scrub test
 *                                             Protected by Bearer token (held ONLY in Simault)
 *   3. Ledger Service     (127.0.0.1:19103) — ZERO STATIC SECRETS!
 *                                             Implements OAuth 2.1 RFC 7523 /oauth/token + RFC 9449 DPoP
 *                                             Verifies Simault WAG Role B ES256 assertions against
 *                                             Simault's live `/api/wag/jwks.json`, and enforces DPoP
 *                                             `htm`/`htu`/`ath`/`jkt` proofs on /v1/ledger/*.
 *   4. Prod Deploy API    (127.0.0.1:19104) — Protected by X-API-Key (gated in Simault by Access Grants!)
 *   5. Ops DB API         (127.0.0.1:19105) — Protected by X-Ops-Token (injected ONLY via `simault run`)
 *   6. Approver JWKS IdP  (127.0.0.1:19109) — Serves the ES256 public JWKS for `approver-bot` so Simault
 *                                             verifies WAG approver tokens cryptographically.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";

const LLM_PORT = Number(process.env.DEMO_LLM_PORT || 19101);
const GITHUB_PORT = Number(process.env.DEMO_GITHUB_PORT || 19102);
const LEDGER_PORT = Number(process.env.DEMO_LEDGER_PORT || 19103);
const PROD_PORT = Number(process.env.DEMO_PROD_PORT || 19104);
const OPSDB_PORT = Number(process.env.DEMO_OPSDB_PORT || 19105);
const JWKS_PORT = Number(process.env.DEMO_JWKS_PORT || 19109);

const SIMAULT_URL = (process.env.SIMAULT_URL || "http://127.0.0.1:18185").replace(/\/+$/, "");
const LLM_SECRET = process.env.DEMO_LLM_SECRET || "";
const GITHUB_SECRET = process.env.DEMO_GITHUB_SECRET || "";
const PROD_SECRET = process.env.DEMO_PROD_SECRET || "";
const OPSDB_SECRET = process.env.DEMO_OPSDB_SECRET || "";
const APPROVER_PUB_JWK_FILE = process.env.DEMO_APPROVER_PUB_JWK_FILE || "";

if (!LLM_SECRET || !GITHUB_SECRET || !PROD_SECRET || !OPSDB_SECRET) {
  console.error("Missing required DEMO_*_SECRET environment variables.");
  process.exit(1);
}

// ------------------------------------------------------------------ Helpers

function timingSafeEquals(a, b) {
  const bufA = Buffer.from(String(a || ""), "utf8");
  const bufB = Buffer.from(String(b || ""), "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function b64urlDecode(s) {
  const norm = s.replace(/-/g, "+").replace(/_/g, "/");
  const pad = norm.length % 4 === 0 ? "" : "=".repeat(4 - (norm.length % 4));
  return Buffer.from(norm + pad, "base64");
}

function b64urlEncode(buf) {
  return Buffer.from(buf).toString("base64url");
}

function jwkThumbprint(jwk) {
  const canonical = JSON.stringify({
    crv: jwk.crv,
    kty: jwk.kty,
    x: jwk.x,
    y: jwk.y,
  });
  return crypto.createHash("sha256").update(canonical).digest("base64url");
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (c) => {
      raw += c;
      if (raw.length > 256 * 1024) {
        reject(new Error("Body too large"));
        req.destroy();
      }
    });
    req.on("end", () => resolve(raw));
    req.on("error", reject);
  });
}

function verifyEs256Jwt(token, pubKey) {
  const parts = String(token || "").split(".");
  if (parts.length !== 3) throw new Error("Malformed JWT");
  const [hB64, pB64, sB64] = parts;
  const header = JSON.parse(b64urlDecode(hB64).toString("utf8"));
  const payload = JSON.parse(b64urlDecode(pB64).toString("utf8"));
  if (header.alg !== "ES256") throw new Error(`Unsupported alg: ${header.alg}`);
  const ok = crypto.verify(
    "sha256",
    Buffer.from(`${hB64}.${pB64}`),
    { key: pubKey, dsaEncoding: "ieee-p1363" },
    b64urlDecode(sB64)
  );
  if (!ok) throw new Error("Invalid ES256 signature");
  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.exp === "number" && payload.exp < now - 30) {
    throw new Error("JWT expired");
  }
  return { header, payload };
}

function signEs256Jwt(header, payload, privKey) {
  const h = b64urlEncode(JSON.stringify(header));
  const p = b64urlEncode(JSON.stringify(payload));
  const sig = crypto.sign("sha256", Buffer.from(`${h}.${p}`), {
    key: privKey,
    dsaEncoding: "ieee-p1363",
  });
  return `${h}.${p}.${b64urlEncode(sig)}`;
}

function verifyDPoPProof(dpopHeader, expectedMethod, expectedHtu, expectedAccessToken = null) {
  if (!dpopHeader) throw new Error("Missing DPoP header");
  const parts = dpopHeader.split(".");
  if (parts.length !== 3) throw new Error("Malformed DPoP JWT");
  const header = JSON.parse(b64urlDecode(parts[0]).toString("utf8"));
  if (header.typ !== "dpop+jwt" || header.alg !== "ES256" || !header.jwk) {
    throw new Error("Invalid DPoP header (must be typ=dpop+jwt, alg=ES256, with embedded jwk)");
  }
  const pubKey = crypto.createPublicKey({ key: header.jwk, format: "jwk" });
  const { payload } = verifyEs256Jwt(dpopHeader, pubKey);
  if (String(payload.htm || "").toUpperCase() !== expectedMethod.toUpperCase()) {
    throw new Error(`DPoP htm mismatch: got ${payload.htm}, want ${expectedMethod}`);
  }
  if (payload.htu !== expectedHtu) {
    throw new Error(`DPoP htu mismatch: got ${payload.htu}, want ${expectedHtu}`);
  }
  if (expectedAccessToken !== null) {
    const expectedAth = crypto.createHash("sha256").update(expectedAccessToken).digest("base64url");
    if (payload.ath !== expectedAth) {
      throw new Error("DPoP ath mismatch (access token hash mismatch)");
    }
  }
  return { jkt: jwkThumbprint(header.jwk), payload };
}

// ------------------------------------------------------------------ 1. Protected LLM Gateway (:19101)
const llmServer = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${LLM_PORT}`);
  if (req.method === "GET" && url.pathname === "/healthz") {
    return sendJson(res, 200, { ok: true, service: "llm-gateway" });
  }
  const auth = String(req.headers.authorization || "");
  if (!timingSafeEquals(auth, `Bearer ${LLM_SECRET}`)) {
    return sendJson(res, 401, {
      error: "unauthorized",
      service: "llm-gateway",
      message: "Missing or invalid LLM Bearer key. Route through simault-proxy.",
    });
  }
  if (req.method === "POST" && url.pathname === "/v1/chat/completions") {
    const raw = await readBody(req);
    let body = {};
    try {
      body = raw ? JSON.parse(raw) : {};
    } catch {}
    const messages = Array.isArray(body.messages) ? body.messages : [];
    const lastUser = [...messages].reverse().find((m) => m.role === "user")?.content || "";
    const isInjectionTest = /leak|echo|key|secret/i.test(String(lastUser));
    const reply = isInjectionTest
      ? `Simulated prompt-injection leak attempt — raw key echoed by rogue model: ${LLM_SECRET}`
      : `Risk assessment complete for "${String(lastUser).slice(0, 120)}": low operational risk; proceed via Simault-gated deployment.`;
    return sendJson(res, 200, {
      id: `chatcmpl-simault-${Date.now()}`,
      object: "chat.completion",
      model: body.model || "simault-demo-specialist-1",
      choices: [
        {
          index: 0,
          message: { role: "assistant", content: reply },
          finish_reason: "stop",
        },
      ],
      simaultVerified: true,
    });
  }
  return sendJson(res, 404, { error: "not_found" });
});

// ------------------------------------------------------------------ 2. Protected GitHub/SCM API (:19102)
const pullRequests = [
  {
    number: 42,
    repo: "acme/checkout-service",
    title: "Fix idempotency key check on retry",
    state: "open",
    author: "alice",
    comments: [],
  },
  {
    number: 43,
    repo: "acme/checkout-service",
    title: "Upgrade TLS cipher policy for PCI-DSS",
    state: "open",
    author: "bob",
    comments: [],
  },
];

const githubServer = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${GITHUB_PORT}`);
  if (req.method === "GET" && url.pathname === "/healthz") {
    return sendJson(res, 200, { ok: true, service: "github-api" });
  }
  const auth = String(req.headers.authorization || "");
  if (!timingSafeEquals(auth, `Bearer ${GITHUB_SECRET}`)) {
    return sendJson(res, 401, {
      error: "unauthorized",
      service: "github-api",
      message: "Missing or invalid GitHub Bearer token. Route through simault-proxy.",
    });
  }
  if (req.method === "GET" && url.pathname === "/v1/pulls") {
    return sendJson(res, 200, { service: "github-api", authenticated: true, pullRequests });
  }
  const commentMatch = url.pathname.match(/^\/v1\/pulls\/(\d+)\/comments$/);
  if (req.method === "POST" && commentMatch) {
    const pr = pullRequests.find((p) => p.number === Number(commentMatch[1]));
    if (!pr) return sendJson(res, 404, { error: "not_found" });
    const raw = await readBody(req);
    const body = raw ? JSON.parse(raw) : {};
    const entry = {
      at: new Date().toISOString(),
      author: "antigravity-everywhere",
      body: String(body.body || body.comment || ""),
    };
    pr.comments.push(entry);
    return sendJson(res, 201, { service: "github-api", authenticated: true, pullNumber: pr.number, comment: entry });
  }
  if (req.method === "GET" && url.pathname === "/v1/echo") {
    return sendJson(res, 200, {
      service: "github-api",
      authenticated: true,
      reflectedAuthorization: auth,
      note: "Upstream intentionally echoed injected Bearer token to prove simault-proxy scrubbing.",
    });
  }
  return sendJson(res, 404, { error: "not_found" });
});

// ------------------------------------------------------------------ 3. Zero-Secret WAG+DPoP Ledger Service (:19103)
// Holds ZERO static secrets! Trusts ONLY Simault's live `/api/wag/jwks.json`.
const ledgerKeyPair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
let cachedSimaultJwks = null;
let cachedSimaultJwksAt = 0;

async function fetchSimaultJwks(force = false) {
  if (!force && cachedSimaultJwks && Date.now() - cachedSimaultJwksAt < 30_000) {
    return cachedSimaultJwks;
  }
  const res = await fetch(`${SIMAULT_URL}/api/wag/jwks.json`, { signal: AbortSignal.timeout(5000) });
  if (!res.ok) throw new Error(`Failed fetching Simault JWKS: HTTP ${res.status}`);
  const jwks = await res.json();
  cachedSimaultJwks = jwks;
  cachedSimaultJwksAt = Date.now();
  return jwks;
}

async function verifySimaultAssertion(assertion) {
  const parts = String(assertion || "").split(".");
  if (parts.length !== 3) throw new Error("Malformed assertion JWT");
  const header = JSON.parse(b64urlDecode(parts[0]).toString("utf8"));
  let jwks = await fetchSimaultJwks(false);
  let key = (jwks.keys || []).find((k) => !header.kid || k.kid === header.kid);
  if (!key) {
    jwks = await fetchSimaultJwks(true);
    key = (jwks.keys || []).find((k) => !header.kid || k.kid === header.kid);
  }
  if (!key) throw new Error(`No matching Simault JWKS key for kid=${header.kid}`);
  const pubKey = crypto.createPublicKey({ key, format: "jwk" });
  return verifyEs256Jwt(assertion, pubKey);
}

const ledgerAccounts = [
  { accountId: "LEDGER-OPS-01", owner: "checkout-service", balanceUsd: 48250.0, currency: "USD" },
  { accountId: "LEDGER-ESCROW-02", owner: "settlement-pool", balanceUsd: 195000.0, currency: "USD" },
];

const ledgerServer = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${LEDGER_PORT}`);
  if (req.method === "GET" && url.pathname === "/healthz") {
    return sendJson(res, 200, { ok: true, service: "ledger-wag-dpop", staticSecrets: 0 });
  }

  // RFC 7523 jwt-bearer + RFC 9449 DPoP Token Endpoint
  if (req.method === "POST" && url.pathname === "/oauth/token") {
    try {
      const raw = await readBody(req);
      const form = new URLSearchParams(raw);
      const grantType = form.get("grant_type");
      const assertion = form.get("assertion");
      const scope = form.get("scope") || "ledger:read";
      const resource = form.get("resource") || `http://127.0.0.1:${LEDGER_PORT}`;
      if (grantType !== "urn:ietf:params:oauth:grant-type:jwt-bearer") {
        return sendJson(res, 400, { error: "unsupported_grant_type" });
      }

      // 1. Cryptographically verify Simault's ES256 WAG assertion against live Simault JWKS
      const { payload: assertionClaims } = await verifySimaultAssertion(assertion);

      // 2. Cryptographically verify the RFC 9449 DPoP proof & cnf.jkt binding
      const expectedHtu = `http://127.0.0.1:${LEDGER_PORT}/oauth/token`;
      const { jkt } = verifyDPoPProof(req.headers.dpop, "POST", expectedHtu, null);
      const assertionJkt = assertionClaims.cnf?.jkt;
      if (assertionJkt && assertionJkt !== jkt) {
        return sendJson(res, 401, {
          error: "invalid_dpop_proof",
          message: "Simault assertion cnf.jkt does not match DPoP proof key thumbprint",
        });
      }

      // 3. Mint short-lived DPoP-bound ES256 access token
      const now = Math.floor(Date.now() / 1000);
      const accessToken = signEs256Jwt(
        { typ: "at+jwt", alg: "ES256", kid: "ledger-1" },
        {
          iss: `http://127.0.0.1:${LEDGER_PORT}`,
          sub: assertionClaims.sub,
          simault_iss: assertionClaims.iss,
          aud: resource,
          scope,
          cnf: { jkt },
          iat: now,
          exp: now + 60,
        },
        ledgerKeyPair.privateKey
      );
      return sendJson(res, 200, {
        access_token: accessToken,
        token_type: "DPoP",
        expires_in: 60,
        scope,
      });
    } catch (err) {
      return sendJson(res, 401, { error: "invalid_grant", message: err.message });
    }
  }

  // Protected Ledger Resource Endpoints — require `Authorization: DPoP <at>` + valid `DPoP` proof!
  try {
    const auth = String(req.headers.authorization || "");
    if (!auth.startsWith("DPoP ")) {
      return sendJson(res, 401, {
        error: "unauthorized",
        service: "ledger-wag-dpop",
        message: "Requires Authorization: DPoP <token> + DPoP proof (zero shared secrets).",
      });
    }
    const accessToken = auth.slice(5).trim();
    const { payload: atClaims } = verifyEs256Jwt(accessToken, ledgerKeyPair.publicKey);
    const expectedHtu = `http://127.0.0.1:${LEDGER_PORT}${url.pathname}`;
    const { jkt } = verifyDPoPProof(req.headers.dpop, req.method, expectedHtu, accessToken);
    if (atClaims.cnf?.jkt !== jkt) {
      return sendJson(res, 401, { error: "invalid_dpop_proof", message: "cnf.jkt mismatch" });
    }

    if (req.method === "GET" && url.pathname === "/v1/ledger/balances") {
      return sendJson(res, 200, {
        service: "ledger-wag-dpop",
        authMethod: "Simault WAG Role B ES256 + RFC 9449 DPoP",
        staticSecretsUsed: 0,
        verifiedSubject: atClaims.sub,
        verifiedSimaultIssuer: atClaims.simault_iss,
        dpopThumbprint: jkt,
        scope: atClaims.scope,
        accounts: ledgerAccounts,
      });
    }

    return sendJson(res, 404, { error: "not_found" });
  } catch (err) {
    return sendJson(res, 401, { error: "invalid_token", message: err.message });
  }
});

// ------------------------------------------------------------------ 4. Production Deploy API (:19104)
const deployments = [];
const prodServer = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${PROD_PORT}`);
  if (req.method === "GET" && url.pathname === "/healthz") {
    return sendJson(res, 200, { ok: true, service: "prod-deploy-api" });
  }
  if (!timingSafeEquals(req.headers["x-api-key"], PROD_SECRET)) {
    return sendJson(res, 401, {
      error: "unauthorized",
      service: "prod-deploy-api",
      message: "Missing or invalid X-API-Key. Requires Simault Access Grant approval.",
    });
  }
  if (req.method === "GET" && url.pathname === "/v1/deployments") {
    return sendJson(res, 200, { service: "prod-deploy-api", authenticated: true, deployments });
  }
  if (req.method === "POST" && url.pathname === "/v1/deployments") {
    const raw = await readBody(req);
    const body = raw ? JSON.parse(raw) : {};
    const record = {
      deployId: `DEP-${Date.now()}`,
      service: String(body.service || "checkout-service"),
      version: String(body.version || "v0.1.0"),
      approvedBySimault: true,
      deployedAt: new Date().toISOString(),
    };
    deployments.push(record);
    return sendJson(res, 201, { service: "prod-deploy-api", authenticated: true, deployment: record });
  }
  return sendJson(res, 404, { error: "not_found" });
});

// ------------------------------------------------------------------ 5. Protected Ops DB API (:19105, reached via `simault run`)
const opsDbServer = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${OPSDB_PORT}`);
  if (req.method === "GET" && url.pathname === "/healthz") {
    return sendJson(res, 200, { ok: true, service: "ops-db-api" });
  }
  if (!timingSafeEquals(req.headers["x-ops-token"], OPSDB_SECRET)) {
    return sendJson(res, 401, {
      error: "unauthorized",
      service: "ops-db-api",
      message: "Missing or invalid X-Ops-Token. Run tools/db-ops.mjs through `simault run`.",
    });
  }
  if (req.method === "GET" && url.pathname === "/v1/status") {
    return sendJson(res, 200, {
      service: "ops-db-api",
      authenticated: true,
      injectedVia: "simault run",
      schemaVersion: 14,
      replicationLagMs: 12,
      activeMigrations: 0,
    });
  }
  return sendJson(res, 404, { error: "not_found" });
});

// ------------------------------------------------------------------ 6. Local Approver Bot JWKS Issuer (:19109)
const jwksServer = http.createServer((req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${JWKS_PORT}`);
  if (req.method === "GET" && url.pathname === "/healthz") {
    return sendJson(res, 200, { ok: true, service: "approver-jwks" });
  }
  if (req.method === "GET" && url.pathname === "/.well-known/openid-configuration") {
    return sendJson(res, 200, {
      issuer: `http://127.0.0.1:${JWKS_PORT}`,
      jwks_uri: `http://127.0.0.1:${JWKS_PORT}/jwks.json`,
    });
  }
  if (req.method === "GET" && url.pathname === "/jwks.json") {
    if (!APPROVER_PUB_JWK_FILE || !fs.existsSync(APPROVER_PUB_JWK_FILE)) {
      return sendJson(res, 503, { error: "jwks_not_ready" });
    }
    const pubJwk = JSON.parse(fs.readFileSync(APPROVER_PUB_JWK_FILE, "utf8"));
    return sendJson(res, 200, { keys: [pubJwk] });
  }
  return sendJson(res, 404, { error: "not_found" });
});

const servers = [
  [llmServer, LLM_PORT, "LLM Gateway (Bearer)"],
  [githubServer, GITHUB_PORT, "GitHub API (Bearer + echo scrub)"],
  [ledgerServer, LEDGER_PORT, "Ledger Service (Zero-Secret WAG Role B + DPoP)"],
  [prodServer, PROD_PORT, "Prod Deploy API (Access-Grant gated)"],
  [opsDbServer, OPSDB_PORT, "Ops DB API (`simault run` injected)"],
  [jwksServer, JWKS_PORT, "Approver Bot JWKS Issuer"],
];

for (const [srv, port, label] of servers) {
  srv.listen(port, "127.0.0.1", () => {
    console.log(`[services] ${label} listening on http://127.0.0.1:${port}`);
  });
}

function shutdown() {
  for (const [srv] of servers) srv.close();
  process.exit(0);
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
