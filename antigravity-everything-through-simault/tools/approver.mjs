#!/usr/bin/env node
/**
 * Dedicated WAG + RFC 9449 DPoP Approver Bot for Simault Access Grants.
 *
 * Authenticates to local Simault using an ES256 workload assertion (signed with the
 * approver bot's private key, verified by Simault against http://127.0.0.1:19109/jwks.json)
 * exchanged via POST /api/oauth/token (grant_type=jwt-bearer, scope=access_requests:decide)
 * with a fresh RFC 9449 DPoP proof. Never uses X-ADMIN-KEY!
 *
 * Usage:
 *   node tools/approver.mjs list
 *   node tools/approver.mjs approve [requestId] [rationale]
 *   node tools/approver.mjs deny [requestId] [rationale]
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RUNTIME_DIR = process.env.SIMAULT_DEMO_RUNTIME_DIR || path.resolve(__dirname, "../.runtime");

function b64url(buf) {
  return Buffer.from(buf).toString("base64url");
}

function signEs256(header, payload, privKey) {
  const h = b64url(JSON.stringify(header));
  const p = b64url(JSON.stringify(payload));
  const sig = crypto.sign("sha256", Buffer.from(`${h}.${p}`), {
    key: privKey,
    dsaEncoding: "ieee-p1363",
  });
  return `${h}.${p}.${b64url(sig)}`;
}

function loadConfig() {
  const gw = JSON.parse(fs.readFileSync(path.join(RUNTIME_DIR, "gateway.json"), "utf8"));
  const privPem = fs.readFileSync(path.join(RUNTIME_DIR, "approver-bot.pem"), "utf8");
  const pubJwk = JSON.parse(fs.readFileSync(path.join(RUNTIME_DIR, "approver-bot.jwk.json"), "utf8"));
  return {
    simaultUrl: gw.simaultUrl.replace(/\/+$/, ""),
    jwksPort: gw.jwksPort || 19109,
    privKey: crypto.createPrivateKey(privPem),
    pubJwk,
  };
}

async function mintApproverToken(cfg) {
  // Generate ephemeral P-256 DPoP keypair for this approver session
  const dpopPair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const dpopPubJwk = dpopPair.publicKey.export({ format: "jwk" });
  const cleanDpopJwk = {
    kty: dpopPubJwk.kty,
    crv: dpopPubJwk.crv,
    x: dpopPubJwk.x,
    y: dpopPubJwk.y,
  };

  const now = Math.floor(Date.now() / 1000);
  const tokenUrl = `${cfg.simaultUrl}/api/oauth/token`;
  const assertion = signEs256(
    { typ: "oauth-wag+jwt", alg: "ES256", kid: cfg.pubJwk.kid },
    {
      iss: `http://127.0.0.1:${cfg.jwksPort}`,
      sub: "approver-bot",
      aud: cfg.simaultUrl,
      jti: crypto.randomUUID(),
      iat: now,
      exp: now + 60,
    },
    cfg.privKey
  );

  const dpopProof = signEs256(
    { typ: "dpop+jwt", alg: "ES256", jwk: cleanDpopJwk },
    {
      jti: crypto.randomUUID(),
      htm: "POST",
      htu: tokenUrl,
      iat: now,
    },
    dpopPair.privateKey
  );

  const form = new URLSearchParams({
    grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
    assertion,
    scope: "access_requests:decide",
  });

  const res = await fetch(tokenUrl, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      DPoP: dpopProof,
    },
    body: form.toString(),
  });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(`Approver WAG token exchange failed (HTTP ${res.status}): ${text}`);
  }
  const tok = JSON.parse(text);
  return {
    accessToken: tok.access_token,
    dpopPrivKey: dpopPair.privateKey,
    dpopPubJwk: cleanDpopJwk,
  };
}

async function callApproverApi(cfg, session, method, apiPath, bodyObj = undefined) {
  const fullUrl = `${cfg.simaultUrl}${apiPath}`;
  const htu = fullUrl.split("?")[0];
  const ath = crypto.createHash("sha256").update(session.accessToken).digest("base64url");
  const dpopProof = signEs256(
    { typ: "dpop+jwt", alg: "ES256", jwk: session.dpopPubJwk },
    {
      jti: crypto.randomUUID(),
      htm: method.toUpperCase(),
      htu,
      ath,
      iat: Math.floor(Date.now() / 1000),
    },
    session.dpopPrivKey
  );

  const headers = {
    Authorization: `DPoP ${session.accessToken}`,
    DPoP: dpopProof,
    Accept: "application/json",
  };
  let body;
  if (bodyObj !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(bodyObj);
  }
  const res = await fetch(fullUrl, { method, headers, body });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {}
  return { ok: res.ok, status: res.status, json, text };
}

async function main() {
  const [cmd = "list", arg1, arg2] = process.argv.slice(2);
  const cfg = loadConfig();
  const session = await mintApproverToken(cfg);

  if (cmd === "list") {
    const r = await callApproverApi(cfg, session, "GET", "/api/approver/access-requests");
    if (!r.ok) {
      console.error(`HTTP ${r.status}: ${r.text}`);
      process.exit(1);
    }
    console.log(JSON.stringify(r.json, null, 2));
    return;
  }

  if (cmd === "approve" || cmd === "deny") {
    let requestId = arg1;
    let rationale = arg2;
    if (!requestId || requestId === "latest") {
      const listRes = await callApproverApi(cfg, session, "GET", "/api/approver/access-requests");
      if (!listRes.ok) {
        console.error(`Failed listing requests (HTTP ${listRes.status}): ${listRes.text}`);
        process.exit(1);
      }
      const items = Array.isArray(listRes.json) ? listRes.json : listRes.json?.requests || [];
      const pending = items.find((i) => i.status === "PENDING" || i.status === "ESCALATED");
      if (!pending) {
        console.error("No pending access requests found.");
        process.exit(1);
      }
      requestId = pending.requestId || pending.id;
    }

    const body =
      cmd === "approve"
        ? { duration: "PT5M", rationale: rationale || "Approved by WAG approver-bot for production demo" }
        : { rationale: rationale || "Denied by WAG approver-bot" };
    const r = await callApproverApi(
      cfg,
      session,
      "POST",
      `/api/approver/access-requests/${encodeURIComponent(requestId)}/${cmd}`,
      body
    );
    if (!r.ok) {
      console.error(`HTTP ${r.status}: ${r.text}`);
      process.exit(1);
    }
    console.log(JSON.stringify(r.json, null, 2));
    return;
  }

  console.error("Usage: node tools/approver.mjs {list|approve [requestId|latest] [rationale]|deny [requestId|latest] [rationale]}");
  process.exit(2);
}

main().catch((err) => {
  console.error(`[approver-bot] ${err.message}`);
  process.exit(1);
});
