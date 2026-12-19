"use strict";

const http = require("http");
const fs = require("fs");
const path = require("path");
const os = require("os");
const crypto = require("crypto");
const { spawn } = require("child_process");

/* ---------- configurazione ---------- */
const PORT = Number(process.env.PORT) || 8080;
const HOST = process.env.HOST || "127.0.0.1";
const NAMESPACE = "keyring-login";           // dominio di firma: le firme non valgono altrove
const CHALLENGE_TTL_MS = 2 * 60 * 1000;
const SESSION_TTL_MS = 30 * 60 * 1000;
const MAX_CHALLENGES = 1000;
const COOKIE_SECURE = process.env.COOKIE_SECURE === "1"; // imposta a 1 dietro HTTPS
const ENTRA_LOGIN_TTL_MS = 5 * 60 * 1000;
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/* ---------- Microsoft Entra ID (SSO facoltativo) ---------- */
const ENTRA = {
  tenantId: process.env.ENTRA_TENANT_ID || "",
  clientId: process.env.ENTRA_CLIENT_ID || "",
  clientSecret: process.env.ENTRA_CLIENT_SECRET || "",
  redirectUri: process.env.ENTRA_REDIRECT_URI || "",
};

// Attivo solo se sono impostate tutte e quattro le variabili; a metà configurazione il server non parte
function checkEntraConfig() {
  const set = Object.values(ENTRA).filter(Boolean).length;
  if (set === 0) return false;
  if (set !== 4) {
    throw new Error("Entra ID: imposta tutte e quattro le variabili ENTRA_TENANT_ID, ENTRA_CLIENT_ID, ENTRA_CLIENT_SECRET, ENTRA_REDIRECT_URI, oppure nessuna.");
  }
  if (!GUID.test(ENTRA.tenantId) || !GUID.test(ENTRA.clientId)) {
    throw new Error("ENTRA_TENANT_ID e ENTRA_CLIENT_ID devono essere GUID.");
  }
  if (!/^https:\/\/|^http:\/\/localhost/.test(ENTRA.redirectUri)) {
    throw new Error("ENTRA_REDIRECT_URI deve essere un URL https (http solo per localhost).");
  }
  if (!new URL(ENTRA.redirectUri).pathname.endsWith("/auth/entra/callback")) {
    throw new Error("ENTRA_REDIRECT_URI deve terminare con /auth/entra/callback.");
  }
  return true;
}
const ENTRA_ENABLED = checkEntraConfig();
// Percorso pubblico dell'app (es. "/" oppure "/keyring/"), ricavato dal redirect URI:
// serve per i redirect quando l'app è dietro un reverse proxy con prefisso
const APP_BASE = ENTRA_ENABLED
  ? new URL(ENTRA.redirectUri).pathname.replace(/\/auth\/entra\/callback$/, "/")
  : "/";

const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, "public");
const ACCESS_FILE = path.join(ROOT, "config", "access.json");
const DATA_DIR = path.join(ROOT, "data");
const DATA_FILE = path.join(DATA_DIR, "keyring.enc");
const AUDIT_FILE = path.join(DATA_DIR, "audit.log");

const SECURITY_HEADERS = {
  "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
};

const STATIC = {
  "/": ["index.html", "text/html; charset=utf-8"],
  "/app.js": ["app.js", "text/javascript; charset=utf-8"],
  "/style.css": ["style.css", "text/css; charset=utf-8"],
  "/entraid.svg": ["entraid.svg", "image/svg+xml; charset=utf-8"],
  "/sshsign.js": ["sshsign.js", "text/javascript; charset=utf-8"],
  "/admin": ["admin.html", "text/html; charset=utf-8"],
  "/admin/": ["admin.html", "text/html; charset=utf-8"],
  "/admin.js": ["admin.js", "text/javascript; charset=utf-8"],
};

const MASTER_KEY = loadMasterKey();

// File fisso per le chiavi pubbliche, riscritto a ogni ricaricamento della configurazione
const SIGNERS_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "keyring-"));
const SIGNERS_FILE = path.join(SIGNERS_DIR, "allowed_signers");

function writeAllowedSigners(users) {
  // Solo gli utenti con chiave SSH entrano nel file dei firmatari (gli utenti solo Entra ID no)
  const content = users.filter(u => u.publicKey).map(u => `${u.principal} ${u.publicKey.trim()}`).join("\n") + "\n";
  fs.writeFileSync(SIGNERS_FILE, content, { mode: 0o600 });
  return SIGNERS_FILE;
}

let USERS = loadUsers();
let ALLOWED_SIGNERS = writeAllowedSigners(USERS);

const challenges = new Map(); // nonce -> scadenza
const sessions = new Map();   // token -> { user, expiresAt, ... }
const entraLogins = new Map(); // state -> { nonce, verifier, expiresAt } (accessi Entra in corso)
let jwksCache = { keys: [], fetchedAt: 0 };

fs.mkdirSync(DATA_DIR, { recursive: true });

/* ---------- avvio: configurazione ---------- */
function loadMasterKey() {
  const raw = process.env.KEYRING_KEY;
  if (!raw) throw new Error("Variabile KEYRING_KEY mancante (vedi README).");
  const key = Buffer.from(raw, "base64");
  if (key.length !== 32) throw new Error("KEYRING_KEY deve essere 32 byte codificati in base64.");
  return key;
}

function loadUsers() {
  const cfg = JSON.parse(fs.readFileSync(ACCESS_FILE, "utf8"));
  return parseUsers(cfg.users || []);
}

// Valida l'elenco utenti: stesse regole all'avvio, al ricaricamento e prima di ogni salvataggio dall'amministrazione
function parseUsers(users) {
  const seen = new Set();
  const seenOid = new Set();
  users.forEach((u, idx) => {
    if (typeof u.name !== "string" || !/^[\p{L}\p{N}._'\- ]{1,64}$/u.test(u.name) || u.name !== u.name.trim()) {
      throw new Error(`Nome non valido: "${u.name}" (lettere, cifre, spazi, . _ ' - ; niente spazi iniziali o finali)`);
    }
    if (seen.has(u.name)) throw new Error(`Nome duplicato: ${u.name}`);
    seen.add(u.name);
    // Principal interno senza spazi, usato da ssh-keygen (il nome può contenere spazi)
    u.principal = `u${idx}`;
    if (!["read", "write"].includes(u.role)) throw new Error(`Ruolo non valido per ${u.name}`);
    // Livello mancante: default 1. Se presente, deve essere 1-5.
    if (u.level === undefined) u.level = 1;
    if (!Number.isInteger(u.level) || u.level < 1 || u.level > 5) {
      throw new Error(`Livello non valido per ${u.name} (1-5)`);
    }
    // Perimetro: regex sul nome delle voci (case-insensitive). Default: tutte le voci.
    const src = u.entries ?? ".*";
    if (typeof src !== "string" || src.length > 200) throw new Error(`Campo "entries" non valido per ${u.name}`);
    try {
      u.scope = new RegExp(src, "i");
    } catch (e) {
      throw new Error(`Regex "entries" non valida per ${u.name}: ${e.message}`);
    }
    u.scopeSource = src;
    // Chiave SSH: obbligatoria solo se l'utente non ha entraOid (accesso solo Microsoft)
    const hasKey = typeof u.publicKey === "string" && u.publicKey.trim() !== "";
    if (!hasKey && !u.entraOid) {
      throw new Error(`Serve una chiave pubblica o un entraOid per ${u.name}`);
    }
    if (hasKey && (/[\r\n]/.test(u.publicKey) || !/^(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) [A-Za-z0-9+/=]+/.test(u.publicKey))) {
      throw new Error(`Chiave pubblica non valida per ${u.name}`);
    }
    // Object ID dell'utente in Entra ID (facoltativo): abilita l'accesso con Microsoft
    if (u.entraOid !== undefined) {
      if (typeof u.entraOid !== "string" || !GUID.test(u.entraOid)) {
        throw new Error(`entraOid non valido per ${u.name} (GUID dell'oggetto utente in Entra ID)`);
      }
      const oid = u.entraOid.toLowerCase();
      if (seenOid.has(oid)) throw new Error(`entraOid duplicato: ${u.entraOid}`);
      seenOid.add(oid);
    }
    // Amministratore: può usare la pagina /admin per modificare config/access.json
    if (u.admin !== undefined && typeof u.admin !== "boolean") {
      throw new Error(`Campo "admin" non valido per ${u.name} (true o false)`);
    }
  });
  return users;
}

// Rilegge config/access.json. Se il file non è valido, resta la configurazione precedente.
function refreshUsers() {
  try {
    USERS = loadUsers();
    ALLOWED_SIGNERS = writeAllowedSigners(USERS);
  } catch (err) {
    console.error("Configurazione non ricaricata:", err.message);
    audit("-", "config-reload-failed", err.message);
  }
}

/* ---------- verifica firma SSH ---------- */
function run(args, input) {
  return new Promise(resolve => {
    // stdin è una pipe solo se serve il messaggio: ssh-keygen può uscire senza leggerlo
    const p = spawn("ssh-keygen", args, { stdio: [input ? "pipe" : "ignore", "pipe", "pipe"] });
    let out = "";
    p.stdout.on("data", d => (out += d));
    p.on("error", () => resolve({ code: 1, stdout: "" }));
    p.on("close", code => resolve({ code, stdout: out }));
    if (input) {
      p.stdin.on("error", () => {}); // EPIPE se il processo esce prima di leggere
      p.stdin.end(input);
    }
  });
}

async function verifySignature(nonce, signature) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sig-"));
  const sigFile = path.join(dir, "sig");
  try {
    fs.writeFileSync(sigFile, signature.trim() + "\n", { mode: 0o600 });

    // Quale utente ha questa chiave?
    const found = await run(["-Y", "find-principals", "-f", ALLOWED_SIGNERS, "-s", sigFile]);
    if (found.code !== 0) return null;
    const principal = found.stdout.split("\n").map(s => s.trim()).find(Boolean);
    if (!principal || !USERS.some(u => u.principal === principal)) return null;

    // La firma è valida per il nonce, nel dominio corretto?
    const ver = await run(
      ["-Y", "verify", "-f", ALLOWED_SIGNERS, "-I", principal, "-n", NAMESPACE, "-s", sigFile],
      nonce
    );
    return ver.code === 0 ? principal : null;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/* ---------- Microsoft Entra ID: flusso OIDC authorization code + PKCE ---------- */
const ENTRA_AUTHORITY = () => `https://login.microsoftonline.com/${ENTRA.tenantId}`;
const JWKS_REFRESH_MS = 5 * 60 * 1000;

// Chiavi di firma di Entra ID, rilette se compare un kid sconosciuto (al massimo ogni 5 minuti)
async function entraSigningKey(kid) {
  const find = () => jwksCache.keys.find(k => k.kid === kid);
  const cached = find();
  if (cached) return cached;
  if (Date.now() - jwksCache.fetchedAt < JWKS_REFRESH_MS) return null;
  const r = await fetch(`${ENTRA_AUTHORITY()}/discovery/v2.0/keys`, { signal: AbortSignal.timeout(10000) });
  if (!r.ok) throw new Error(`JWKS HTTP ${r.status}`);
  const body = await r.json();
  jwksCache = { keys: Array.isArray(body.keys) ? body.keys : [], fetchedAt: Date.now() };
  return find() || null;
}

// Verifica firma RS256, emittente, destinatario, tenant, scadenza, nonce; restituisce le claim
async function verifyIdToken(idToken, expectedNonce) {
  const parts = String(idToken).split(".");
  if (parts.length !== 3) throw new Error("id_token non valido");
  const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
  const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  if (header.alg !== "RS256") throw new Error("algoritmo non ammesso");

  const jwk = await entraSigningKey(header.kid);
  if (!jwk) throw new Error("chiave di firma non trovata");
  const key = crypto.createPublicKey({ key: jwk, format: "jwk" });
  const signed = Buffer.from(`${parts[0]}.${parts[1]}`);
  if (!crypto.verify("RSA-SHA256", signed, key, Buffer.from(parts[2], "base64url"))) {
    throw new Error("firma non valida");
  }

  const now = Math.floor(Date.now() / 1000);
  const skew = 120;
  if (claims.iss !== `${ENTRA_AUTHORITY()}/v2.0`) throw new Error("emittente non valido");
  if (claims.aud !== ENTRA.clientId) throw new Error("destinatario non valido");
  if (claims.tid !== ENTRA.tenantId) throw new Error("tenant non valido");
  if (typeof claims.exp !== "number" || claims.exp + skew < now) throw new Error("token scaduto");
  if (typeof claims.nbf === "number" && claims.nbf - skew > now) throw new Error("token non ancora valido");
  if (claims.nonce !== expectedNonce) throw new Error("nonce non valido");
  if (typeof claims.oid !== "string" || !GUID.test(claims.oid)) throw new Error("oid mancante");
  return claims;
}

// Scambio del codice con il token endpoint (il client secret resta sul server)
async function exchangeEntraCode(code, verifier) {
  const body = new URLSearchParams({
    client_id: ENTRA.clientId,
    client_secret: ENTRA.clientSecret,
    grant_type: "authorization_code",
    code,
    redirect_uri: ENTRA.redirectUri,
    code_verifier: verifier,
  });
  const r = await fetch(`${ENTRA_AUTHORITY()}/oauth2/v2.0/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
    signal: AbortSignal.timeout(10000),
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok || typeof data.id_token !== "string") {
    throw new Error(`token endpoint: ${data.error || `HTTP ${r.status}`}`);
  }
  return data.id_token;
}

function pruneEntraLogins() {
  const now = Date.now();
  for (const [state, l] of entraLogins) if (l.expiresAt < now) entraLogins.delete(state);
}

function redirect(res, location) {
  res.writeHead(302, { Location: location, "Cache-Control": "no-store", ...SECURITY_HEADERS });
  res.end();
}

// Avvia il login: genera state, nonce e verificatore PKCE, poi rimanda a Microsoft
function entraStart(res) {
  if (!ENTRA_ENABLED) throw httpError(404, "Non trovato");
  pruneEntraLogins();
  if (entraLogins.size >= MAX_CHALLENGES) throw httpError(503, "Troppe richieste, riprova tra poco");
  const state = newToken();
  const nonce = newToken();
  const verifier = newToken();
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  entraLogins.set(state, { nonce, verifier, expiresAt: Date.now() + ENTRA_LOGIN_TTL_MS });

  const q = new URLSearchParams({
    client_id: ENTRA.clientId,
    response_type: "code",
    redirect_uri: ENTRA.redirectUri,
    response_mode: "query",
    scope: "openid profile",
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  return redirect(res, `${ENTRA_AUTHORITY()}/oauth2/v2.0/authorize?${q}`);
}

// Ritorno da Microsoft: controlla state, scambia il codice, verifica il token, apre la sessione
async function entraCallback(url, res) {
  if (!ENTRA_ENABLED) throw httpError(404, "Non trovato");
  const fail = (reason, detail = reason) => {
    audit("-", "entra-login-failed", detail);
    return redirect(res, `${APP_BASE}?auth=${reason}`);
  };

  const state = url.searchParams.get("state") || "";
  const code = url.searchParams.get("code") || "";
  const pending = entraLogins.get(state);
  entraLogins.delete(state); // monouso
  if (url.searchParams.get("error")) return fail("failed", url.searchParams.get("error"));
  if (!pending || pending.expiresAt < Date.now()) return fail("expired");
  if (!code || code.length > 4000) return fail("failed", "codice mancante");

  try {
    const idToken = await exchangeEntraCode(code, pending.verifier);
    const claims = await verifyIdToken(idToken, pending.nonce);

    // Come per l'accesso con chiave: ricarica config/access.json a ogni login
    refreshUsers();
    const user = USERS.find(u => u.entraOid && u.entraOid.toLowerCase() === claims.oid.toLowerCase());
    if (!user) {
      audit("-", "entra-login-denied", claims.oid);
      return deniedPage(res, claims.oid);
    }

    const token = openSession(user);
    audit(user.name, "login", `${user.role} (entra)`);
    return postLoginPage(res, token);
  } catch (err) {
    console.error("Accesso Entra ID fallito:", err.message);
    return fail("failed", err.message);
  }
}

// Risposta con cookie e redirect lato pagina: dopo un redirect cross-site il cookie SameSite=Strict
// non verrebbe inviato alla home, quindi la navigazione parte dalla nostra stessa origine
function postLoginPage(res, token) {
  res.writeHead(200, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Set-Cookie": cookie(token, SESSION_TTL_MS / 1000),
    ...SECURITY_HEADERS,
  });
  res.end(
    '<!DOCTYPE html><html lang="it"><head><meta charset="UTF-8"><title>Accesso</title>' +
    `<meta http-equiv="refresh" content="0; url=${APP_BASE}"></head><body><p><a href="${APP_BASE}">Continua</a></p></body></html>`
  );
}

// Accesso Microsoft riuscito ma account non abilitato: mostra l'Object ID da comunicare all'amministratore.
// Nessuna sessione viene aperta.
function deniedPage(res, oid) {
  res.writeHead(403, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    ...SECURITY_HEADERS,
  });
  res.end(
    '<!DOCTYPE html><html lang="it"><head><meta charset="UTF-8"><title>Accesso non abilitato</title>' +
    '<link rel="stylesheet" href="' + APP_BASE + 'style.css"></head><body>' +
    '<main><section class="card narrow">' +
    '<h1>Accesso non abilitato</h1>' +
    '<p>Hai effettuato l\'accesso con Microsoft, ma il tuo account non è ancora abilitato a questo keyring.</p>' +
    '<p>Comunica questo Object ID all\'amministratore, per ottenere l\'accesso:</p>' +
    '<pre>' + escapeHtml(oid) + '</pre>' +
    '<p><a href="' + APP_BASE + '">Torna alla pagina di accesso</a></p>' +
    '</section></main></body></html>'
  );
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

/* ---------- sessioni ---------- */
function newToken() {
  return crypto.randomBytes(32).toString("base64url");
}

function openSession(user) {
  const token = newToken();
  sessions.set(token, {
    user: user.name,
    role: user.role,
    level: user.level,
    admin: user.admin === true,
    scope: user.scope,
    scopeSource: user.scopeSource,
    expiresAt: Date.now() + SESSION_TTL_MS,
  });
  return token;
}

// Ruolo, livello e perimetro vengono riletti dalla configurazione corrente a ogni richiesta
function getSession(req) {
  const m = /(?:^|;\s*)kr_session=([A-Za-z0-9_-]+)/.exec(req.headers.cookie || "");
  if (!m) return null;
  const s = sessions.get(m[1]);
  if (!s) return null;
  if (s.expiresAt < Date.now()) {
    sessions.delete(m[1]);
    return null;
  }
  const u = USERS.find(x => x.name === s.user);
  if (!u) {
    sessions.delete(m[1]);
    return null;
  }
  s.role = u.role;
  s.level = u.level;
  s.admin = u.admin === true;
  s.scope = u.scope;
  s.scopeSource = u.scopeSource;
  s.expiresAt = Date.now() + SESSION_TTL_MS; // scadenza scorrevole
  return { token: m[1], ...s };
}

function cookie(value, maxAgeSec) {
  return `kr_session=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAgeSec}${COOKIE_SECURE ? "; Secure" : ""}`;
}

function pruneChallenges() {
  const now = Date.now();
  for (const [nonce, exp] of challenges) if (exp < now) challenges.delete(nonce);
}

/* ---------- archivio cifrato ---------- */
function loadData() {
  if (!fs.existsSync(DATA_FILE)) return { entries: [] };
  const env = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", MASTER_KEY, Buffer.from(env.iv, "base64"));
    decipher.setAuthTag(Buffer.from(env.tag, "base64"));
    const pt = Buffer.concat([decipher.update(Buffer.from(env.ct, "base64")), decipher.final()]);
    return JSON.parse(pt.toString("utf8"));
  } catch {
    throw new Error(
      "Impossibile decifrare keyring.enc: KEYRING_KEY non corrisponde ai dati o il file è corrotto"
    );
  }
}

function saveData(data) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", MASTER_KEY, iv);
  const ct = Buffer.concat([cipher.update(JSON.stringify(data), "utf8"), cipher.final()]);
  const env = JSON.stringify({
    v: 1,
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    ct: ct.toString("base64"),
  });
  const tmp = DATA_FILE + ".tmp";
  fs.writeFileSync(tmp, env, { mode: 0o600 });
  fs.renameSync(tmp, DATA_FILE);
}

function audit(user, action, detail = "") {
  fs.appendFileSync(AUDIT_FILE, `${new Date().toISOString()}\t${user}\t${action}\t${detail}\n`, { mode: 0o600 });
}

/* ---------- utilità HTTP ---------- */
function httpError(status, message) {
  const e = new Error(message);
  e.status = status;
  return e;
}

function json(res, status, body, extra = {}) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...SECURITY_HEADERS,
    ...extra,
  });
  res.end(JSON.stringify(body));
}

function readBody(req, limit = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", c => {
      size += c.length;
      if (size > limit) {
        reject(httpError(413, "Richiesta troppo grande"));
        req.destroy();
      } else {
        chunks.push(c);
      }
    });
    req.on("end", () => {
      try {
        resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {});
      } catch {
        reject(httpError(400, "JSON non valido"));
      }
    });
    req.on("error", reject);
  });
}

function field(body, key, max, required = false) {
  const v = body[key] ?? "";
  if (typeof v !== "string" || v.length > max) throw httpError(400, `Campo non valido: ${key}`);
  if (required && !v.trim()) throw httpError(400, `Campo obbligatorio: ${key}`);
  return v;
}

// Blocca un nome fuori dal perimetro dell'utente
function assertName(session, name) {
  if (!session.scope.test(name)) {
    audit(session.user, "scope-denied", name);
    throw httpError(403, "Nome fuori dal perimetro di accesso");
  }
}

const MAX_DEPTH = 8;

// Nome di voce o percorso di cartella: segmenti separati da "/".
// Ogni segmento non vuoto, senza spazi attorno, senza "." o "..".
function validateEntryName(name) {
  const trimmed = String(name).trim();
  if (!trimmed || trimmed.length > 200) throw httpError(400, "Nome obbligatorio (massimo 200 caratteri)");
  if (/[\x00-\x1f\x7f]/.test(trimmed)) throw httpError(400, "Nome con caratteri non ammessi");
  const parts = trimmed.split("/");
  if (parts.length > MAX_DEPTH) throw httpError(400, `Profondità massima: ${MAX_DEPTH} livelli`);
  for (const part of parts) {
    if (!part || part.trim() !== part || part === "." || part === "..") {
      throw httpError(400, "Percorso non valido: segmenti vuoti, spazi attorno a / o . e ..");
    }
  }
  return trimmed;
}

function normalizeFolder(p) {
  if (typeof p !== "string") throw httpError(400, "Percorso cartella non valido");
  return validateEntryName(p.trim().replace(/\/+$/, ""));
}

function parseLevel(v) {
  const n = Number(v);
  if (!Number.isInteger(n) || n < 1 || n > 5) throw httpError(400, "Livello non valido (1-5)");
  return n;
}

function cleanEntry(body) {
  return {
    name: validateEntryName(field(body, "name", 200, true)),
    username: field(body, "username", 200),
    secret: field(body, "secret", 4000),
    notes: field(body, "notes", 4000),
    level: parseLevel(body.level ?? 1),
  };
}

/* ---------- livelli di sicurezza ---------- */
// Le voci senza livello (create prima di questa versione) valgono come livello 5
const levelOf = e => (Number.isInteger(e.level) ? e.level : 5);
const canSee = (session, e) => levelOf(e) <= session.level;

// Un utente può creare o modificare solo voci a un livello uguale o inferiore al proprio
function assertLevel(session, level) {
  if (level > session.level) {
    audit(session.user, "level-denied", String(level));
    throw httpError(403, "Livello superiore al tuo");
  }
}

/* ---------- style.scss: ricompilato in automatico quando il file cambia ---------- */
const SCSS_FILE = path.join(PUBLIC_DIR, "style.scss");
const CSS_FILE = path.join(PUBLIC_DIR, "style.css");
let sass = null;
try {
  sass = require("sass");
} catch {
  console.warn("Pacchetto 'sass' non installato (npm install): uso style.css così com'è.");
}
let styleMtime = -1;

function ensureStyle() {
  if (!sass || !fs.existsSync(SCSS_FILE)) return;
  const mtime = fs.statSync(SCSS_FILE).mtimeMs;
  if (mtime === styleMtime) return;
  styleMtime = mtime; // anche in caso di errore: non si ricompila finché il file non cambia di nuovo
  try {
    fs.writeFileSync(CSS_FILE, sass.compile(SCSS_FILE, { style: "expanded" }).css);
    console.log("style.css ricompilato da style.scss");
  } catch (err) {
    console.error("Errore in style.scss, resta l'ultimo style.css valido:", err.message);
  }
}

function serveStatic(p, res) {
  const entry = STATIC[p];
  if (!entry) {
    res.writeHead(404, SECURITY_HEADERS);
    return res.end("Not found");
  }
  const extra = {};
  if (p === "/style.css") {
    ensureStyle();
    extra["Cache-Control"] = "no-cache"; // il browser ricarica il CSS a ogni modifica
  }
  const body = fs.readFileSync(path.join(PUBLIC_DIR, entry[0]));
  res.writeHead(200, { "Content-Type": entry[1], ...extra, ...SECURITY_HEADERS });
  res.end(body);
}

/* ---------- amministrazione di config/access.json ---------- */
const sha256 = text => crypto.createHash("sha256").update(text).digest("hex");

// Vista di un utente per la pagina admin
function adminView(u) {
  return {
    name: u.name,
    role: u.role,
    level: u.level ?? 1,
    publicKey: u.publicKey || "",
    entraOid: u.entraOid || "",
    entries: u.entries ?? ".*",
    admin: u.admin === true,
  };
}

// Applica i campi modificabili dalla pagina admin; restituisce un nuovo oggetto utente.
// old è {} per una creazione. Il nome viene validato da parseUsers insieme al resto.
function applyAdminEdit(old, body) {
  const str = (key, max) => {
    const v = body[key];
    if (typeof v !== "string" || v.length > max) throw httpError(400, `Campo non valido: ${key}`);
    return v.trim();
  };
  if (typeof body.name !== "string" || body.name.length > 64) throw httpError(400, "Nome non valido");
  const role = body.role;
  if (!["read", "write"].includes(role)) throw httpError(400, "Ruolo non valido (read o write)");
  const level = Number(body.level);
  if (!Number.isInteger(level) || level < 1 || level > 5) throw httpError(400, "Livello non valido (1-5)");
  if (typeof body.admin !== "boolean") throw httpError(400, "Campo non valido: admin");

  const next = { ...old, name: body.name, role, level };
  const publicKey = str("publicKey", 8000);
  if (publicKey) next.publicKey = publicKey; else delete next.publicKey; // vuota = solo accesso Microsoft
  const entraOid = str("entraOid", 64);
  const entries = str("entries", 200);
  if (entraOid) next.entraOid = entraOid; else delete next.entraOid;
  if (entries) next.entries = entries; else delete next.entries; // vuoto = tutte le voci
  if (body.admin) next.admin = true; else delete next.admin;
  return next;
}

// Scrittura atomica: file temporaneo e rename, con gli stessi permessi del file originale
function writeAccessFile(text) {
  const mode = fs.statSync(ACCESS_FILE).mode & 0o777;
  const tmp = ACCESS_FILE + ".tmp";
  fs.writeFileSync(tmp, text, { mode });
  fs.renameSync(tmp, ACCESS_FILE);
}

function readAccessState() {
  const raw = fs.readFileSync(ACCESS_FILE, "utf8");
  return { raw, cfg: JSON.parse(raw) };
}

// Controllo di versione: il file non deve essere cambiato dalla lettura della lista
function assertVersion(version, raw) {
  if (typeof version !== "string" || version !== sha256(raw)) {
    throw httpError(409, "Il file è cambiato nel frattempo: ricarica la lista e riprova");
  }
}

// Stesse regole dell'avvio, applicate a una copia, più la regola dell'ultimo amministratore
function validateUsers(candidate) {
  try {
    parseUsers(JSON.parse(JSON.stringify(candidate)));
  } catch (err) {
    throw httpError(400, err.message);
  }
  if (!candidate.some(u => u.admin === true)) {
    throw httpError(400, "Deve restare almeno un amministratore");
  }
}

// Scrive config/access.json, ricarica la configurazione e restituisce la nuova versione
function saveAccess(cfg, users) {
  const text = JSON.stringify({ ...cfg, users }, null, 2) + "\n";
  writeAccessFile(text);
  refreshUsers();
  return sha256(text);
}

function changedFields(a, b) {
  return Object.keys({ ...a, ...b }).filter(k => JSON.stringify(a[k]) !== JSON.stringify(b[k]));
}

function nameFromPath(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    throw httpError(400, "Nome non valido");
  }
}

function requireAdmin(session) {
  if (!session.admin) {
    audit(session.user, "admin-denied");
    throw httpError(403, "Solo per amministratori");
  }
}

/* ---------- router ---------- */
async function handle(req, res) {
  const url = new URL(req.url, "http://localhost");
  const p = url.pathname;
  const m = req.method;

  // Accesso con Microsoft Entra ID (rotte di navigazione, fuori dalle API)
  if (m === "GET" && p === "/auth/entra/login") return entraStart(res);
  if (m === "GET" && p === "/auth/entra/callback") return entraCallback(url, res);

  if (m === "GET" && !p.startsWith("/api/")) return serveStatic(p, res);

  // Metodi di accesso disponibili (pubblico, senza sessione)
  if (m === "GET" && p === "/api/auth/config") {
    return json(res, 200, { entra: ENTRA_ENABLED });
  }

  // 1. Nuova sfida
  if (m === "GET" && p === "/api/challenge") {
    pruneChallenges();
    if (challenges.size >= MAX_CHALLENGES) throw httpError(503, "Troppe richieste, riprova tra poco");
    const nonce = crypto.randomBytes(32).toString("hex");
    challenges.set(nonce, Date.now() + CHALLENGE_TTL_MS);
    return json(res, 200, {
      nonce,
      namespace: NAMESPACE,
      expiresInSeconds: CHALLENGE_TTL_MS / 1000,
    });
  }

  // 2. Login con firma
  if (m === "POST" && p === "/api/login") {
    const body = await readBody(req);
    const nonce = typeof body.nonce === "string" ? body.nonce : "";
    const signature = typeof body.signature === "string" ? body.signature : "";

    const exp = challenges.get(nonce);
    challenges.delete(nonce); // monouso: viene consumata a ogni tentativo

    if (
      !exp ||
      exp < Date.now() ||
      !/^[0-9a-f]{64}$/.test(nonce) ||
      signature.length > 8000 ||
      !signature.includes("-----BEGIN SSH SIGNATURE-----")
    ) {
      throw httpError(401, "Verifica fallita o sfida scaduta");
    }

    // Ricarica config/access.json: modifiche a utenti e livelli valgono da questo login
    refreshUsers();

    const principal = await verifySignature(nonce, signature);
    if (!principal) {
      audit("-", "login-failed");
      throw httpError(401, "Verifica fallita o sfida scaduta");
    }

    const user = USERS.find(u => u.principal === principal);
    const token = openSession(user);
    audit(user.name, "login", user.role);
    return json(res, 200, { user: user.name, role: user.role, level: user.level }, {
      "Set-Cookie": cookie(token, SESSION_TTL_MS / 1000),
    });
  }

  // 3. Logout
  if (m === "POST" && p === "/api/logout") {
    const s = getSession(req);
    if (s) {
      sessions.delete(s.token);
      audit(s.user, "logout");
    }
    return json(res, 200, { ok: true }, { "Set-Cookie": cookie("", 0) });
  }

  // Da qui in poi: serve una sessione valida
  const session = getSession(req);
  if (!session) throw httpError(401, "Non autenticato");

  // Protezione CSRF di base: le scritture accettano solo JSON
  if (["POST", "PUT"].includes(m) && !(req.headers["content-type"] || "").startsWith("application/json")) {
    throw httpError(415, "Content-Type non valido");
  }

  if (m === "GET" && p === "/api/me") {
    return json(res, 200, { user: session.user, role: session.role, level: session.level, admin: session.admin, scope: session.scopeSource });
  }

  // Amministrazione: CRUD degli utenti in config/access.json
  if (m === "GET" && p === "/api/admin/users") {
    requireAdmin(session);
    const { raw, cfg } = readAccessState();
    return json(res, 200, { version: sha256(raw), users: (cfg.users || []).map(adminView) });
  }

  // Create. Nessun await tra la lettura del file e la scrittura: il controllo di versione è affidabile
  if (m === "POST" && p === "/api/admin/users") {
    requireAdmin(session);
    const body = await readBody(req, 16 * 1024);
    const { raw, cfg } = readAccessState();
    assertVersion(body.version, raw);
    const users = cfg.users || [];
    const next = applyAdminEdit({}, body);
    const candidate = [...users, next];
    validateUsers(candidate);
    const version = saveAccess(cfg, candidate);
    audit(session.user, "access-create", next.name);
    return json(res, 201, { version, user: adminView(next) });
  }

  const um = /^\/api\/admin\/users\/([^/]+)$/.exec(p);

  // Update: anche il nome può cambiare; le sessioni aperte seguono il nuovo nome
  if (um && m === "PUT") {
    requireAdmin(session);
    const oldName = nameFromPath(um[1]);
    const body = await readBody(req, 16 * 1024);
    const { raw, cfg } = readAccessState();
    assertVersion(body.version, raw);
    const users = cfg.users || [];
    const idx = users.findIndex(u => u.name === oldName);
    if (idx < 0) throw httpError(404, "Utente non trovato");
    const next = applyAdminEdit(users[idx], body);
    const candidate = users.map((u, i) => (i === idx ? next : u));
    validateUsers(candidate);
    const version = saveAccess(cfg, candidate);
    if (next.name !== oldName) {
      for (const s of sessions.values()) if (s.user === oldName) s.user = next.name;
    }
    const changed = changedFields(users[idx], next).join(", ") || "nessuna modifica";
    const label = next.name !== oldName ? `${oldName} -> ${next.name}` : oldName;
    audit(session.user, "access-edit", `${label}: ${changed}`);
    return json(res, 200, { version, user: adminView(next) });
  }

  // Delete: non si elimina il proprio account; le sessioni dell'utente eliminato si chiudono
  if (um && m === "DELETE") {
    requireAdmin(session);
    const name = nameFromPath(um[1]);
    const { raw, cfg } = readAccessState();
    assertVersion(url.searchParams.get("version"), raw);
    if (name === session.user) throw httpError(400, "Non puoi eliminare il tuo stesso account");
    const users = cfg.users || [];
    const target = users.find(u => u.name === name);
    if (!target) throw httpError(404, "Utente non trovato");
    const candidate = users.filter(u => u !== target);
    validateUsers(candidate);
    const version = saveAccess(cfg, candidate);
    for (const [token, s] of sessions) if (s.user === name) sessions.delete(token);
    audit(session.user, "access-delete", name);
    return json(res, 200, { version });
  }

  // Le voci sopra il livello dell'utente non vengono restituite affatto
  if (m === "GET" && p === "/api/entries") {
    const entries = loadData().entries
      .filter(e => session.scope.test(e.name) && canSee(session, e))
      .map(e => ({ ...e, level: levelOf(e) }));
    return json(res, 200, { entries });
  }

  const requireWrite = () => {
    if (session.role !== "write") throw httpError(403, "Permesso di sola lettura");
  };

  if (m === "POST" && p === "/api/entries") {
    requireWrite();
    const body = cleanEntry(await readBody(req));
    assertName(session, body.name);
    assertLevel(session, body.level);
    const entry = {
      id: crypto.randomUUID(),
      ...body,
      updatedAt: new Date().toISOString(),
      updatedBy: session.user,
    };
    const data = loadData();
    data.entries.push(entry);
    saveData(data);
    audit(session.user, "create", entry.id);
    return json(res, 201, { entry });
  }

  if (m === "POST" && p === "/api/folders/rename") {
    requireWrite();
    const body = await readBody(req);
    const from = normalizeFolder(body.from);
    const to = normalizeFolder(body.to);
    if (to === from || to.startsWith(from + "/")) throw httpError(400, "Destinazione non valida");
    const data = loadData();
    const moves = data.entries.filter(e => e.name.startsWith(from + "/") && session.scope.test(e.name) && canSee(session, e));
    if (!moves.length) throw httpError(404, "Cartella non trovata");
    // Tutto o niente: ogni nuovo nome deve essere valido e restare nel perimetro
    const newNames = new Map();
    for (const e of moves) {
      const name = validateEntryName(to + e.name.slice(from.length));
      assertName(session, name);
      newNames.set(e.id, name);
    }
    const now = new Date().toISOString();
    data.entries = data.entries.map(e => newNames.has(e.id)
      ? { ...e, name: newNames.get(e.id), updatedAt: now, updatedBy: session.user }
      : e);
    saveData(data);
    audit(session.user, "folder-rename", `${from} -> ${to} (${moves.length})`);
    return json(res, 200, { moved: moves.length });
  }

  if (m === "POST" && p === "/api/folders/delete") {
    requireWrite();
    const folder = normalizeFolder((await readBody(req)).path);
    const data = loadData();
    const before = data.entries.length;
    data.entries = data.entries.filter(e => !(e.name.startsWith(folder + "/") && session.scope.test(e.name) && canSee(session, e)));
    const removed = before - data.entries.length;
    if (!removed) throw httpError(404, "Cartella non trovata");
    saveData(data);
    audit(session.user, "folder-delete", `${folder} (${removed})`);
    return json(res, 200, { removed });
  }

  const idm = /^\/api\/entries\/([0-9a-f-]{36})$/.exec(p);

  if (idm && m === "PUT") {
    requireWrite();
    const body = cleanEntry(await readBody(req));
    const data = loadData();
    const i = data.entries.findIndex(e => e.id === idm[1]);
    if (i < 0 || !session.scope.test(data.entries[i].name) || !canSee(session, data.entries[i])) {
      throw httpError(404, "Voce non trovata");
    }
    assertName(session, body.name);
    assertLevel(session, body.level);
    data.entries[i] = {
      ...data.entries[i],
      ...body,
      updatedAt: new Date().toISOString(),
      updatedBy: session.user,
    };
    saveData(data);
    audit(session.user, "update", idm[1]);
    return json(res, 200, { entry: data.entries[i] });
  }

  if (idm && m === "DELETE") {
    requireWrite();
    const data = loadData();
    const target = data.entries.find(e => e.id === idm[1]);
    if (!target || !session.scope.test(target.name) || !canSee(session, target)) {
      throw httpError(404, "Voce non trovata");
    }
    data.entries = data.entries.filter(e => e.id !== idm[1]);
    saveData(data);
    audit(session.user, "delete", idm[1]);
    return json(res, 200, { ok: true });
  }

  throw httpError(404, "Non trovato");
}

const server = http.createServer(async (req, res) => {
  try {
    await handle(req, res);
  } catch (err) {
    const status = err.status || 500;
    if (status === 500) console.error(err);
    if (!res.headersSent) {
      json(res, status, { error: status === 500 ? "Errore interno" : err.message });
    }
  }
});

fs.mkdirSync(DATA_DIR, { recursive: true });
ensureStyle();

server.listen(PORT, HOST, () => {
  console.log(`Keyring in ascolto su http://${HOST}:${PORT}`);
  console.log(`Utenti configurati: ${USERS.length}`);
});
