var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));

// ../../beacon-probe/src/server.ts
var import_node_http2 = __toESM(require("node:http"));
var import_node_https2 = __toESM(require("node:https"));
var import_node_crypto = __toESM(require("node:crypto"));

// src/server/checks.ts
var import_node_http = __toESM(require("node:http"));
var import_node_https = __toESM(require("node:https"));
var import_node_net = __toESM(require("node:net"));
var import_node_tls = __toESM(require("node:tls"));
var import_node_dgram = __toESM(require("node:dgram"));
var import_node_child_process = require("node:child_process");
var import_node_dns = __toESM(require("node:dns"));
var import_promises = require("node:dns/promises");
var import_node_url = require("node:url");

// src/shared/logic.ts
function statusMatches(code, spec) {
  const raw = (spec ?? "").trim();
  const parts = (raw || "200-299").split(",").map((p) => p.trim()).filter(Boolean);
  return parts.some((part) => {
    const range = part.match(/^(\d{3})\s*-\s*(\d{3})$/);
    if (range) return code >= Number(range[1]) && code <= Number(range[2]);
    if (/^\d{3}$/.test(part)) return code === Number(part);
    return false;
  });
}
function keywordOk(body, keyword, mode) {
  const word = (keyword ?? "").trim();
  if (!word) return { ok: true };
  const found = body.toLowerCase().includes(word.toLowerCase());
  if ((mode ?? "present") === "absent") {
    return found ? { ok: false, error: `Keyword "${word}" was present` } : { ok: true };
  }
  return found ? { ok: true } : { ok: false, error: `Keyword "${word}" was absent` };
}
function interpretPing(stdout, stderr, code) {
  const text = `${stdout}
${stderr}`;
  if (/operation not permitted|permission denied|socket: operation not permitted|cap_net_raw/i.test(text)) {
    return { kind: "unavailable", error: "ICMP not permitted on this server" };
  }
  if (code === 127 || /not found|no such file/i.test(text)) {
    return { kind: "unavailable", error: "ping command is not available" };
  }
  const time = text.match(/time[=<]\s*([\d.]+)\s*ms/i);
  const loss = text.match(/([\d.]+)%\s*packet loss/i);
  if (loss && Number(loss[1]) < 100 && time) {
    return { kind: "up", ms: Math.max(0, Math.round(Number(time[1]))) };
  }
  if (code === 0 && time) return { kind: "up", ms: Math.max(0, Math.round(Number(time[1]))) };
  if (loss && Number(loss[1]) >= 100) return { kind: "down", error: "Ping timed out (100% packet loss)" };
  const line = text.split("\n").map((l) => l.trim()).filter(Boolean)[0];
  return { kind: "down", error: line || "Ping failed" };
}
function registrableDomain(host) {
  const h = host.trim().toLowerCase().replace(/\.$/, "");
  if (!h || h === "localhost" || isIp(h)) return null;
  const parts = h.split(".").filter(Boolean);
  if (parts.length < 2) return null;
  const multi = /* @__PURE__ */ new Set([
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.nz",
    "com.br",
    "com.mx",
    "co.jp",
    "co.za",
    "com.sg"
  ]);
  const last2 = parts.slice(-2).join(".");
  if (multi.has(last2) && parts.length >= 3) return parts.slice(-3).join(".");
  return last2;
}
function isIp(host) {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
  if (host.includes(":")) return true;
  return false;
}
function parseRdapExpiry(data) {
  const root = asRecord(data);
  let expiresAt = null;
  const events = Array.isArray(root?.events) ? root.events : [];
  for (const ev of events) {
    const rec = asRecord(ev);
    const action = String(rec?.eventAction ?? "").toLowerCase();
    if (action === "expiration" && rec?.eventDate) {
      const d = new Date(String(rec.eventDate));
      if (!Number.isNaN(d.getTime())) expiresAt = d.toISOString();
    }
  }
  let registrar = null;
  const entities = Array.isArray(root?.entities) ? root.entities : [];
  for (const ent of entities) {
    const rec = asRecord(ent);
    const roles = Array.isArray(rec?.roles) ? rec.roles.map((r) => String(r)) : [];
    if (!roles.includes("registrar")) continue;
    const name = vcardFn(rec?.vcardArray);
    if (name) registrar = name;
  }
  return { expiresAt, registrar };
}
function parseWhoisExpiry(text) {
  let expiresAt = null;
  let registrarWhois = null;
  let registrar = null;
  const lines = text.split(/\r?\n/);
  const expiryRe = /^(?:registry expiry date|registrar registration expiration date|expiry date|expiration date|expiration time|paid-till|expire|expires on|renewal date)\s*:\s*(.+)$/i;
  for (const line of lines) {
    const trimmed = line.trim();
    const exp = trimmed.match(expiryRe);
    if (exp && !expiresAt) {
      const parsed = parseLooseDate(exp[1].trim());
      if (parsed) expiresAt = parsed;
    }
    const ref = trimmed.match(/^(?:registrar whois server|whois|refer)\s*:\s*(\S+)/i);
    if (ref && !registrarWhois) registrarWhois = ref[1].trim();
    const reg = trimmed.match(/^registrar\s*:\s*(.+)$/i);
    if (reg && !registrar) registrar = reg[1].trim();
  }
  return { expiresAt, registrarWhois, registrar };
}
function parseLooseDate(raw) {
  const cleaned = raw.replace(/\s*\(.*\)\s*$/, "").trim();
  const compact = cleaned.match(/^(\d{4})(\d{2})(\d{2})$/);
  const iso = compact ? `${compact[1]}-${compact[2]}-${compact[3]}T00:00:00Z` : cleaned;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return null;
  return d.toISOString();
}
function asRecord(v) {
  if (v && typeof v === "object" && !Array.isArray(v)) return v;
  return null;
}
function vcardFn(vcardArray) {
  if (!Array.isArray(vcardArray) || vcardArray.length < 2) return null;
  const body = vcardArray[1];
  if (!Array.isArray(body)) return null;
  for (const entry of body) {
    if (Array.isArray(entry) && String(entry[0]).toLowerCase() === "fn" && entry.length >= 4) {
      const value = entry[3];
      if (typeof value === "string" && value.trim()) return value.trim();
    }
  }
  return null;
}

// src/server/checks.ts
var SAFE_HEADERS = [
  "server",
  "content-type",
  "content-length",
  "cf-ray",
  "cf-cache-status",
  "location",
  "via",
  "x-cache",
  "x-served-by",
  "x-powered-by",
  "age",
  "date",
  "retry-after",
  "x-request-id",
  "x-amz-cf-id",
  "x-amz-cf-pop",
  "cache-control",
  "x-vercel-id",
  "x-nf-request-id",
  "x-github-request-id",
  "strict-transport-security",
  "cf-mitigated",
  "x-sucuri-id",
  "x-iinfo",
  "x-amzn-waf-action",
  "x-datadome",
  "x-cdn",
  "ratelimit-limit",
  "ratelimit-remaining",
  "ratelimit-reset",
  "x-ratelimit-limit",
  "x-ratelimit-remaining",
  "x-ratelimit-reset"
];
var SECRET_KEYS = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api[-_]?key|token|access[-_]?token|secret|password|passwd|pwd|auth|key|signature|sig)$/i;
function safeHeaders(headers) {
  const out = {};
  if (!headers) return out;
  for (const name of SAFE_HEADERS) {
    const value = headers[name];
    if (value == null) continue;
    out[name] = (Array.isArray(value) ? value.join(", ") : String(value)).slice(0, 300);
  }
  return out;
}
function redactUrl(raw) {
  if (!raw) return null;
  try {
    const u = new import_node_url.URL(raw);
    if (u.username || u.password) {
      u.username = u.username ? "REDACTED" : "";
      u.password = "";
    }
    for (const key of [...u.searchParams.keys()]) {
      if (SECRET_KEYS.test(key) || /token|secret|password|apikey|api_key/i.test(key)) u.searchParams.set(key, "REDACTED");
    }
    return u.toString();
  } catch {
    return String(raw).slice(0, 500);
  }
}
function sanitizeSnippet(text, max = 500) {
  if (!text) return null;
  const clean = text.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "").replace(/\s+/g, " ").trim();
  if (!clean) return null;
  return clean.length > max ? `${clean.slice(0, max)}\u2026` : clean;
}
var TLS_CODE = /CERT|TLS|SSL|SELF_SIGNED|UNABLE_TO_(GET|VERIFY)|DEPTH_ZERO|HOSTNAME|ALTNAME/i;
function describeError(err) {
  const e = err;
  let code = e && typeof e.code === "string" ? e.code : null;
  const message = errorMessage(err);
  if (!code) code = errorCodeFromMessage(message);
  let cause = null;
  if (e && e.cause != null) {
    const c = e.cause;
    cause = typeof c === "object" ? [typeof c.code === "string" ? c.code : "", typeof c.message === "string" ? c.message : ""].filter(Boolean).join(": ") : String(c);
    if (!code && typeof c === "object" && typeof c.code === "string") code = c.code;
  } else if (e && Array.isArray(e.errors) && e.errors.length) {
    cause = e.errors.map((x) => errorMessage(x)).join("; ").slice(0, 500);
    const first = e.errors.find((x) => x && typeof x.code === "string");
    if (!code && first) code = first.code;
  }
  return { errorCode: code, errorMessage: message, errorCause: cause || null };
}
function errorCodeFromMessage(message) {
  if (!message) return null;
  const m = message.match(/\b(E[A-Z]{3,}|ERR_[A-Z_]+|CERT_[A-Z_]+|UNABLE_TO_[A-Z_]+|DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN)\b/);
  if (m) return m[1];
  if (/timeout|timed out/i.test(message)) return "ETIMEDOUT";
  return null;
}
function isTlsError(code, message) {
  return TLS_CODE.test(code || "") || /certificate|self[- ]signed|tls|ssl/i.test(message || "");
}
var METHODS = /* @__PURE__ */ new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);
async function runProbe(opts) {
  const timeout = Math.min(12e4, Math.max(500, opts.timeoutMs || 1e4));
  switch (opts.type) {
    case "http":
      return httpProbe(opts.target, timeout, opts.config);
    case "ping":
      return pingProbe(opts.target, timeout, opts.config);
    case "tcp":
      return tcpProbe(opts.target, numberOr(opts.config.port, 0), timeout);
    case "udp":
      return udpProbe(opts.target, numberOr(opts.config.port, 0), timeout);
    case "dns":
      return dnsProbe(opts.target, timeout, opts.config);
    case "ssl":
      return sslMonitorProbe(opts.target, numberOr(opts.config.port, 443), timeout);
    case "domain":
      return domainMonitorProbe(opts.target);
    case "heartbeat":
      return { ok: true, skipped: true, responseMs: null, statusCode: null, error: null, snippet: null, note: null };
    default:
      return fail(`Unknown monitor type ${opts.type}`);
  }
}
async function httpProbe(target, timeoutMs, config) {
  let url;
  try {
    url = new import_node_url.URL(target);
  } catch {
    return fail("Invalid URL");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return fail("Only http and https URLs are supported");
  const method = (config.method || "GET").toUpperCase();
  if (!METHODS.has(method)) return fail(`Unsupported method ${method}`);
  const headers = { ...config.headers || {} };
  if (config.authType === "basic" && config.authUser) {
    headers.Authorization = `Basic ${Buffer.from(`${config.authUser}:${config.authPass || ""}`).toString("base64")}`;
  } else if (config.authType === "bearer" && config.authToken) {
    headers.Authorization = `Bearer ${config.authToken}`;
  }
  const started2 = Date.now();
  const trace = { finalUrl: url.toString(), redirectCount: 0, remoteAddress: null, certSubject: null };
  const base = {
    type: "http",
    url: redactUrl(url.toString()) || void 0,
    method,
    timeoutMs,
    expectedStatus: config.expectedStatus || "200-299"
  };
  if (config.keyword) {
    base.keyword = config.keyword.slice(0, 200);
    base.keywordMode = config.keywordMode || "present";
  }
  const retry = {};
  try {
    const res = await requestWithRetry(url, {
      method,
      headers,
      body: config.body,
      timeoutMs,
      followRedirects: config.followRedirects !== false,
      acceptSelfSigned: config.acceptSelfSigned === true
    }, trace, retry);
    const ms = Date.now() - started2;
    const code = res.statusCode;
    let error = null;
    let keyword = null;
    let ok = statusMatches(code, config.expectedStatus);
    if (!ok) error = `Status ${code} is outside ${config.expectedStatus || "200-299"}`;
    if (config.keyword) {
      const checked = keywordOk(res.bodyText, config.keyword, config.keywordMode);
      keyword = checked.ok ? "match" : "miss";
      if (ok && !checked.ok) {
        ok = false;
        error = checked.error || "Keyword check failed";
      }
    }
    const details = {
      ...base,
      statusCode: code,
      statusText: res.statusText || null,
      resolvedIp: trace.remoteAddress,
      finalUrl: redactUrl(trace.finalUrl),
      redirectCount: trace.redirectCount,
      durationMs: ms,
      ...retryDetails(retry)
    };
    if (!ok) {
      details.errorMessage = error;
      details.errorCode = keyword === "miss" ? "KEYWORD_MISMATCH" : `HTTP_${code}`;
      details.responseHeaders = safeHeaders(res.headers);
      details.bodySnippet = sanitizeSnippet(res.bodyText, 500);
      const block = keyword === "miss" ? null : classifyProviderBlock(code, res.headers, res.bodyText);
      if (block) {
        details.blockReason = "Rate limiting or WAF blocked this checker (" + block.reason + ")";
        if (block.strong) details.blockedByProvider = true;
        else details.blockCandidate = true;
      }
    }
    return {
      ok,
      responseMs: ms,
      statusCode: code,
      error,
      details,
      snippet: res.bodyText ? res.bodyText.slice(0, 400) : null,
      note: null,
      sslExpiresAt: res.sslExpiresAt,
      sslIssuer: res.sslIssuer,
      sslError: res.sslError,
      timing: { ...res.timing, total: ms },
      headers: res.headerMap,
      keyword
    };
  } catch (err) {
    const ms = Date.now() - started2;
    const described = describeError(err);
    const details = {
      ...base,
      ...described,
      resolvedIp: trace.remoteAddress,
      finalUrl: redactUrl(trace.finalUrl),
      redirectCount: trace.redirectCount,
      durationMs: ms,
      ...retryDetails(retry)
    };
    if (isTlsError(described.errorCode, described.errorMessage)) {
      details.tlsError = described.errorMessage;
      details.certSubject = trace.certSubject;
    }
    return {
      ok: false,
      responseMs: ms,
      statusCode: null,
      error: described.errorMessage,
      snippet: null,
      note: null,
      details
    };
  }
}
function hdr(headers, name) {
  if (!headers) return "";
  const v = headers[name];
  return v == null ? "" : Array.isArray(v) ? v.join(", ") : String(v);
}
function classifyProviderBlock(code, headers, bodyText) {
  if (code === 429) return { strong: true, reason: "HTTP 429 Too Many Requests" };
  if (code !== 403 && code !== 503 && code !== 401) return null;
  const body = String(bodyText || "").slice(0, 2e4);
  const server2 = hdr(headers, "server").toLowerCase();
  const cf = server2.includes("cloudflare") || !!hdr(headers, "cf-ray");
  if (hdr(headers, "cf-mitigated").toLowerCase() === "challenge") return { strong: true, reason: "Cloudflare challenge" };
  if (cf && /just a moment|attention required|cf-browser-verification|challenge-platform|checking your browser|cf-chl-/i.test(body)) return { strong: true, reason: "Cloudflare challenge" };
  if (hdr(headers, "x-amzn-waf-action") || /aws waf|awswaf/i.test(body) || /cloudfront/i.test(server2 + hdr(headers, "via")) && /request blocked|could not be satisfied/i.test(body) && /block/i.test(body)) return { strong: true, reason: "AWS WAF" };
  if (hdr(headers, "x-iinfo") || /imperva|incapsula/i.test(hdr(headers, "x-cdn")) || /incapsula incident id|_incapsula_resource/i.test(body)) return { strong: true, reason: "Imperva / Incapsula" };
  if (hdr(headers, "x-sucuri-id") || /sucuri website firewall|access denied - sucuri/i.test(body)) return { strong: true, reason: "Sucuri firewall" };
  if (/akamai/i.test(server2) && /access denied|reference #/i.test(body)) return { strong: true, reason: "Akamai" };
  if (/errors\.edgesuite\.net/i.test(body)) return { strong: true, reason: "Akamai" };
  if (/px-captcha|perimeterx|press & hold|press &amp; hold/i.test(body) || /^x-px/m.test(Object.keys(headers || {}).join("\n"))) return { strong: true, reason: "PerimeterX" };
  if (hdr(headers, "x-datadome") || /datadome|captcha-delivery\.com/i.test(body) || /datadome/i.test(hdr(headers, "set-cookie"))) return { strong: true, reason: "DataDome" };
  if (/squarespace/i.test(server2) && /rate.?limit|too many requests|unusual traffic|automated|blocked/i.test(body)) return { strong: true, reason: "Squarespace" };
  if (/too many requests|rate.?limit(ed|ing)?|unusual traffic|automated (requests|queries|access)|verify you are (a )?human|are you a robot|captcha|request blocked|you have been blocked/i.test(body)) return { strong: true, reason: "WAF / bot protection" };
  if (code === 503 && hdr(headers, "retry-after")) return { strong: false, reason: "HTTP 503 with Retry-After" };
  return null;
}
function isResetError(code, message) {
  return String(code || "").toUpperCase() === "ECONNRESET" || /ECONNRESET|socket hang up/i.test(String(message || ""));
}
var hostResolverOverride = null;
async function resolveAll(host) {
  if (hostResolverOverride) return hostResolverOverride(host);
  return import_node_dns.default.promises.lookup(host, { all: true });
}
function pinnedLookup(address, family) {
  return (_host, options, cb) => {
    const callback = typeof options === "function" ? options : cb;
    const all = typeof options === "object" && options != null && options.all;
    if (all) callback(null, [{ address, family }]);
    else callback(null, address, family);
  };
}
function lookupFor(url, pin) {
  if (pin && pin.host === url.hostname) return pinnedLookup(pin.ip, pin.ip.includes(":") ? 6 : 4);
  if (hostResolverOverride && !import_node_net.default.isIP(url.hostname)) {
    const resolver = hostResolverOverride;
    return (host, options, cb) => {
      const callback = typeof options === "function" ? options : cb;
      const all = typeof options === "object" && options != null && options.all;
      resolver(host).then((list) => {
        const first = list[0];
        if (!first) return callback(Object.assign(new Error("ENOTFOUND " + host), { code: "ENOTFOUND" }));
        if (all) callback(null, [first]);
        else callback(null, first.address, first.family);
      }, (err) => callback(err));
    };
  }
  return void 0;
}
async function alternateIp(host, failedIp) {
  if (!host || import_node_net.default.isIP(host)) return null;
  try {
    const list = await resolveAll(host);
    const others = list.filter((a) => a.address !== failedIp);
    others.sort((a, b) => (a.family === 4 ? 0 : 1) - (b.family === 4 ? 0 : 1));
    return others[0]?.address ?? null;
  } catch {
    return null;
  }
}
function retryDetails(info) {
  if (!info.ip) return {};
  return { retriedFromIp: info.fromIp ?? null, retryIp: info.ip, retryReason: info.reason ?? "ECONNRESET", ...info.ok ? {} : { retryError: info.error ?? null } };
}
async function requestWithRetry(url, ropts, trace, info) {
  try {
    return await requestFollowing(url, ropts, 0, trace);
  } catch (err) {
    const d = describeError(err);
    if (!isResetError(d.errorCode, d.errorMessage)) throw err;
    let failingHost = "";
    try {
      failingHost = new import_node_url.URL(trace.finalUrl).hostname;
    } catch {
    }
    const alt = await alternateIp(failingHost, trace.remoteAddress);
    if (!alt) throw err;
    const first = { ...trace };
    info.fromIp = trace.remoteAddress;
    info.ip = alt;
    info.reason = "ECONNRESET";
    const second = { finalUrl: url.toString(), redirectCount: 0, remoteAddress: null, certSubject: null };
    try {
      const res = await requestFollowing(url, { ...ropts, pin: { host: failingHost, ip: alt } }, 0, second);
      Object.assign(trace, second);
      info.ok = true;
      return res;
    } catch (err2) {
      info.ok = false;
      info.error = describeError(err2).errorMessage;
      Object.assign(trace, first);
      throw err;
    }
  }
}
function requestFollowing(url, opts, redirects = 0, trace) {
  if (trace) {
    trace.finalUrl = url.toString();
    trace.redirectCount = redirects;
  }
  return new Promise((resolve, reject) => {
    const lib = url.protocol === "https:" ? import_node_https.default : import_node_http.default;
    const headers = {
      "User-Agent": "Beacon-Uptime/1.0",
      Accept: "*/*",
      ...opts.headers
    };
    const body = opts.body && opts.method !== "GET" && opts.method !== "HEAD" ? opts.body : void 0;
    if (body != null && !headers["Content-Length"] && !headers["content-length"]) {
      headers["Content-Length"] = String(Buffer.byteLength(body));
    }
    let settled = false;
    let certExpiry = null;
    let certIssuer = null;
    const startedAt = Date.now();
    let connectedAt = null;
    let ttfb = null;
    const timing = { dns: null, connect: null, tls: null, ttfb: null, total: null };
    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      if (err) reject(err);
      else resolve(value);
    };
    const req = lib.request(
      url,
      {
        method: opts.method,
        headers,
        rejectUnauthorized: !opts.acceptSelfSigned,
        timeout: opts.timeoutMs,
        lookup: lookupFor(url, opts.pin)
      },
      (res) => {
        const chunks = [];
        let size = 0;
        res.on("data", (chunk) => {
          if (ttfb == null) {
            ttfb = Date.now() - startedAt;
            timing.ttfb = ttfb;
          }
          if (size >= 65536) return;
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          const room = 65536 - size;
          chunks.push(buf.length > room ? buf.subarray(0, room) : buf);
          size += buf.length;
          if (size >= 65536) res.destroy();
        });
        const onComplete = () => {
          const status = res.statusCode || 0;
          const location = res.headers.location;
          if (opts.followRedirects && status >= 300 && status < 400 && location && redirects < 5) {
            let next;
            try {
              next = new import_node_url.URL(location, url);
            } catch {
              finish(new Error(`Bad redirect location: ${location}`));
              return;
            }
            const nextMethod = status === 303 ? "GET" : opts.method;
            requestFollowing(
              next,
              { ...opts, method: nextMethod, body: nextMethod === "GET" ? void 0 : opts.body },
              redirects + 1,
              trace
            ).then(
              (value) => finish(void 0, value),
              (err) => finish(err)
            );
            return;
          }
          const buf = Buffer.concat(chunks);
          const type = String(res.headers["content-type"] || "");
          const text = /image\/|octet-stream|pdf|zip|audio\/|video\//i.test(type) ? "" : buf.toString("utf8");
          finish(void 0, {
            statusCode: status,
            statusText: res.statusMessage || "",
            headers: res.headers,
            bodyText: text.replace(/\u0000/g, ""),
            headerMap: headerMap(res.headers),
            sslExpiresAt: certExpiry,
            sslIssuer: certIssuer,
            sslError: null,
            timing
          });
        };
        res.on("end", onComplete);
        res.on("close", onComplete);
        res.on("error", (err) => finish(err));
      }
    );
    req.on("socket", (socket) => {
      socket.on("lookup", () => {
        if (timing.dns == null) timing.dns = Date.now() - startedAt;
      });
      socket.on("lookup", (_err, address) => {
        if (trace && address) trace.remoteAddress = String(address);
      });
      socket.on("connect", () => {
        connectedAt = Date.now();
        timing.connect = connectedAt - startedAt;
        if (trace && socket.remoteAddress) trace.remoteAddress = socket.remoteAddress;
      });
      socket.on("secureConnect", () => {
        timing.tls = Date.now() - (connectedAt || startedAt);
        const tlsSocket = socket;
        if (typeof tlsSocket.getPeerCertificate !== "function") return;
        const cert = tlsSocket.getPeerCertificate();
        const parsed = parseCert(cert);
        certExpiry = parsed.expiresAt;
        certIssuer = parsed.issuer;
      });
    });
    req.on("error", (err) => {
      if (trace && !trace.certSubject) {
        try {
          const sock = req.socket;
          const cert = sock && typeof sock.getPeerCertificate === "function" ? sock.getPeerCertificate() : null;
          if (cert && cert.subject) {
            const cn = cert.subject.CN;
            trace.certSubject = cn ? `CN=${Array.isArray(cn) ? cn.join(", ") : cn}` : null;
          }
          if (trace && !trace.remoteAddress && sock?.remoteAddress) trace.remoteAddress = sock.remoteAddress;
        } catch {
        }
      }
      finish(err);
    });
    req.setTimeout(opts.timeoutMs, () => {
      req.destroy(Object.assign(new Error(`Timeout after ${opts.timeoutMs}ms`), { code: "ETIMEDOUT" }));
    });
    if (body != null) req.write(body);
    req.end();
  });
}
function parseCert(cert) {
  if (!cert || Object.keys(cert).length === 0) return { expiresAt: null, issuer: null };
  const raw = cert.valid_to || "";
  const d = raw ? new Date(raw) : null;
  const expiresAt = d && !Number.isNaN(d.getTime()) ? d.toISOString() : null;
  const issuerObj = cert.issuer || {};
  const rawIssuer = issuerObj.O || issuerObj.CN || null;
  const issuer = rawIssuer == null ? null : Array.isArray(rawIssuer) ? rawIssuer.join(", ") : String(rawIssuer);
  return { expiresAt, issuer };
}
async function readTlsCert(host, port, timeoutMs = 8e3) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (value) => {
      if (done) return;
      done = true;
      resolve(value);
    };
    const socket = import_node_tls.default.connect(
      {
        host,
        port,
        servername: host,
        rejectUnauthorized: false,
        timeout: timeoutMs
      },
      () => {
        const parsed = parseCert(socket.getPeerCertificate());
        socket.end();
        finish({ expiresAt: parsed.expiresAt, issuer: parsed.issuer, error: parsed.expiresAt ? null : "Certificate had no expiry" });
      }
    );
    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      finish({ expiresAt: null, issuer: null, error: "TLS handshake timed out" });
    });
    socket.on("error", (err) => {
      finish({ expiresAt: null, issuer: null, error: errorMessage(err) });
    });
  });
}
async function pingProbe(target, timeoutMs, config) {
  const host = target.trim();
  if (!/^[A-Za-z0-9.:_-]+$/.test(host)) return fail("Invalid ping host");
  const seconds = Math.max(1, Math.ceil(timeoutMs / 1e3));
  const started2 = Date.now();
  const ping = await runPing(host, seconds);
  if (ping.kind === "unavailable") {
    const fallbackPort = numberOr(config.port, 0);
    const ports = fallbackPort ? [fallbackPort] : [443, 80];
    for (const port of ports) {
      const tcp = await tcpProbe(host, port, Math.min(timeoutMs, 5e3));
      if (tcp.ok) {
        return {
          ok: true,
          responseMs: tcp.responseMs ?? Date.now() - started2,
          statusCode: null,
          error: null,
          snippet: null,
          note: `ICMP not permitted; TCP ${host}:${port} succeeded`
        };
      }
    }
    return {
      ok: false,
      skipped: true,
      responseMs: null,
      statusCode: null,
      error: null,
      snippet: null,
      note: `${ping.error}. TCP fallback to ${ports.join("/")} also failed, so this check was skipped instead of marking the monitor down.`
    };
  }
  if (ping.kind === "up") {
    return { ok: true, responseMs: ping.ms, statusCode: null, error: null, snippet: null, note: null };
  }
  return {
    ok: false,
    responseMs: Date.now() - started2,
    statusCode: null,
    error: ping.error,
    snippet: null,
    note: null
  };
}
function runPing(host, seconds) {
  return new Promise((resolve) => {
    (0, import_node_child_process.execFile)("ping", ["-c", "1", "-W", String(seconds), host], { timeout: (seconds + 2) * 1e3 }, (err, stdout, stderr) => {
      if (err && err.code === "ENOENT") {
        resolve(interpretPing("", "ping not found", 127));
        return;
      }
      const exit = err ? typeof err.code === "number" ? Number(err.code) : 1 : 0;
      resolve(interpretPing(String(stdout || ""), String(stderr || ""), exit));
    });
  });
}
function headerMap(headers) {
  const out = {};
  for (const [key, value] of Object.entries(headers)) {
    if (Object.keys(out).length >= 20) break;
    if (value == null) continue;
    out[key] = (Array.isArray(value) ? value.join(", ") : String(value)).slice(0, 200);
  }
  return out;
}
function udpProbe(hostRaw, port, timeoutMs) {
  const host = hostRaw.trim();
  if (!host || !/^[A-Za-z0-9.:_-]+$/.test(host)) return Promise.resolve(fail("Invalid UDP host"));
  if (!Number.isInteger(port) || port < 1 || port > 65535) return Promise.resolve(fail("Invalid UDP port"));
  const started2 = Date.now();
  return new Promise((resolve) => {
    const socket = import_node_dgram.default.createSocket("udp4");
    let done = false;
    const finish = (result) => {
      if (done) return;
      done = true;
      socket.close();
      resolve(result);
    };
    socket.on("message", () => {
      finish({
        ok: true,
        responseMs: Date.now() - started2,
        statusCode: null,
        error: null,
        snippet: null,
        note: "UDP reply received"
      });
    });
    socket.on("error", (err) => finish(fail(errorMessage(err), Date.now() - started2)));
    socket.send(Buffer.from("beacon"), port, host, (err) => {
      if (err) finish(fail(errorMessage(err), Date.now() - started2));
    });
    setTimeout(() => {
      finish({
        ok: true,
        responseMs: Date.now() - started2,
        statusCode: null,
        error: null,
        snippet: null,
        note: "No UDP reply and no port-unreachable error"
      });
    }, timeoutMs);
  });
}
async function sslMonitorProbe(host, port, timeoutMs) {
  const started2 = Date.now();
  const cert = await readTlsCert(host, port || 443, timeoutMs);
  if (!cert.expiresAt) {
    return { ok: false, responseMs: Date.now() - started2, statusCode: null, error: cert.error || "No certificate", snippet: null, note: null, sslError: cert.error };
  }
  const days = (new Date(cert.expiresAt).getTime() - Date.now()) / 864e5;
  const expired = days < 0;
  return {
    ok: !expired,
    responseMs: Date.now() - started2,
    statusCode: null,
    error: expired ? "Certificate has expired" : null,
    snippet: null,
    note: cert.issuer,
    sslExpiresAt: cert.expiresAt,
    sslIssuer: cert.issuer,
    sslError: null
  };
}
async function domainMonitorProbe(host) {
  const started2 = Date.now();
  const found = await lookupDomain(host);
  if (!found.expiresAt) {
    return { ok: false, responseMs: Date.now() - started2, statusCode: null, error: found.error || "No expiry date", snippet: null, note: null };
  }
  const days = (new Date(found.expiresAt).getTime() - Date.now()) / 864e5;
  return {
    ok: days >= 0,
    responseMs: Date.now() - started2,
    statusCode: null,
    error: days < 0 ? "Domain registration has expired" : null,
    snippet: null,
    note: found.registrar,
    sslExpiresAt: null
  };
}
function tcpProbe(hostRaw, port, timeoutMs) {
  const host = hostRaw.trim();
  if (!host || !/^[A-Za-z0-9.:_-]+$/.test(host)) return Promise.resolve(fail("Invalid TCP host"));
  if (!Number.isInteger(port) || port < 1 || port > 65535) return Promise.resolve(fail("Invalid TCP port"));
  const started2 = Date.now();
  return new Promise((resolve) => {
    const socket = import_node_net.default.connect({ host, port });
    let done = false;
    const finish = (result) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(result);
    };
    socket.setTimeout(timeoutMs);
    socket.on("connect", () => {
      finish({
        ok: true,
        responseMs: Date.now() - started2,
        statusCode: null,
        error: null,
        snippet: null,
        note: null
      });
    });
    socket.on("timeout", () => finish(fail(`TCP timeout after ${timeoutMs}ms`, Date.now() - started2)));
    socket.on("error", (err) => finish(fail(errorMessage(err), Date.now() - started2)));
  });
}
async function dnsProbe(target, timeoutMs, config) {
  const host = target.trim();
  if (!host) return fail("DNS hostname is required");
  const type = (config.recordType || "A").toUpperCase();
  const allowed = /* @__PURE__ */ new Set(["A", "AAAA", "CNAME", "MX", "TXT", "NS"]);
  if (!allowed.has(type)) return fail(`Unsupported DNS record type ${type}`);
  const resolver = new import_promises.Resolver();
  const started2 = Date.now();
  try {
    const records = await Promise.race([
      resolveRecords(resolver, host, type),
      new Promise((_, reject) => setTimeout(() => reject(new Error(`DNS timeout after ${timeoutMs}ms`)), timeoutMs))
    ]);
    const flat = flattenRecords(records, type);
    if (flat.length === 0) return fail("DNS returned no records", Date.now() - started2);
    const expected = (config.expectedValue || "").trim().toLowerCase();
    if (expected && !flat.some((r) => r.toLowerCase().includes(expected))) {
      return {
        ok: false,
        responseMs: Date.now() - started2,
        statusCode: null,
        error: `Expected ${expected} in ${type} records`,
        snippet: flat.join(", ").slice(0, 400),
        note: null
      };
    }
    return {
      ok: true,
      responseMs: Date.now() - started2,
      statusCode: null,
      error: null,
      snippet: flat.join(", ").slice(0, 400),
      note: null
    };
  } catch (err) {
    return fail(errorMessage(err), Date.now() - started2);
  }
}
async function resolveRecords(resolver, host, type) {
  switch (type) {
    case "A":
      return resolver.resolve4(host);
    case "AAAA":
      return resolver.resolve6(host);
    case "CNAME":
      return resolver.resolveCname(host);
    case "MX":
      return resolver.resolveMx(host);
    case "TXT":
      return resolver.resolveTxt(host);
    case "NS":
      return resolver.resolveNs(host);
    default:
      return resolver.resolve(host);
  }
}
function flattenRecords(records, type) {
  if (!Array.isArray(records)) return [];
  if (type === "MX") {
    return records.map((r) => r && typeof r === "object" && "exchange" in r ? String(r.exchange) : String(r));
  }
  if (type === "TXT") {
    return records.map((r) => Array.isArray(r) ? r.join("") : String(r));
  }
  return records.map((r) => String(r));
}
async function lookupDomain(host) {
  const domain = registrableDomain(host);
  if (!domain) return { expiresAt: null, registrar: null, error: "No registrable domain" };
  try {
    const rdap = await fetchJson(`https://rdap.org/domain/${encodeURIComponent(domain)}`, 8e3);
    if (rdap.ok) {
      const parsed = parseRdapExpiry(rdap.json);
      if (parsed.expiresAt) return { expiresAt: parsed.expiresAt, registrar: parsed.registrar, error: null };
    }
  } catch (err) {
    void err;
  }
  try {
    const whois = await whoisLookup(domain);
    if (whois.expiresAt) return { expiresAt: whois.expiresAt, registrar: whois.registrar, error: null };
    return { expiresAt: null, registrar: whois.registrar, error: "Expiry date not found in RDAP or WHOIS" };
  } catch (err) {
    return { expiresAt: null, registrar: null, error: errorMessage(err) };
  }
}
async function fetchJson(url, timeoutMs) {
  const res = await fetch(url, {
    headers: { Accept: "application/rdap+json, application/json", "User-Agent": "Beacon-Uptime/1.0" },
    signal: AbortSignal.timeout(timeoutMs)
  });
  if (!res.ok) return { ok: false, json: null };
  return { ok: true, json: await res.json() };
}
async function whoisLookup(domain) {
  const iana = await whoisQuery("whois.iana.org", domain);
  const ianaParsed = parseWhoisExpiry(iana);
  let server2 = ianaParsed.registrarWhois;
  if (!server2) {
    const tld = domain.split(".").pop() || "";
    server2 = tld ? `whois.nic.${tld}` : "";
  }
  if (!server2 || !/^[A-Za-z0-9.-]+$/.test(server2)) {
    return { expiresAt: ianaParsed.expiresAt, registrar: ianaParsed.registrar };
  }
  const body = await whoisQuery(server2, domain);
  const parsed = parseWhoisExpiry(body);
  if (parsed.registrarWhois && parsed.registrarWhois !== server2 && /^[A-Za-z0-9.-]+$/.test(parsed.registrarWhois)) {
    const deeper = parseWhoisExpiry(await whoisQuery(parsed.registrarWhois, domain));
    return {
      expiresAt: deeper.expiresAt || parsed.expiresAt || ianaParsed.expiresAt,
      registrar: deeper.registrar || parsed.registrar || ianaParsed.registrar
    };
  }
  return {
    expiresAt: parsed.expiresAt || ianaParsed.expiresAt,
    registrar: parsed.registrar || ianaParsed.registrar
  };
}
function whoisQuery(server2, query) {
  return new Promise((resolve, reject) => {
    const socket = import_node_net.default.connect({ host: server2, port: 43 });
    let buf = "";
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error(`WHOIS timeout talking to ${server2}`));
    }, 8e3);
    socket.on("connect", () => socket.write(query + "\r\n"));
    socket.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      if (buf.length > 2e5) socket.end();
    });
    socket.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    socket.on("end", () => {
      clearTimeout(timer);
      resolve(buf);
    });
  });
}
function fail(error, responseMs = null) {
  return { ok: false, responseMs, statusCode: null, error, snippet: null, note: null };
}
function numberOr(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) ? Math.floor(n) : fallback;
}
function errorMessage(err) {
  if (err instanceof Error) {
    if (err.message) return err.message;
    const inner = err.errors;
    if (Array.isArray(inner) && inner.length) return inner.map((e) => errorMessage(e)).filter(Boolean).join("; ") || String(err.code || err.name);
    const code = err.code;
    return code ? String(code) : err.name || "Error";
  }
  return String(err);
}

// ../../beacon-probe/src/server.ts
var PORT = Number(process.env.PORT || 4080);
var SECRET = process.env.PROBE_SECRET || "";
var PROBE_ID = process.env.PROBE_ID || "probe";
var NAME = process.env.PROBE_NAME || PROBE_ID;
var REGION = process.env.PROBE_REGION || "";
var PING = process.env.PROBE_PING === "1";
var started = Date.now();
var SUPPORTED = /* @__PURE__ */ new Set(["http", "tcp", "ping"]);
var active = 0;
var MAX_ACTIVE = 40;
function send(res, code, body) {
  const text = JSON.stringify(body);
  res.writeHead(code, { "content-type": "application/json", "cache-control": "no-store", "content-length": Buffer.byteLength(text) });
  res.end(text);
}
function authorized(req) {
  if (!SECRET || SECRET.length < 16) return false;
  const header = String(req.headers.authorization || "");
  const m = /^Bearer\s+(.+)$/i.exec(header);
  if (!m) return false;
  const a = import_node_crypto.default.createHash("sha256").update(m[1].trim()).digest();
  const b = import_node_crypto.default.createHash("sha256").update(SECRET).digest();
  return import_node_crypto.default.timingSafeEqual(a, b);
}
function readBody(req, max = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > max) {
        reject(new Error("Body too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}
function egressIp() {
  return new Promise((resolve) => {
    const req = import_node_https2.default.get("https://api.ipify.org?format=json", { timeout: 8e3 }, (res) => {
      let data = "";
      res.on("data", (c) => {
        data += c;
      });
      res.on("end", () => {
        try {
          resolve(JSON.parse(data).ip || null);
        } catch {
          resolve(null);
        }
      });
    });
    req.on("timeout", () => req.destroy());
    req.on("error", () => resolve(null));
  });
}
var meta = () => ({ probeId: PROBE_ID, name: NAME, region: REGION });
var server = import_node_http2.default.createServer(async (req, res) => {
  const url = (req.url || "/").split("?")[0];
  try {
    if (req.method === "GET" && (url === "/health" || url === "/")) {
      return send(res, 200, { ok: true, ...meta(), uptimeSec: Math.round((Date.now() - started) / 1e3), ping: PING, version: 1 });
    }
    if (req.method === "GET" && url === "/egress") {
      if (!authorized(req)) return send(res, 401, { error: "unauthorized" });
      return send(res, 200, { ...meta(), ip: await egressIp() });
    }
    if (req.method === "POST" && url === "/probe") {
      if (!authorized(req)) return send(res, 401, { error: "unauthorized" });
      if (active >= MAX_ACTIVE) return send(res, 503, { error: "busy" });
      let input;
      try {
        input = JSON.parse(await readBody(req));
      } catch {
        return send(res, 400, { error: "invalid json" });
      }
      const type = String(input?.type || "");
      const target = String(input?.target || "");
      const timeoutMs = Math.min(6e4, Math.max(500, Number(input?.timeoutMs) || 1e4));
      const config = input?.config && typeof input.config === "object" ? input.config : {};
      const checkedAt = (/* @__PURE__ */ new Date()).toISOString();
      if (!target) return send(res, 400, { error: "target required" });
      if (!SUPPORTED.has(type) || type === "ping" && !PING) {
        return send(res, 200, { status: "unsupported", responseMs: null, statusCode: null, error: null, note: type + " checks are not supported at " + NAME, details: null, ...meta(), checkedAt });
      }
      active++;
      try {
        const r = await runProbe({ type, target, timeoutMs, config });
        const status = r.skipped ? "unsupported" : r.ok ? "up" : "down";
        return send(res, 200, {
          status,
          responseMs: r.responseMs,
          statusCode: r.statusCode,
          error: r.error,
          note: r.note,
          snippet: r.snippet,
          keyword: r.keyword ?? null,
          timing: r.timing ?? null,
          headers: r.headers ?? null,
          sslExpiresAt: r.sslExpiresAt ?? null,
          sslIssuer: r.sslIssuer ?? null,
          sslError: r.sslError ?? null,
          details: r.details ?? null,
          ...meta(),
          checkedAt
        });
      } finally {
        active--;
      }
    }
    send(res, 404, { error: "not found" });
  } catch (err) {
    send(res, 500, { error: err instanceof Error ? err.message : "error" });
  }
});
server.keepAliveTimeout = 65e3;
server.listen(PORT, "0.0.0.0", () => console.log("beacon-probe " + PROBE_ID + " listening on " + PORT + (SECRET ? "" : " (PROBE_SECRET missing: all probe calls will be rejected)")));
