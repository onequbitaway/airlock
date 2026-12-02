import type { Known, NewSession, Session, SessionPackage } from "../src/core/api.ts";
import { type Report, RULES_VERSION, VERDICTS } from "../src/core/report.ts";
import { relay } from "./relay.ts";

interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  /** The token of the trusted scanner. */
  SCANNER_TOKEN?: string;
  /** Limits each address. Optional, so that a local server needs no setup. */
  LIMITER?: { limit(options: { key: string }): Promise<{ success: boolean }> };
}

const MAX_PACKAGES = 5000;
const MAX_BODY = 4 * 1024 * 1024;
const MAX_PROGRESS = 400;
const SESSION_DAYS = 7;
const RESCAN_DAYS = 30;
/** D1 accepts at most 100 bound values in one statement. */
const CHUNK = 90;
/** The hosts that do not let a page use fetch(), and the paths that the guest needs from them. */
const MIRRORS: [RegExp, string][] = [
  [
    /^\/mirror(\/alpine\/v\d+\.\d+\/(main|community)\/aarch64\/[\w.+-]+)$/,
    "https://dl-cdn.alpinelinux.org",
  ],
  [
    /^\/mirror\/crates-index(\/(config\.json|[\w-]{1,2}(\/[\w-]{1,2})?\/[\w-]+))$/,
    "https://index.crates.io",
  ],
  [
    /^\/mirror\/rubygems(\/(api\/v1\/[\w./-]+|gems\/[\w.-]+\.gem|info\/[\w.-]+|quick\/Marshal\.4\.8\/[\w.-]+\.gemspec\.rz|(latest_)?specs\.4\.8\.gz|versions))$/,
    "https://rubygems.org",
  ],
];

class HttpError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

const json = (data: unknown, status = 200) => Response.json(data, { status });
const now = () => new Date().toISOString();

async function body<T>(req: Request): Promise<T> {
  const text = await req.text();
  if (text.length > MAX_BODY) throw new HttpError(413, "The body is too large.");
  return JSON.parse(text) as T;
}

async function sha256(text: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function same(a: string, b: string) {
  const x = new TextEncoder().encode(a);
  const y = new TextEncoder().encode(b);
  return x.byteLength === y.byteLength && crypto.subtle.timingSafeEqual(x, y);
}

const INTEGRITY = /^(sha\d+-[\w+/=]{20,200}|sha256:[0-9a-f]{64}|h1:[\w+/=]{40,50})$/;

function checkPackages(value: unknown): SessionPackage[] {
  if (!Array.isArray(value) || value.length > MAX_PACKAGES)
    throw new HttpError(400, "Bad packages.");
  return value.map((p): SessionPackage => {
    const {
      name,
      version,
      integrity,
      verdict,
      source,
      unchecked,
      details,
      ecosystem,
      spec,
      hashes,
    } = p ?? {};
    const ok =
      typeof name === "string" &&
      name.length <= 214 &&
      typeof version === "string" &&
      version.length <= 512 &&
      (integrity === undefined || (typeof integrity === "string" && INTEGRITY.test(integrity))) &&
      (verdict === undefined || VERDICTS.includes(verdict)) &&
      (source === undefined || source === "local" || source === "server") &&
      (unchecked === undefined || ["git", "url", "platform"].includes(unchecked)) &&
      (ecosystem === undefined ||
        ["npm", "pypi", "sh", "go", "cargo", "gem", "vsix"].includes(ecosystem)) &&
      (spec === undefined || (typeof spec === "string" && spec.length <= 512)) &&
      (hashes === undefined ||
        (Array.isArray(hashes) && hashes.length <= 64 && hashes.every((h) => INTEGRITY.test(h)))) &&
      (details === undefined ||
        (Array.isArray(details?.findings) && Array.isArray(details?.network)));
    if (!ok) throw new HttpError(400, `Bad package: ${JSON.stringify(p).slice(0, 200)}`);
    return {
      name,
      version,
      integrity,
      verdict,
      source,
      unchecked,
      ...(ecosystem && { ecosystem }),
      ...(spec && { spec }),
      ...(hashes && { hashes }),
      ...(details && { details }),
    };
  });
}

function checkReport(value: unknown): Report {
  const r = value as Report;
  if (!VERDICTS.includes(r?.verdict) || !Array.isArray(r.packages))
    throw new HttpError(400, "Bad report.");
  return r;
}

function authorize(req: Request, env: Env) {
  if (
    !env.SCANNER_TOKEN ||
    !same(req.headers.get("authorization") ?? "", `Bearer ${env.SCANNER_TOKEN}`)
  ) {
    throw new HttpError(401, "Bad token.");
  }
}

async function limit(req: Request, env: Env) {
  const key = req.headers.get("cf-connecting-ip") ?? "local";
  if (env.LIMITER && !(await env.LIMITER.limit({ key })).success)
    throw new HttpError(429, "Too many requests.");
}

const chunks = <T>(list: T[]) =>
  Array.from({ length: Math.ceil(list.length / CHUNK) }, (_, i) =>
    list.slice(i * CHUNK, (i + 1) * CHUNK),
  );

/** The verdicts whose hash starts with one of the prefixes. The client finds its own hashes in them. */
async function lookup(env: Env, prefixes: string[]) {
  const parts = chunks([...new Set(prefixes)]);
  if (!parts.length) return [];
  const stmts = parts.map((part) => {
    const where = part.map(() => "(integrity >= ? AND integrity < ?)").join(" OR ");
    return env.DB.prepare(
      `SELECT integrity, verdict, rules, signature, scanned_at FROM verdicts WHERE rules >= ${RULES_VERSION} AND (${where})`,
    ).bind(...part.flatMap((p) => [p, `${p}\uffff`]));
  });
  const batches = await env.DB.batch<{
    integrity: string;
    verdict: Known["verdict"];
    rules: number;
    signature: string | null;
    scanned_at: string;
  }>(stmts);
  const out: Known[] = [];
  for (const { results } of batches) {
    for (const r of results) {
      out.push({
        integrity: r.integrity,
        verdict: r.verdict,
        rules: r.rules,
        signature: r.signature,
        scannedAt: r.scanned_at,
      });
    }
  }
  return out;
}

async function getSession(env: Env, id: string) {
  const row = await env.DB.prepare("SELECT * FROM sessions WHERE id = ?").bind(id).first<{
    id: string;
    key_hash: string;
    packages: string;
    progress: string;
    error: string | null;
    report: string | null;
    created_at: string;
  }>();
  if (!row) throw new HttpError(404, "No such check. A check is deleted after 7 days.");
  const session: Session = {
    id: row.id,
    packages: JSON.parse(row.packages),
    report: row.report ? JSON.parse(row.report) : null,
    progress: JSON.parse(row.progress),
    error: row.error,
    createdAt: row.created_at,
  };
  return { session, keyHash: row.key_hash };
}

/** Only the holder of the key of a check can change it. */
async function writable(req: Request, env: Env, id: string) {
  const { session, keyHash } = await getSession(env, id);
  if (!same(await sha256(req.headers.get("x-airlock-key") ?? ""), keyHash))
    throw new HttpError(403, "Bad key.");
  if (session.report || session.error) throw new HttpError(409, "This check is finished.");
  return session;
}

async function api(req: Request, env: Env, path: string): Promise<Response> {
  const session = /^\/api\/sessions\/([\w-]{36})(?:\/(report|progress|error))?$/.exec(path);
  const id = session?.[1] ?? "";

  if (req.method === "POST" && path === "/api/lookup") {
    const { prefixes } = await body<{ prefixes: unknown }>(req);
    if (
      !Array.isArray(prefixes) ||
      prefixes.length > MAX_PACKAGES ||
      !prefixes.every((p) => typeof p === "string" && p.length >= 10)
    )
      throw new HttpError(400, "Bad prefixes.");
    return json({ verdicts: await lookup(env, prefixes) });
  }
  if (req.method === "POST" && path === "/api/sessions") {
    await limit(req, env);
    const packages = checkPackages((await body<{ packages: unknown }>(req)).packages);
    const id = crypto.randomUUID();
    const key = [...crypto.getRandomValues(new Uint8Array(32))]
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    const createdAt = now();
    // The trusted scanner takes npm packages for now.
    const queue = packages.filter(
      (p) =>
        p.integrity && !p.unchecked && p.source !== "server" && (p.ecosystem ?? "npm") === "npm",
    );
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO sessions (id, key_hash, packages, created_at) VALUES (?, ?, ?, ?)",
      ).bind(id, await sha256(key), JSON.stringify(packages), createdAt),
      env.DB.prepare(
        `INSERT OR IGNORE INTO queue (integrity, name, version, added_at)
         SELECT json_extract(value, '$.integrity'), json_extract(value, '$.name'), json_extract(value, '$.version'), ?
         FROM json_each(?)`,
      ).bind(createdAt, JSON.stringify(queue)),
    ]);
    const created: NewSession = {
      id,
      key,
      packages,
      report: null,
      progress: [],
      error: null,
      createdAt,
    };
    return json(created, 201);
  }
  if (req.method === "GET" && session && !session[2])
    return json((await getSession(env, id)).session);
  if (req.method === "POST" && session?.[2] === "progress") {
    const current = await writable(req, env, id);
    const { step } = await body<{ step: unknown }>(req);
    if (typeof step !== "string" || current.progress.length >= MAX_PROGRESS)
      throw new HttpError(400, "Bad step.");
    await env.DB.prepare(
      "UPDATE sessions SET progress = json_insert(progress, '$[#]', ?) WHERE id = ?",
    )
      .bind(step.slice(0, 200), id)
      .run();
    return json({ ok: true });
  }
  if (req.method === "POST" && session?.[2] === "error") {
    await writable(req, env, id);
    const { message } = await body<{ message: unknown }>(req);
    await env.DB.prepare("UPDATE sessions SET error = ? WHERE id = ?")
      .bind(String(message).slice(0, 500), id)
      .run();
    return json({ ok: true });
  }
  if (req.method === "POST" && session?.[2] === "report") {
    await writable(req, env, id);
    const report = checkReport(await body(req));
    await env.DB.prepare("UPDATE sessions SET report = ? WHERE id = ?")
      .bind(JSON.stringify(report), id)
      .run();
    return json({ ok: true });
  }
  const verdict = /^\/api\/verdicts\/(sha\d+-[\w+/=]+|sha256:[0-9a-f]{64})$/.exec(
    decodeURIComponent(path),
  );
  if (req.method === "GET" && verdict) {
    const row = await env.DB.prepare("SELECT report FROM verdicts WHERE integrity = ?")
      .bind(verdict[1])
      .first<{ report: string }>();
    if (!row) throw new HttpError(404, "No such verdict.");
    return json(JSON.parse(row.report));
  }
  if (req.method === "GET" && path === "/api/queue") {
    authorize(req, env);
    const { results } = await env.DB.prepare(
      "SELECT name, version, integrity FROM queue ORDER BY added_at LIMIT 10",
    ).all<SessionPackage>();
    return json({ packages: results });
  }
  if (req.method === "POST" && path === "/api/queue/drop") {
    authorize(req, env);
    const { integrities } = await body<{ integrities: string[] }>(req);
    await env.DB.prepare("DELETE FROM queue WHERE integrity IN (SELECT value FROM json_each(?))")
      .bind(JSON.stringify(integrities))
      .run();
    return json({ dropped: integrities.length });
  }
  if (req.method === "POST" && path === "/api/verdicts") {
    authorize(req, env);
    const { report, rules, signatures } = await body<{
      report: unknown;
      rules: number;
      signatures: Record<string, string>;
    }>(req);
    const checked = checkReport(report);
    // A verdict is for the bytes that the scanner got. Save it only when they are the bytes that the queue asked for.
    const good = checked.packages.filter((p) => p.integrity && p.integrity === p.expected);
    const statements = good.map((p) =>
      env.DB.prepare(
        "INSERT OR REPLACE INTO verdicts (integrity, name, version, verdict, rules, signature, report, scanned_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      ).bind(
        p.integrity,
        p.name,
        p.version,
        p.verdict,
        rules,
        signatures?.[p.integrity ?? ""] ?? null,
        JSON.stringify({ ...p, days: checked.days }),
        now(),
      ),
    );
    const done = checked.packages.map((p) => p.expected).filter(Boolean);
    statements.push(
      env.DB.prepare("DELETE FROM queue WHERE integrity IN (SELECT value FROM json_each(?))").bind(
        JSON.stringify(done),
      ),
    );
    await env.DB.batch(statements);
    return json({ saved: good.length, dropped: done.length - good.length });
  }
  throw new HttpError(404, "No such API.");
}

/** The Alpine CDN sends no CORS headers, so the guest in a browser gets its packages through here. */
async function mirror(req: Request, path: string) {
  const hit = MIRRORS.map(([re, host]) => [re.exec(path)?.[1], host]).find(([rest]) => rest);
  if (!hit) return new Response("Not found.", { status: 404 });
  const headers = new Headers();
  const range = req.headers.get("range");
  if (range) headers.set("range", range);
  const res = await fetch(`${hit[1]}${hit[0]}`, {
    headers,
    cf: { cacheEverything: true, cacheTtl: 3600 },
  });
  const out = new Response(res.body, res);
  out.headers.set("access-control-allow-origin", "*");
  return out;
}

export default {
  async fetch(req, env): Promise<Response> {
    const { pathname } = new URL(req.url);
    try {
      if (req.method === "GET" && pathname.startsWith("/mirror/"))
        return await mirror(req, pathname);
      if (pathname === "/relay") {
        await limit(req, env);
        return relay(req);
      }
      if (!pathname.startsWith("/api/")) return env.ASSETS.fetch(req);
      return await api(req, env, pathname);
    } catch (error) {
      const status =
        error instanceof HttpError ? error.status : error instanceof SyntaxError ? 400 : 500;
      return json({ error: error instanceof Error ? error.message : String(error) }, status);
    }
  },

  /** Each day: delete old checks, and queue old or outdated verdicts for a new scan. */
  async scheduled(_event, env): Promise<void> {
    const sessions = new Date(Date.now() - SESSION_DAYS * 86400_000).toISOString();
    const rescan = new Date(Date.now() - RESCAN_DAYS * 86400_000).toISOString();
    await env.DB.batch([
      env.DB.prepare("DELETE FROM sessions WHERE created_at < ?").bind(sessions),
      env.DB.prepare(
        `INSERT OR IGNORE INTO queue (integrity, name, version, added_at)
         SELECT integrity, name, version, ? FROM verdicts WHERE rules < ? OR scanned_at < ? LIMIT 500`,
      ).bind(now(), RULES_VERSION, rescan),
    ]);
  },
} satisfies ExportedHandler<Env>;
