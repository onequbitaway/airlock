import { spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import {
  api,
  type Details,
  type Known,
  type NewSession,
  PREFIX_LENGTH,
  type Session,
  type SessionPackage,
  scanPackage,
  specOf,
} from "../core/api.ts";
import { LOCAL_DIR } from "../core/guest.ts";
import { type Report, RULES_VERSION, type Verdict, worst } from "../core/report.ts";
import { verifyVerdict } from "../core/sign.ts";
import type { LockedPackage } from "./lockfiles.ts";

export const HOME = process.env.AIRLOCK_HOME ?? join(homedir(), ".airlock");
export const SERVER = process.env.AIRLOCK_SERVER ?? "http://localhost:8787";
/** The public key of the trusted scanner. With it, Airlock accepts only signed server verdicts. */
const PUBLIC_KEY = process.env.AIRLOCK_PUBLIC_KEY ?? "";
const CACHE = join(HOME, "verdicts.json");
const WAIT_MS = 30 * 60_000;
const LOOKUP_TIMEOUT_MS = 5_000;
/** The browser slows a tab that the user does not look at. After this time with no progress, the scan runs here. */
const STALL_MS = 2 * 60_000;

export const log = (msg: string) => console.error(`airlock: ${msg}`);

type Cache = Record<
  string,
  { name: string; version: string; verdict: Verdict; rules?: number; details?: Details }
>;

function readCache(): Cache {
  if (!existsSync(CACHE)) return {};
  try {
    return JSON.parse(readFileSync(CACHE, "utf8"));
  } catch {
    log(`${CACHE} is not valid JSON. Airlock starts a new cache.`);
    return {};
  }
}

function writeCache(cache: Cache) {
  mkdirSync(HOME, { recursive: true });
  const tmp = `${CACHE}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(cache, null, 2));
  renameSync(tmp, CACHE);
}

function openBrowser(url: string) {
  const opener = { darwin: "open", win32: "explorer" }[process.platform as string] ?? "xdg-open";
  spawn(opener, [url], { stdio: "ignore", detached: true }).unref();
}

/** Verdicts from the server for these hashes, by prefix, with a valid signature when there is a public key. */
async function serverVerdicts(integrities: string[]) {
  if (!integrities.length) return new Map<string, Verdict>();
  const prefixes = [...new Set(integrities.map((i) => i.slice(0, PREFIX_LENGTH)))];
  const { verdicts } = await api<{ verdicts: Known[] }>(
    SERVER,
    "/api/lookup",
    { prefixes },
    {},
    AbortSignal.timeout(LOOKUP_TIMEOUT_MS),
  );
  const wanted = new Set(integrities);
  const out = new Map<string, Verdict>();
  for (const k of verdicts) {
    if (!wanted.has(k.integrity) || k.rules < RULES_VERSION) continue;
    if (
      PUBLIC_KEY &&
      !(
        k.signature &&
        (await verifyVerdict(PUBLIC_KEY, k.integrity, k.verdict, k.rules, k.signature))
      )
    ) {
      log(
        `The server verdict for ${k.integrity.slice(0, 20)}… has no valid signature. Airlock does not use it.`,
      );
      continue;
    }
    out.set(k.integrity, k.verdict);
  }
  return out;
}

/** Wait for the browser. Show its progress. Give its report, or null when it failed or did not finish. */
async function waitForBrowser(id: string, url: string): Promise<Report | null> {
  log(`Scanning in your browser: ${url}`);
  const end = Date.now() + WAIT_MS;
  let shown = 0;
  let moved = Date.now();
  while (Date.now() < end) {
    const s = await api<Session>(SERVER, `/api/sessions/${id}`).catch(() => undefined);
    for (const step of s?.progress.slice(shown) ?? []) log(`  ${step}`);
    if ((s?.progress.length ?? shown) > shown) moved = Date.now();
    shown = s?.progress.length ?? shown;
    if (Date.now() - moved > STALL_MS) {
      log("The browser tab makes no progress. A browser slows a tab that is not visible.");
      return null;
    }
    if (s?.report) return s.report;
    if (s?.error) {
      log(`The browser could not scan: ${s.error}`);
      return null;
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
  log("The browser did not finish the scan.");
  return null;
}

export interface Checked {
  verdict: Verdict;
  url?: string;
}

/** Give each package a verdict: from the local cache, the server, or a new scan. */
export async function check(locked: LockedPackage[]): Promise<Checked> {
  const cache = readCache();
  const nested = process.env.AIRLOCK_NESTED === "1";
  const open = process.env.CI || nested ? "never" : (process.env.AIRLOCK_OPEN ?? "always");
  const packages: (SessionPackage & { file?: string; scanned?: string })[] = locked.map(
    ({ name, version, integrity, file, unchecked, ecosystem, hashes, spec }) => {
      const hit = [integrity, ...(hashes ?? [])].map((h) => cache[h]).find(Boolean);
      const known =
        hit && (hit.rules ?? 0) >= RULES_VERSION
          ? {
              verdict: hit.verdict,
              source: "local" as const,
              ...(hit.details && { details: hit.details }),
            }
          : {};
      return {
        name,
        version,
        integrity,
        ...(ecosystem && ecosystem !== "npm" && { ecosystem }),
        ...(hashes?.length && { hashes }),
        ...(spec && { spec }),
        ...(file && { file }),
        ...(unchecked && { unchecked }),
        ...known,
      };
    },
  );
  const registry = packages.filter(
    (p) => !p.file && !p.unchecked && (p.integrity || p.hashes || p.spec),
  );
  const reports: Report[] = [];

  let online = true;
  if (process.env.AIRLOCK_TRUST_SERVER !== "0") {
    try {
      const known = await serverVerdicts(
        registry.flatMap((p) => [p.integrity ?? "", ...(p.hashes ?? [])]).filter(Boolean),
      );
      for (const p of registry) {
        const verdict = [p.integrity ?? "", ...(p.hashes ?? [])]
          .map((h) => known.get(h))
          .find(Boolean);
        if (verdict) Object.assign(p, { verdict, source: "server" });
      }
    } catch (error) {
      online = false;
      log(
        `The server is not available (${SERVER}). ${error instanceof Error ? error.message : ""}`,
      );
    }
  }

  const norm = (name: string) => name.toLowerCase().replace(/[-_.]+/g, "-");
  const apply = (report: Report, list: (SessionPackage & { scanned?: string })[]) => {
    reports.push(report);
    for (const r of report.packages) {
      const p = list.find(
        (u) => norm(u.name) === norm(r.name) && (u.version === r.version || u.version === "local"),
      );
      if (!p) continue;
      p.scanned = r.integrity;
      const findings = r.findings.filter((f) => f.severity !== "info");
      const details = findings.length ? { findings, network: r.network } : undefined;
      Object.assign(p, { verdict: r.verdict, source: "local", ...(details && { details }) });
    }
  };
  const tarballs = packages.filter((p) => p.file && !p.unchecked && !p.verdict);
  const hints = registry.map(scanPackage);
  if (tarballs.length) {
    log(
      `Scanning ${tarballs.length} local tarball${tarballs.length === 1 ? "" : "s"} on this computer.`,
    );
    const { scanHere } = await import("../node.ts");
    const files: Record<string, Uint8Array> = {};
    const list = tarballs.map((p, i) => {
      const spec = `${LOCAL_DIR}/${i}.tgz`;
      files[spec] = readFileSync(p.file ?? "");
      return { spec, integrity: p.integrity };
    });
    apply(await scanHere({ packages: list, files, hints, onStep: (s) => log(`  ${s}`) }), tarballs);
  }

  const unknown = registry.filter((p) => !p.verdict);
  const checked = packages.length - unknown.length - packages.filter((p) => p.unchecked).length;
  const here = packages.filter((p) => p.unchecked !== "platform");
  log(`${packages.length} packages. ${checked} known. ${unknown.length} to scan.`);

  let session: NewSession | undefined;
  if (online && open !== "never") {
    const listed = packages.map(({ file, ...p }) => (file ? { ...p, integrity: undefined } : p));
    session = await api<NewSession>(SERVER, "/api/sessions", { packages: listed }).catch(
      (error) => {
        log(
          `Airlock could not make a report page: ${error instanceof Error ? error.message : error}`,
        );
        return undefined;
      },
    );
  }
  const url = session && `${SERVER}/s/${session.id}`;
  if (session && (open === "always" || unknown.length)) openBrowser(`${url}#key=${session.key}`);

  if (unknown.length) {
    let report = session ? await waitForBrowser(session.id, url ?? "") : null;
    if (!report) {
      log("The scan runs on this computer.");
      const { scanHere } = await import("../node.ts");
      report = await scanHere({
        packages: unknown.map(scanPackage),
        hints,
        onStep: (s) => log(`  ${s}`),
      });
    }
    apply(report, unknown);
    // A requirement that the scan resolved has no row of its own. It gets the verdict of the whole scan.
    for (const p of unknown) if (!p.verdict) p.verdict = report.verdict;
  }

  let dirty = false;
  for (const p of packages) {
    const key = p.integrity || p.scanned;
    if (p.verdict && key) {
      const prev = cache[key];
      const next = {
        name: p.name,
        version: p.version,
        verdict: p.verdict,
        rules: RULES_VERSION,
        ...(p.details && { details: p.details }),
      };
      if (
        !prev ||
        prev.verdict !== next.verdict ||
        prev.rules !== next.rules ||
        Boolean(prev.details) !== Boolean(next.details)
      ) {
        cache[key] = next;
        dirty = true;
      }
    }
  }
  if (dirty) writeCache(cache);
  for (const p of here.filter((p) => p.unchecked)) {
    log(`NOT CHECKED  ${p.name} (${p.unchecked === "git" ? "from Git" : "from a URL"})`);
  }
  for (const p of packages.filter((p) => p.verdict && p.verdict !== "clean")) {
    log(`${p.verdict?.toUpperCase()}  ${specOf(p)}`);
  }
  const verdicts = [
    // The package manager does not install a package for another platform, so it cannot harm this computer.
    ...here.map((p) => p.verdict ?? "review"),
    ...reports.map((r) => r.verdict),
  ];
  return { verdict: worst(verdicts), url };
}
