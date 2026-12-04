import type { EcosystemName } from "./ecosystems/types.ts";
import type { NetEvent } from "./network.ts";
import type { Finding, Report, Verdict } from "./report.ts";

/** A package in a check. It has a verdict when a cache knows its hash. */
export interface SessionPackage {
  name: string;
  version: string;
  /** Default npm. */
  ecosystem?: EcosystemName;
  /** A requirement with no exact version, which the scan resolves. */
  spec?: string;
  /** More hashes that the lockfile allows. */
  hashes?: string[];
  integrity?: string;
  verdict?: Verdict;
  /** Where the verdict came from: the cache or a scan on the computer of the user, or the server. */
  source?: "local" | "server";
  /** Airlock does not scan this package: it comes from Git or from a URL, or it is for another platform. */
  unchecked?: "git" | "url" | "platform";
  /** What a scan on the computer of the user found. */
  details?: Details;
}

/** The findings and the network of one package. */
export interface Details {
  findings: Finding[];
  network: NetEvent[];
}

export interface Session {
  id: string;
  packages: SessionPackage[];
  /** The scan of the packages that had no verdict. */
  report: Report | null;
  /** The steps of the scan so far. */
  progress: string[];
  /** Why the browser could not finish the scan. */
  error: string | null;
  createdAt: string;
}

/** A new session. Only the holder of `key` can send its progress and its report. */
export interface NewSession extends Session {
  key: string;
}

/** A verdict from the trusted scanner. */
export interface Known {
  integrity: string;
  verdict: Verdict;
  rules: number;
  scannedAt: string;
  signature: string | null;
}

/** The characters of a hash that a lookup sends. The server gives all verdicts that start with them. */
export const PREFIX_LENGTH = 13;

/** The name of a package in the report: `name@version`. */
export const specOf = (p: { name: string; version: string }) => `${p.name}@${p.version}`;

/** What a scan needs for a package of a check. */
export const scanPackage = (p: SessionPackage) => ({
  ecosystem: p.ecosystem ?? "npm",
  spec: p.spec ?? (p.ecosystem === "pypi" ? `${p.name}==${p.version}` : specOf(p)),
  integrity: p.integrity,
  hashes: p.hashes,
});

/** Call the Airlock server. With `body`, it is a POST of JSON. */
export async function api<T>(
  server: string,
  path: string,
  body?: unknown,
  headers: Record<string, string> = {},
  signal?: AbortSignal,
): Promise<T> {
  const res = await fetch(new URL(path, server), {
    method: body === undefined ? "GET" : "POST",
    headers: { "content-type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal,
  });
  if (!res.ok) throw new Error(`${path}: HTTP ${res.status} ${await res.text()}`);
  return (await res.json()) as T;
}
