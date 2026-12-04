import { HOME, projectFiles, shQuote } from "../guest.ts";
import {
  gunzip,
  integrityOf,
  type ParsedTarEntry,
  readTar,
  type TarEntry,
  writeTar,
} from "../tar.ts";
import type { Ecosystem, Guest, Item, ScanPackage } from "./types.ts";

export const REGISTRY = "registry.npmjs.org";
const CONCURRENCY = 16;
const MAX_TRANSITIVE_DEPS = 400;
const NODE_GYP = "/usr/lib/node_modules/npm/node_modules/node-gyp/bin/node-gyp.js";
const EXACT_SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const SKIP_RANGE = /^(?:workspace|file|link|portal|git|git\+|github|gitlab|bitbucket|https?):/;
const dec = new TextDecoder();
const enc = new TextEncoder();

const isFile = (spec: string) => spec.startsWith("/") || spec.startsWith(".");

/** The package name in `name@version`, or undefined for a file. */
export function nameOf(spec: string): string | undefined {
  if (isFile(spec)) return undefined;
  const at = spec.lastIndexOf("@");
  return at > 0 ? spec.slice(0, at) : spec;
}

const unscoped = (name: string) => (name.includes("/") ? (name.split("/")[1] ?? name) : name);

interface Semver {
  major: number;
  minor: number;
  patch: number;
  pre: (number | string)[];
}

function parseSemver(v: string): Semver | undefined {
  const m = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$/.exec(v.trim());
  if (!m) return undefined;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    pre: m[4] ? m[4].split(".").map((p) => (/^\d+$/.test(p) ? Number(p) : p)) : [],
  };
}

function cmpSemver(a: Semver, b: Semver): number {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  if (!a.pre.length && !b.pre.length) return 0;
  if (!a.pre.length) return 1;
  if (!b.pre.length) return -1;
  for (let i = 0; i < Math.max(a.pre.length, b.pre.length); i++) {
    const x = a.pre[i];
    const y = b.pre[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (x === y) continue;
    if (typeof x === "number" && typeof y === "number") return x - y;
    if (typeof x === "number") return -1;
    if (typeof y === "number") return 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

function parsePartial(raw: string): {
  major?: number;
  minor?: number;
  patch?: number;
  pre: (number | string)[];
} {
  const cleaned = raw.trim().replace(/^v/, "").replace(/\+.*$/, "");
  const [core = "", preStr] = cleaned.split("-", 2);
  const parts = core.split(".");
  const num = (s: string | undefined) => (s && /^\d+$/.test(s) ? Number(s) : undefined);
  return {
    major: num(parts[0]),
    minor: num(parts[1]),
    patch: num(parts[2]),
    pre: preStr ? preStr.split(".").map((p) => (/^\d+$/.test(p) ? Number(p) : p)) : [],
  };
}

function matchClause(v: Semver, clause: string): boolean {
  const trimmed = clause.trim();
  if (!trimmed || trimmed === "*" || trimmed === "x" || trimmed === "X") return !v.pre.length;
  const hyphen = /^(\S+)\s+-\s+(\S+)$/.exec(trimmed);
  if (hyphen) {
    return matchClause(v, `>=${hyphen[1]}`) && matchClause(v, `<=${hyphen[2]}`);
  }
  const tokens = trimmed.replace(/([<>]=?|=|~|\^)\s+/g, "$1").split(/\s+/);
  let allowPre = false;
  for (const tok of tokens) {
    if (tok.includes("-")) {
      const p = parsePartial(tok.replace(/^[<>~^=]+/, ""));
      if (p.major === v.major && p.minor === v.minor && p.patch === v.patch) allowPre = true;
    }
  }
  if (v.pre.length && !allowPre) return false;

  for (const tok of tokens) {
    if (tok === "*" || tok === "x" || tok === "X") continue;
    const m = /^(>=|<=|>|<|=|\^|~)?(.+)$/.exec(tok);
    if (!m) return false;
    const op = m[1] ?? "";
    const p = parsePartial(m[2] ?? "");
    const maj = p.major ?? 0;
    const min = p.minor ?? 0;
    const pat = p.patch ?? 0;
    const base: Semver = { major: maj, minor: min, patch: pat, pre: p.pre };
    if (op === "^") {
      if (cmpSemver(v, base) < 0) return false;
      const upper: Semver =
        p.major === undefined
          ? { major: Number.MAX_SAFE_INTEGER, minor: 0, patch: 0, pre: [] }
          : maj > 0
            ? { major: maj + 1, minor: 0, patch: 0, pre: [] }
            : p.minor === undefined
              ? { major: 1, minor: 0, patch: 0, pre: [] }
              : min > 0
                ? { major: 0, minor: min + 1, patch: 0, pre: [] }
                : p.patch === undefined
                  ? { major: 0, minor: 1, patch: 0, pre: [] }
                  : { major: 0, minor: 0, patch: pat + 1, pre: [] };
      if (cmpSemver(v, upper) >= 0) return false;
    } else if (op === "~") {
      if (cmpSemver(v, base) < 0) return false;
      const upper: Semver =
        p.major === undefined
          ? { major: Number.MAX_SAFE_INTEGER, minor: 0, patch: 0, pre: [] }
          : p.minor === undefined
            ? { major: maj + 1, minor: 0, patch: 0, pre: [] }
            : { major: maj, minor: min + 1, patch: 0, pre: [] };
      if (cmpSemver(v, upper) >= 0) return false;
    } else if (op === ">=") {
      if (cmpSemver(v, base) < 0) return false;
    } else if (op === ">") {
      const target: Semver =
        p.minor === undefined
          ? { major: maj + 1, minor: 0, patch: 0, pre: [] }
          : p.patch === undefined
            ? { major: maj, minor: min + 1, patch: 0, pre: [] }
            : base;
      if (p.minor === undefined || p.patch === undefined) {
        if (cmpSemver(v, target) < 0) return false;
      } else if (cmpSemver(v, target) <= 0) {
        return false;
      }
    } else if (op === "<=") {
      if (p.minor === undefined) {
        if (v.major > maj) return false;
      } else if (p.patch === undefined) {
        if (v.major > maj || (v.major === maj && v.minor > min)) return false;
      } else if (cmpSemver(v, base) > 0) {
        return false;
      }
    } else if (op === "<") {
      if (cmpSemver(v, base) >= 0) return false;
    } else {
      if (p.major !== undefined && v.major !== p.major) return false;
      if (p.minor !== undefined && v.minor !== p.minor) return false;
      if (p.patch !== undefined && v.patch !== p.patch) return false;
      if (p.pre.length && cmpSemver(v, base) !== 0) return false;
    }
  }
  return true;
}

/** Check whether a semver version satisfies an npm range string. */
export function satisfies(version: string, range: string): boolean {
  const v = parseSemver(version);
  if (!v) return version === range.trim();
  const r = range.trim();
  if (!r || r === "*" || r === "latest") return !v.pre.length;
  return r.split("||").some((clause) => matchClause(v, clause));
}

function matchesGuestPlatform(list: string[] | undefined, actual: string): boolean {
  if (!list?.length) return true;
  const pos = list.filter((x) => !x.startsWith("!"));
  const neg = list.filter((x) => x.startsWith("!")).map((x) => x.slice(1));
  if (neg.includes(actual)) return false;
  return !pos.length || pos.includes(actual);
}

interface PackumentVersion {
  version: string;
  dist?: { tarball?: string; integrity?: string };
  os?: string[];
  cpu?: string[];
  libc?: string[];
}

/** Whether a version can install in the guest: Alpine Linux (musl) on arm64. */
const fitsGuest = (v: PackumentVersion | undefined) =>
  !v ||
  (matchesGuestPlatform(v.os, "linux") &&
    matchesGuestPlatform(v.cpu, "arm64") &&
    matchesGuestPlatform(v.libc, "musl"));

interface Packument {
  "dist-tags"?: Record<string, string>;
  versions?: Record<string, PackumentVersion>;
}

interface PkgJson {
  name?: string;
  version?: string;
  scripts?: Record<string, string>;
  bin?: string | Record<string, string>;
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
}

interface UnpackedPackage {
  name: string;
  version: string;
  got: string;
  entries: ParsedTarEntry[];
  pkg: PkgJson;
  hasBindingGyp: boolean;
  bins: Record<string, string>;
}

/** Run `fn` across `items` with bounded concurrency. */
async function mapLimit<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i] as T, i);
    }
  });
  await Promise.all(workers);
  return out;
}

/** Put the packages in groups where each name occurs one time, because one project holds one version of a name. */
function rounds(packages: ScanPackage[]) {
  const out: ScanPackage[][] = [];
  for (const p of packages) {
    const name = nameOf(p.spec);
    const round = out.find((r) => !name || !r.some((q) => nameOf(q.spec) === name));
    if (round) round.push(p);
    else out.push([p]);
  }
  return out;
}

function normalizeBins(name: string, bin: PkgJson["bin"]): Record<string, string> {
  if (!bin) return {};
  const raw = typeof bin === "string" ? { [unscoped(name)]: bin } : bin;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (!k || k.includes("/") || k.includes("..") || typeof v !== "string") continue;
    const clean = v.replace(/^\.\//, "");
    if (!clean || clean.includes("..")) continue;
    out[k] = clean;
  }
  return out;
}

function buildInstallCommand(
  project: string,
  pkgDir: string,
  name: string,
  version: string,
  scripts: Record<string, string> | undefined,
  hasBindingGyp: boolean,
): string | undefined {
  const pre = scripts?.preinstall?.trim();
  const inst = scripts?.install?.trim();
  const post = scripts?.postinstall?.trim();
  const gyp = hasBindingGyp && !pre && !inst;
  if (!pre && !inst && !post && !gyp) return undefined;

  const envPrefix = [
    `cd ${shQuote(pkgDir)}`,
    `export INIT_CWD=${shQuote(project)} PATH=${shQuote(`${project}/node_modules/.bin`)}:/usr/lib/node_modules/npm/node_modules/.bin:"$PATH" npm_package_name=${shQuote(name)} npm_package_version=${shQuote(version)} npm_config_nodedir=/usr`,
  ];
  const steps: string[] = [];
  const hook = (event: string, cmd: string) =>
    `npm_lifecycle_event=${event} npm_lifecycle_script=${shQuote(cmd)} sh -c ${shQuote(cmd)}`;
  if (pre) steps.push(hook("preinstall", pre));
  if (inst) steps.push(hook("install", inst));
  else if (gyp) {
    steps.push(`npm_lifecycle_event=install node ${shQuote(NODE_GYP)} rebuild`);
  }
  if (post) steps.push(hook("postinstall", post));
  return [...envPrefix, ...steps].join(" && ");
}

async function unpackTarball(
  tgz: Uint8Array,
  expectedIntegrity: string | undefined,
  fallbackName?: string,
  fallbackVersion?: string,
): Promise<{ got: string; mismatch: boolean; unpacked?: UnpackedPackage }> {
  const got = await integrityOf(tgz, expectedIntegrity);
  if (expectedIntegrity && got !== expectedIntegrity) {
    return { got, mismatch: true };
  }
  const tar = await gunzip(tgz);
  const rawEntries = readTar(tar);
  const entries: ParsedTarEntry[] = [];
  let pkg: PkgJson = {};
  let hasBindingGyp = false;

  for (const e of rawEntries) {
    const slash = e.path.indexOf("/");
    const stripped = slash >= 0 ? e.path.slice(slash + 1) : e.path;
    if (!stripped) continue;
    if (stripped === "package.json" && e.type === "file") {
      try {
        pkg = JSON.parse(dec.decode(e.data)) as PkgJson;
      } catch {}
    } else if (stripped === "binding.gyp" && e.type === "file") {
      hasBindingGyp = true;
    }
    entries.push({ ...e, path: stripped });
  }
  const name = pkg.name ?? fallbackName ?? "";
  const version = pkg.version ?? fallbackVersion ?? "";
  return {
    got,
    mismatch: false,
    unpacked: {
      name,
      version,
      got,
      entries,
      pkg,
      hasBindingGyp,
      bins: normalizeBins(name, pkg.bin),
    },
  };
}

function tarEntriesForPackage(
  unpacked: UnpackedPackage,
  installRelDir: string,
  binDir?: string,
): TarEntry[] {
  const binTargets = new Set(Object.values(unpacked.bins));
  const out: TarEntry[] = [];
  for (const e of unpacked.entries) {
    const mode = binTargets.has(e.path) ? e.mode | 0o111 : e.mode;
    out.push({
      path: `${installRelDir}/${e.path}`,
      type: e.type,
      mode,
      data: e.data,
      linkname: e.linkname,
    });
  }
  if (binDir) {
    for (const [binName, target] of Object.entries(unpacked.bins)) {
      const rel = installRelDir.startsWith("node_modules/")
        ? `../${installRelDir.slice("node_modules/".length)}/${target}`
        : `../${unpacked.name}/${target}`;
      out.push({
        path: `${binDir}/${binName}`,
        type: "symlink",
        mode: 0o777,
        linkname: rel,
      });
    }
  }
  return out;
}

export const npm: Ecosystem = {
  apk: ["nodejs", "nodejs-dev", "npm", "python3"],
  setup: `npm config set registry http://${REGISTRY}/ --location=global`,
  hosts: [REGISTRY],

  async download(guest: Guest, packages: ScanPackage[]) {
    const packumentCache = new Map<string, Promise<Packument>>();
    const tarballCache = new Map<string, Promise<Uint8Array>>();

    const fetchPackument = (name: string): Promise<Packument> => {
      let p = packumentCache.get(name);
      if (!p) {
        p = fetch(`https://${REGISTRY}/${name}`, {
          headers: { accept: "application/vnd.npm.install-v1+json" },
          signal: guest.signal,
        }).then(async (res) => {
          if (!res.ok) throw new Error(`HTTP ${res.status} for ${name}`);
          return (await res.json()) as Packument;
        });
        packumentCache.set(name, p);
      }
      return p;
    };

    const fetchBytes = (url: string): Promise<Uint8Array> => {
      let p = tarballCache.get(url);
      if (!p) {
        p = fetch(url, { signal: guest.signal }).then(async (res) => {
          if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
          return new Uint8Array(await res.arrayBuffer());
        });
        tarballCache.set(url, p);
      }
      return p;
    };

    const fetchTarball = async (
      name: string,
      rawVersion: string,
    ): Promise<{ version: string; bytes: Uint8Array }> => {
      if (EXACT_SEMVER.test(rawVersion)) {
        const directUrl = `https://${REGISTRY}/${name}/-/${unscoped(name)}-${rawVersion}.tgz`;
        try {
          return { version: rawVersion, bytes: await fetchBytes(directUrl) };
        } catch {}
      }
      const doc = await fetchPackument(name);
      const versions = doc.versions ?? {};
      const tagged = doc["dist-tags"]?.[rawVersion];
      const chosen =
        (tagged && versions[tagged]) ||
        versions[rawVersion] ||
        Object.values(versions)
          .filter((v) => satisfies(v.version, rawVersion))
          .sort((a, b) => {
            const sa = parseSemver(a.version);
            const sb = parseSemver(b.version);
            return sa && sb ? cmpSemver(sb, sa) : b.version.localeCompare(a.version);
          })[0];
      const url = chosen?.dist?.tarball;
      if (!chosen || !url) throw new Error(`No matching version of ${name}@${rawVersion}`);
      return { version: chosen.version, bytes: await fetchBytes(url) };
    };

    const hintVersions = new Map<string, Set<string>>();
    for (const h of [...(guest.hints ?? []), ...packages]) {
      const n = nameOf(h.spec);
      if (!n) continue;
      const v = h.spec.slice(n.length + 1);
      if (!EXACT_SEMVER.test(v)) continue;
      let set = hintVersions.get(n);
      if (!set) {
        set = new Set();
        hintVersions.set(n, set);
      }
      set.add(v);
    }

    const resolveDepVersion = async (
      depName: string,
      range: string,
      optional: boolean,
    ): Promise<string | undefined> => {
      if (SKIP_RANGE.test(range)) return undefined;
      const pick = EXACT_SEMVER.test(range)
        ? range
        : [...(hintVersions.get(depName) ?? [])]
            .filter((v) => satisfies(v, range))
            .sort((a, b) => {
              const sa = parseSemver(a);
              const sb = parseSemver(b);
              return sa && sb ? cmpSemver(sb, sa) : b.localeCompare(a);
            })[0];
      if (pick && !optional) return pick;
      // Optional dependencies are often binaries for one platform (esbuild, rollup, swc). The
      // abbreviated packument tells if a version fits the guest, so Airlock does not download the others.
      const doc = await fetchPackument(depName).catch((error) => {
        if (pick) return undefined;
        throw error;
      });
      if (pick) return !doc || fitsGuest(doc.versions?.[pick]) ? pick : undefined;
      const versions = Object.values(doc?.versions ?? {}).filter(
        (v) => satisfies(v.version, range) && (!optional || fitsGuest(v)),
      );
      versions.sort((a, b) => {
        const sa = parseSemver(a.version);
        const sb = parseSemver(b.version);
        return sa && sb ? cmpSemver(sb, sa) : b.version.localeCompare(a.version);
      });
      return versions[0]?.version;
    };

    const items: Item[] = [];
    for (const [r, list] of rounds(packages).entries()) {
      const projectName = r ? `app-${r}` : "app";
      const project = `${HOME}/projects/${projectName}`;
      guest.step(
        `Downloading ${list.length} npm package${list.length === 1 ? "" : "s"} without scripts`,
      );

      interface TargetResult {
        pkgSpec: ScanPackage;
        name: string;
        version: string;
        got?: string;
        error?: string;
        unpacked?: UnpackedPackage;
      }

      const targets = await mapLimit(list, CONCURRENCY, async (p): Promise<TargetResult> => {
        try {
          let bytes: Uint8Array;
          const fallbackName = nameOf(p.spec);
          let fallbackVersion = fallbackName ? p.spec.slice(fallbackName.length + 1) : "";
          if (isFile(p.spec)) {
            const local = guest.files?.[p.spec];
            if (local === undefined) {
              return {
                pkgSpec: p,
                name: p.spec,
                version: "",
                error: `Missing local file ${p.spec}`,
              };
            }
            bytes = typeof local === "string" ? enc.encode(local) : local;
          } else {
            if (!fallbackName) {
              return {
                pkgSpec: p,
                name: p.spec,
                version: "",
                error: `Invalid package spec ${p.spec}`,
              };
            }
            const fetched = await fetchTarball(fallbackName, fallbackVersion || "latest");
            bytes = fetched.bytes;
            fallbackVersion = fetched.version;
          }
          const res = await unpackTarball(bytes, p.integrity, fallbackName, fallbackVersion);
          if (res.mismatch) {
            return {
              pkgSpec: p,
              name: fallbackName ?? p.spec,
              version: fallbackVersion,
              got: res.got,
            };
          }
          const u = res.unpacked;
          if (!u?.name) {
            return {
              pkgSpec: p,
              name: fallbackName ?? p.spec,
              version: fallbackVersion,
              error: "Package has no name in package.json.",
            };
          }
          return { pkgSpec: p, name: u.name, version: u.version, got: res.got, unpacked: u };
        } catch (err) {
          const fallbackName = nameOf(p.spec) ?? p.spec;
          return {
            pkgSpec: p,
            name: fallbackName,
            version: fallbackName === p.spec ? "" : p.spec.slice(fallbackName.length + 1),
            error: err instanceof Error ? err.message : String(err),
          };
        }
      });

      // Track installed packages in node_modules (top-level and nested on version conflict).
      const topInstalled = new Map<string, string>();
      const unpackedEntries: TarEntry[] = [];
      for (const [fullPath, data] of Object.entries(projectFiles(project))) {
        unpackedEntries.push({ path: fullPath.slice(project.length + 1), data });
      }

      interface DepTask {
        parentRelDir: string;
        aliasName: string;
        realName: string;
        range: string;
        optional: boolean;
      }

      const enqueueDeps = (unpacked: UnpackedPackage, relDir: string, out: DepTask[]) => {
        const add = (deps: Record<string, string> | undefined, optional: boolean) => {
          for (const [aliasName, rawRange] of Object.entries(deps ?? {})) {
            if (SKIP_RANGE.test(rawRange)) continue;
            let realName = aliasName;
            let range = rawRange;
            if (range.startsWith("npm:")) {
              const aliased = range.slice(4);
              const parsed = nameOf(aliased);
              if (!parsed) continue;
              realName = parsed;
              range = aliased.slice(parsed.length + 1) || "latest";
            }
            out.push({ parentRelDir: relDir, aliasName, realName, range, optional });
          }
        };
        add(unpacked.pkg.dependencies, false);
        add(unpacked.pkg.optionalDependencies, true);
      };

      let wave: DepTask[] = [];
      for (const t of targets) {
        if (!t.unpacked) continue;
        topInstalled.set(t.name, t.version);
        const relDir = `node_modules/${t.name}`;
        unpackedEntries.push(...tarEntriesForPackage(t.unpacked, relDir, "node_modules/.bin"));
        enqueueDeps(t.unpacked, relDir, wave);
      }

      // Breadth-first parallel download of transitive dependencies not already present.
      const seenNested = new Set<string>();
      let extraCount = 0;
      while (wave.length && extraCount < MAX_TRANSITIVE_DEPS) {
        const nextWave: DepTask[] = [];
        const toFetch: { task: DepTask; targetRelDir: string; isTop: boolean }[] = [];

        for (const task of wave) {
          const existingTop = topInstalled.get(task.aliasName);
          if (
            existingTop !== undefined &&
            task.aliasName === task.realName &&
            satisfies(existingTop, task.range)
          ) {
            continue;
          }
          const isTop = existingTop === undefined;
          const targetRelDir = isTop
            ? `node_modules/${task.aliasName}`
            : `${task.parentRelDir}/node_modules/${task.aliasName}`;
          const key = `${targetRelDir}@${task.realName}@${task.range}`;
          if (seenNested.has(key)) continue;
          seenNested.add(key);
          toFetch.push({ task, targetRelDir, isTop });
          if (extraCount + toFetch.length >= MAX_TRANSITIVE_DEPS) break;
        }
        if (!toFetch.length) break;

        const fetchedDeps = await mapLimit(
          toFetch,
          CONCURRENCY,
          async ({ task, targetRelDir, isTop }) => {
            try {
              const version = await resolveDepVersion(task.realName, task.range, task.optional);
              if (!version) return undefined;
              const { bytes } = await fetchTarball(task.realName, version);
              const res = await unpackTarball(bytes, undefined, task.realName, version);
              if (!res.unpacked) return undefined;
              return { task, targetRelDir, isTop, version, unpacked: res.unpacked };
            } catch {
              return undefined;
            }
          },
        );

        for (const dep of fetchedDeps) {
          if (!dep) continue;
          extraCount++;
          if (dep.isTop) {
            if (topInstalled.has(dep.task.aliasName)) continue;
            topInstalled.set(dep.task.aliasName, dep.version);
          }
          unpackedEntries.push(
            ...tarEntriesForPackage(
              dep.unpacked,
              dep.targetRelDir,
              dep.isTop ? "node_modules/.bin" : undefined,
            ),
          );
          enqueueDeps(dep.unpacked, dep.targetRelDir, nextWave);
        }
        wave = nextWave;
      }

      if (unpackedEntries.length) {
        await guest.extract(project, writeTar(unpackedEntries));
      }

      for (const t of targets) {
        const u = t.unpacked;
        const pkgDir = `${project}/node_modules/${t.name}`;
        items.push({
          ...t.pkgSpec,
          ecosystem: "npm",
          name: t.name,
          version: t.version,
          project,
          got: t.got,
          error: t.error,
          install: u
            ? buildInstallCommand(
                project,
                pkgDir,
                t.name,
                t.version,
                u.pkg.scripts,
                u.hasBindingGyp,
              )
            : undefined,
          load: u
            ? `node --input-type=module -e ${shQuote(`await import(${JSON.stringify(t.name)})`)}`
            : undefined,
          bins: u
            ? Object.keys(u.bins).map((b) => `${shQuote(`./node_modules/.bin/${b}`)} --version`)
            : [],
        });
      }
    }
    return items;
  },
};
