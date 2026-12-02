import type { EcosystemName } from "../core/ecosystems/types.ts";
/** A package in a lockfile. */
export interface LockedPackage {
  name: string;
  version: string;
  /** The npm hash. Empty when the lockfile has none (yarn berry): Airlock asks the registry. */
  integrity: string;
  /** For a local tarball: its path, from the directory of the lockfile. */
  file?: string;
  /**
   * Set when Airlock does not scan the package: it comes from Git or from a URL that is not the
   * registry, or it is for another platform and the package manager does not install it here.
   */
  unchecked?: "git" | "url" | "platform";
  /** Default npm. */
  ecosystem?: EcosystemName;
  /** PyPI: all hashes that the lockfile allows, as `sha256:<hex>`. */
  hashes?: string[];
  /** A requirement with no exact version. The scan resolves it. */
  spec?: string;
  /** Platform constraints from the lockfile (e.g. `os: ["darwin"]`, `cpu: ["arm64"]`). */
  os?: string[];
  cpu?: string[];
}

function matchesConstraint(list: string[] | undefined, actual: string): boolean {
  if (!list?.length) return true;
  const pos = list.filter((x) => !x.startsWith("!"));
  const neg = list.filter((x) => x.startsWith("!")).map((x) => x.slice(1));
  if (neg.includes(actual)) return false;
  return !pos.length || pos.includes(actual);
}

/** Whether a locked package's `os` and `cpu` fields allow installing it on a computer with one of `archs`. */
export function matchesPlatform(
  pkg: Pick<LockedPackage, "os" | "cpu">,
  platform: string = process.platform,
  archs: string[] = [process.arch],
): boolean {
  return matchesConstraint(pkg.os, platform) && archs.some((a) => matchesConstraint(pkg.cpu, a));
}

function yamlList(block: string, field: string): string[] | undefined {
  const inline = new RegExp(`^\\s+${field}:\\s*\\[([^\\]]+)\\]`, "m").exec(block)?.[1];
  if (inline) {
    const items = inline
      .split(",")
      .map((s) => s.trim().replace(/^['"]|['"]$/g, ""))
      .filter(Boolean);
    return items.length ? items : undefined;
  }
  const multi = new RegExp(`^\\s+${field}:\\s*\\n((?:\\s+-\\s+[^\\n]+\\n?)+)`, "m").exec(
    block,
  )?.[1];
  if (multi) {
    const items = multi
      .split("\n")
      .map((line) =>
        line
          .replace(/^\s*-\s+/, "")
          .trim()
          .replace(/^['"]|['"]$/g, ""),
      )
      .filter(Boolean);
    return items.length ? items : undefined;
  }
  return undefined;
}

const REGISTRIES = /^https:\/\/registry\.(npmjs\.org|yarnpkg\.com)\//;

const splitSpec = (spec: string) => {
  const at = spec.lastIndexOf("@");
  return at > 0 ? { name: spec.slice(0, at), version: spec.slice(at + 1) } : undefined;
};

/** What kind of source a resolved URL or version is. */
function sourceOf(ref = ""): Pick<LockedPackage, "file" | "unchecked"> {
  if (ref.startsWith("file:")) return { file: ref.slice(5) };
  if (
    /^(git\+|git:|github:|gitlab:|bitbucket:)|\.git(#|$)|^https:\/\/codeload\.github\.com\//.test(
      ref,
    )
  )
    return { unchecked: "git" };
  if (/^https?:\/\//.test(ref) && !REGISTRIES.test(ref)) return { unchecked: "url" };
  return {};
}

function unique(list: LockedPackage[]) {
  const seen = new Map<string, LockedPackage>();
  for (const p of list) seen.set(`${p.name}@${p.version}`, p);
  return [...seen.values()];
}

interface NpmEntry {
  name?: string;
  version?: string;
  integrity?: string;
  resolved?: string;
  link?: boolean;
  os?: string[];
  cpu?: string[];
  dependencies?: Record<string, NpmEntry>;
}

/** package-lock.json or npm-shrinkwrap.json, versions 1, 2 and 3. */
export function parseNpmLock(text: string): LockedPackage[] {
  const lock = JSON.parse(text) as {
    packages?: Record<string, NpmEntry>;
    dependencies?: Record<string, NpmEntry>;
  };
  const out: LockedPackage[] = [];
  const add = (name: string, e: NpmEntry) => {
    if (e.link || !e.version) return;
    const source = sourceOf(e.resolved ?? e.version);
    if (!e.integrity && !source.unchecked) return;
    out.push({
      name: e.name ?? name,
      version: e.version,
      integrity: e.integrity ?? "",
      ...source,
      ...(e.os?.length && { os: e.os }),
      ...(e.cpu?.length && { cpu: e.cpu }),
    });
  };
  if (lock.packages) {
    for (const [key, e] of Object.entries(lock.packages)) {
      const at = key.lastIndexOf("node_modules/");
      if (at >= 0) add(key.slice(at + 13), e);
    }
  } else {
    const walk = (deps: Record<string, NpmEntry> = {}) => {
      for (const [name, e] of Object.entries(deps)) {
        add(name, e);
        walk(e.dependencies);
      }
    };
    walk(lock.dependencies);
  }
  return unique(out);
}

/** pnpm-lock.yaml, versions 5, 6 and 9. */
export function parsePnpmLock(text: string): LockedPackage[] {
  const section = /^packages:\n([\s\S]*?)(?=^\S|$(?![\s\S]))/m.exec(text)?.[1] ?? "";
  return unique(
    section.split(/\n\s*\n/).flatMap((block) => {
      const key = /^ {2}'?\/?((?:@[^/\s]+\/)?[^@/'\s]+)[@/]([^'(\s]+)(?:\(.*\))?'?:\s*$/m.exec(
        block,
      );
      if (!key) return [];
      const [, name = "", ref = ""] = key;
      const integrity = /integrity: ([^,}\s]+)/.exec(block)?.[1] ?? "";
      const tarball = /tarball: ([^,}\s]+)/.exec(block)?.[1];
      const source = /type: git|repo:/.test(block)
        ? { unchecked: "git" as const }
        : sourceOf(tarball ?? ref);
      const os = yamlList(block, "os");
      const cpu = yamlList(block, "cpu");
      const platform = { ...(os && { os }), ...(cpu && { cpu }) };
      if (source.file) {
        const version = /^\s+version: '?([^'\s]+)/m.exec(block)?.[1] ?? "local";
        return integrity ? [{ name, version, integrity, file: source.file, ...platform }] : [];
      }
      if (source.unchecked) return [{ name, version: ref, integrity, ...source, ...platform }];
      return /^\d/.test(ref) && integrity ? [{ name, version: ref, integrity, ...platform }] : [];
    }),
  );
}

/** bun.lock (text, JSON with trailing commas). */
export function parseBunLock(text: string): LockedPackage[] {
  const lock = JSON.parse(text.replace(/,(\s*[}\]])/g, "$1")) as {
    packages?: Record<string, unknown[]>;
  };
  return unique(
    Object.values(lock.packages ?? {}).flatMap((entry) => {
      const spec = typeof entry[0] === "string" ? splitSpec(entry[0]) : undefined;
      if (!spec || spec.version.startsWith("workspace:")) return [];
      const integrity =
        entry.find((v): v is string => typeof v === "string" && /^sha\d+-/.test(v)) ?? "";
      const source = sourceOf(spec.version);
      if (source.unchecked) return [{ ...spec, integrity, ...source }];
      if (!integrity || spec.version.includes(":")) return [];
      if (!/[/\\]|\.t?gz$/.test(spec.version)) return [{ ...spec, integrity }];
      return [{ name: spec.name, version: "local", integrity, file: spec.version }];
    }),
  );
}

/** yarn.lock, classic (v1) or berry (v2 and later). */
export function parseYarnLock(text: string): LockedPackage[] {
  return unique(
    text.split(/\n\s*\n/).flatMap((block): LockedPackage[] => {
      const resolution = /^\s+resolution: "?((?:@[^/\s]+\/)?[^@\s"]+)@([^"\s]+)"?$/m.exec(block);
      if (resolution) {
        const [, name = "", ref = ""] = resolution;
        if (ref.startsWith("npm:")) return [{ name, version: ref.slice(4), integrity: "" }];
        const source = sourceOf(ref.replace(/^(https?:)/, "$1"));
        return source.unchecked ? [{ name, version: ref, integrity: "", ...source }] : [];
      }
      const key = /^"?((?:@[^/\s"]+\/)?[^@\s"]+)@/.exec(block);
      const version = /^\s+version "([^"]+)"$/m.exec(block);
      const resolved = /^\s+resolved "([^"]+)"$/m.exec(block)?.[1];
      const integrity = /^\s+integrity (\S+)$/m.exec(block)?.[1] ?? "";
      if (!key || !version) return [];
      const source = sourceOf(resolved);
      if (!integrity && !source.unchecked) return [];
      return [{ name: key[1] ?? "", version: version[1] ?? "", integrity, ...source }];
    }),
  );
}

const pypiName = (name: string) => name.toLowerCase().replace(/[-_.]+/g, "-");

/** requirements.txt: exact versions with their hashes. Other lines become requirements to resolve. */
export function parseRequirements(text: string): LockedPackage[] {
  const out: LockedPackage[] = [];
  for (const line of text.replace(/\\\n/g, " ").split("\n")) {
    const clean = line.replace(/(^|\s)#.*$/, "").trim();
    if (!clean || clean.startsWith("-")) continue;
    const req = clean.split(/\s+--/)[0]?.trim() ?? "";
    const hashes = [...clean.matchAll(/--hash[= ](sha256:[0-9a-f]{64})/g)].map((m) => m[1] ?? "");
    const exact = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?==([^\s;]+)/.exec(req);
    if (exact)
      out.push({
        ecosystem: "pypi",
        name: pypiName(exact[1] ?? ""),
        version: exact[2] ?? "",
        integrity: "",
        hashes,
      });
    else if (/^[A-Za-z0-9]/.test(req))
      out.push({ ecosystem: "pypi", name: req, version: "", integrity: "", spec: req });
  }
  return out;
}

/** uv.lock or poetry.lock: each [[package]] with its name, version and file hashes. */
export function parsePythonLock(text: string): LockedPackage[] {
  return text
    .split(/^\[\[package\]\]$/m)
    .slice(1)
    .flatMap((block): LockedPackage[] => {
      const name = /^name = "([^"]+)"/m.exec(block)?.[1];
      const version = /^version = "([^"]+)"/m.exec(block)?.[1];
      if (!name || !version || /^source = \{ (editable|virtual|directory|path) =/m.test(block))
        return [];
      const hashes = [
        ...new Set([...block.matchAll(/hash = "(sha256:[0-9a-f]{64})"/g)].map((m) => m[1] ?? "")),
      ];
      const git = /^source = \{ git =|^type = "git"/m.test(block);
      return [
        {
          ecosystem: "pypi",
          name: pypiName(name),
          version,
          integrity: "",
          hashes,
          ...(git && { unchecked: "git" as const }),
        },
      ];
    });
}

/** go.sum: each module with its h1 hash. Lines for go.mod files only are skipped. */
export function parseGoSum(text: string): LockedPackage[] {
  return unique(
    text.split("\n").flatMap((line): LockedPackage[] => {
      const [name, version, hash] = line.trim().split(/\s+/);
      if (!name || !version || !hash || version.endsWith("/go.mod")) return [];
      return [{ ecosystem: "go", name, version, integrity: hash }];
    }),
  );
}

/** Cargo.lock: the crates from crates.io, with their sha256 checksums. */
export function parseCargoLock(text: string): LockedPackage[] {
  return text.split("[[package]]").flatMap((block): LockedPackage[] => {
    const name = /^name = "([^"]+)"/m.exec(block)?.[1];
    const version = /^version = "([^"]+)"/m.exec(block)?.[1];
    const checksum = /^checksum = "([0-9a-f]{64})"/m.exec(block)?.[1];
    if (!name || !version) return [];
    if (/^source = "git\+/m.test(block))
      return [{ ecosystem: "cargo", name, version, integrity: "", unchecked: "git" }];
    return checksum ? [{ ecosystem: "cargo", name, version, integrity: `sha256:${checksum}` }] : [];
  });
}

/** Gemfile.lock: the gems from a gem server, with sha256 checksums when the lockfile has them. */
export function parseGemfileLock(text: string): LockedPackage[] {
  const checksums = new Map(
    [...text.matchAll(/^ {2}(\S+) \(([^)]+)\) sha256=([0-9a-f]{64})$/gm)].map((m) => [
      `${m[1]}@${m[2]}`,
      m[3],
    ]),
  );
  const gems = /^GEM\n[\s\S]*?^ {2}specs:\n([\s\S]*?)(?=^\S|$(?![\s\S]))/m.exec(text)?.[1] ?? "";
  return [...gems.matchAll(/^ {4}(\S+) \(([^)-]+)(?:-[^)]+)?\)$/gm)].map(
    ([, name = "", version = ""]) => {
      const sha = checksums.get(`${name}@${version}`);
      return { ecosystem: "gem" as const, name, version, integrity: sha ? `sha256:${sha}` : "" };
    },
  );
}
