import { spawnSync } from "node:child_process";
import {
  accessSync,
  constants,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { constants as os, tmpdir } from "node:os";
import { delimiter, isAbsolute, join, resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import type { Verdict } from "../core/report.ts";
import { check, HOME, log } from "./check.ts";
import {
  type LockedPackage,
  matchesPlatform,
  parseBunLock,
  parseNpmLock,
  parsePnpmLock,
} from "./lockfiles.ts";
import { MANAGERS } from "./managers.ts";
import { plan, type Tool } from "./plan.ts";
import { hostArchs, platformOverride } from "./platform.ts";

export const SHIMS = join(HOME, "bin");
const BLOCK: Verdict[] = ["malicious", "suspicious"];

/** The real program, from PATH without the Airlock shims. */
export function findReal(name: string): string {
  for (const dir of (process.env.PATH ?? "").split(delimiter)) {
    if (!dir || resolve(dir) === SHIMS) continue;
    try {
      accessSync(join(dir, name), constants.X_OK);
      return join(dir, name);
    } catch {}
  }
  throw new Error(`cannot find ${name} on PATH`);
}

const has = (name: string) => {
  try {
    return Boolean(findReal(name));
  } catch {
    return false;
  }
};

function runReal(tool: string, args: string[], env: Record<string, string> = {}) {
  const r = spawnSync(findReal(tool), args, { stdio: "inherit", env: { ...process.env, ...env } });
  if (r.status !== null) return r.status;
  return 128 + (r.signal ? (os.signals[r.signal] ?? 1) : 1);
}

/** Local tarballs with an absolute path. Directories and missing files are not tarballs. */
function withFiles(list: LockedPackage[], dir: string): LockedPackage[] {
  return list.flatMap((p) => {
    if (!p.file) return [p];
    const file = isAbsolute(p.file) ? p.file : join(dir, p.file);
    return existsSync(file) && statSync(file).isFile() ? [{ ...p, file }] : [];
  });
}

/** Resolve specs in a new temporary project, with no package code, and give its packages. */
function resolveSpecs(tool: Tool, specs: string[]): LockedPackage[] {
  const dir = mkdtempSync(join(tmpdir(), "airlock-"));
  try {
    writeFileSync(join(dir, "package.json"), '{"name":"airlock-check","private":true}');
    const npm = has("npm");
    const pm = npm ? "npm" : tool === "pnpm" || tool === "bun" ? tool : undefined;
    if (!pm) throw new Error("Airlock needs npm, pnpm or bun to resolve these packages.");
    const args =
      pm === "npm"
        ? [
            "install",
            "--package-lock-only",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
            "--force",
            ...specs,
          ]
        : ["add", "--lockfile-only", "--ignore-scripts", ...specs];
    const r = spawnSync(findReal(pm), args, { cwd: dir, stdio: ["ignore", "ignore", "inherit"] });
    if (r.status !== 0) throw new Error(`${pm} could not resolve ${specs.join(" ")}`);
    const lockfile = MANAGERS[pm].lockfile;
    const parse = { npm: parseNpmLock, pnpm: parsePnpmLock, bun: parseBunLock }[pm];
    return withFiles(parse(readFileSync(join(dir, lockfile), "utf8")), dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** The dependency specs in a package.json, for a project with no lockfile. */
function dependencySpecs(file: string) {
  const pkg = JSON.parse(readFileSync(file, "utf8"));
  const deps = { ...pkg.optionalDependencies, ...pkg.devDependencies, ...pkg.dependencies };
  return Object.entries(deps as Record<string, string>)
    .filter(([, range]) => !/^(workspace|link|file|portal):/.test(range))
    .map(([name, range]) => `${name}@${range}`);
}

async function confirm(question: string) {
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try {
    return /^y(es)?$/i.test((await rl.question(`airlock: ${question} [y/N] `)).trim());
  } finally {
    rl.close();
  }
}

/** Check the packages that a command will install or run, then run the command. */
export async function run(tool: Tool, args: string[]): Promise<number> {
  if (process.env.AIRLOCK_SKIP === "1") return runReal(tool, args);
  const p = plan(tool, args, process.cwd());
  if (p.kind === "pass") {
    if (p.note) log(p.note);
    return runReal(tool, args);
  }

  let locked: LockedPackage[];
  let restore = () => {};
  if (p.kind === "packages") {
    log(
      `Checking ${p.packages.length} package${p.packages.length === 1 ? "" : "s"} before ${tool} runs.`,
    );
    locked = p.packages;
  } else if (p.kind === "specs") {
    if (!p.specs.length) return runReal(tool, args);
    log(`Checking ${p.specs.join(" ")} before ${tool} runs.`);
    locked = resolveSpecs(tool, p.specs);
  } else {
    const m = MANAGERS[tool as keyof typeof MANAGERS];
    if (tool === "bun" && !p.lockfile && existsSync(join(p.root, "bun.lockb"))) {
      log(
        "Airlock cannot read bun.lockb. Run `bun install --save-text-lockfile` one time to make bun.lock.",
      );
      return 1;
    }
    const lockfile = p.lockfile ?? join(p.root, m.lockfile);
    const saved = [
      ...new Set([lockfile, join(p.base, "package.json"), join(p.root, "package.json")]),
    ].map((file) => ({
      file,
      data: existsSync(file) ? readFileSync(file) : undefined,
    }));
    restore = () => {
      for (const { file, data } of saved)
        data ? writeFileSync(file, data) : rmSync(file, { force: true });
    };
    const frozen =
      existsSync(lockfile) && (args.includes("--frozen-lockfile") || args.includes("--immutable"));
    if (p.resolve && !frozen) {
      log(`${tool} makes the lockfile. No package code runs.`);
      const extra = p.resolve.filter((flag) => !args.includes(flag));
      const r = spawnSync(findReal(tool), [...args, ...extra], {
        stdio: ["inherit", "ignore", "inherit"],
      });
      if (r.status !== 0) {
        restore();
        return r.status ?? 1;
      }
    }
    if (existsSync(lockfile)) {
      const parsed = withFiles(m.parse(readFileSync(lockfile, "utf8")), p.root);
      const why = platformOverride(args, [...new Set([p.base, p.root])]);
      const archs = hostArchs();
      locked = parsed.map((pkg) =>
        why || matchesPlatform(pkg, process.platform, archs)
          ? pkg
          : { ...pkg, unchecked: "platform" as const },
      );
      const skipped = locked.filter((pkg) => pkg.unchecked === "platform");
      if (why && parsed.some((pkg) => !matchesPlatform(pkg, process.platform, archs))) {
        log(`Airlock scans the packages for all platforms because of ${why}.`);
      }
      if (skipped.length) {
        const names = skipped.slice(0, 3).map((pkg) => pkg.name);
        const more = skipped.length > 3 ? ` and ${skipped.length - 3} more` : "";
        log(
          `Not scanned: ${skipped.length} package${skipped.length === 1 ? "" : "s"} for other platforms, which ${tool} does not install here (${names.join(", ")}${more}).`,
        );
      }
      const pkg = join(p.root, "package.json");
      if (!parsed.length && existsSync(pkg) && dependencySpecs(pkg).length) {
        restore();
        log(
          `Airlock cannot read ${lockfile}. It stopped the command. To run it anyway, set AIRLOCK_FORCE=1.`,
        );
        if (process.env.AIRLOCK_FORCE !== "1") return 1;
      }
    } else {
      const pkg = join(p.base, "package.json");
      const specs = existsSync(pkg) ? dependencySpecs(pkg) : [];
      if (!specs.length) return runReal(tool, args);
      log(`There is no ${m.lockfile}. Airlock resolves the dependencies itself.`);
      locked = resolveSpecs(tool, specs);
    }
  }

  const interrupt = () => {
    restore();
    process.exit(130);
  };
  process.on("SIGINT", interrupt);
  let result: Awaited<ReturnType<typeof check>>;
  try {
    result = await check(locked);
  } finally {
    process.off("SIGINT", interrupt);
  }
  log(`Verdict: ${result.verdict.toUpperCase()}${result.url ? `. Report: ${result.url}` : ""}`);
  const force = process.env.AIRLOCK_FORCE === "1";
  if (BLOCK.includes(result.verdict) && !force) {
    restore();
    log(`Airlock stopped the ${tool} command. To run it anyway, set AIRLOCK_FORCE=1.`);
    return 1;
  }
  const interactive = process.stdin.isTTY && !process.env.CI && process.env.AIRLOCK_NESTED !== "1";
  if (
    result.verdict === "review" &&
    interactive &&
    !force &&
    !(await confirm("Read the findings. Continue?"))
  ) {
    restore();
    return 1;
  }
  return runReal(tool, args, { AIRLOCK_NESTED: "1" });
}
