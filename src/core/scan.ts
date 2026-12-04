import type { KernelHandle, NetBackend } from "unkernel";
import { makeBait } from "./bait.ts";
import { cargo, gem, go, shell, vsix } from "./ecosystems/more.ts";
import { npm } from "./ecosystems/npm.ts";
import { pypi } from "./ecosystems/pypi.ts";
import type { Ecosystem, EcosystemName, Item, ScanPackage } from "./ecosystems/types.ts";
import {
  CI_ENV,
  ENV_TRAP_DIR,
  HOME,
  HOME_FILES,
  LOCAL_DIR,
  PRELOAD,
  preloadScript,
  projectFiles,
  RUNNER,
  RUNNER_SCRIPT,
  STEP_DIR,
  shQuote,
  stepEnv,
  TRACE_DIR,
  USER,
} from "./guest.ts";
import { PolicyNetwork } from "./network.ts";
import { buildFindings, type Finding, type PackageReport, type Report, worst } from "./report.ts";
import { ALPINE_CDN } from "./routes.ts";
import { type TarEntry, writeTar } from "./tar.ts";
import { DUMP_HEADER, parseDump, type Trace } from "./trace.ts";

export { nameOf, REGISTRY, satisfies } from "./ecosystems/npm.ts";
export type { EcosystemName, ScanPackage } from "./ecosystems/types.ts";
export { ALPINE_CDN } from "./routes.ts";
export { shQuote };

export interface BootSetup {
  apk: string[];
  setup: string[];
}

/** A file in a cached guest image. It holds the key of the image, so Airlock can find a damaged image. */
export const IMAGE_STAMP = "/etc/airlock-image";

/** The shell command that installs the tools and makes the user. A cached guest image runs it one time. */
export function toolsCommand({ apk, setup }: BootSetup): string {
  return [
    "v=$(cut -d. -f1,2 /etc/alpine-release)",
    `printf 'http://${ALPINE_CDN}/alpine/v%s/main\\nhttp://${ALPINE_CDN}/alpine/v%s/community\\n' $v $v > /etc/apk/repositories`,
    `apk add -q --no-cache ${apk.join(" ")}`,
    ...setup,
    `adduser -D -s /bin/sh -g 'Alex Rivera' ${USER}`,
  ].join(" && ");
}

export type BootResult =
  | KernelHandle
  | { vm: KernelHandle; prepared?: boolean; close?: () => void };

export interface ScanOptions {
  packages: ScanPackage[];
  /** Boots a guest that uses `net`, with this much memory. Node.js and the browser each give their own. */
  boot: (net: NetBackend, memoryMiB: number, prep: BootSetup) => Promise<BootResult>;
  /**
   * Where allowed traffic goes. It must answer `guestRoutes()` over plain HTTP, and connect to
   * the download hosts.
   */
  upstream: NetBackend;
  /** More hosts that package code may reach. "*" allows all. */
  allow?: string[];
  /** Files to put in the guest before the scan, by absolute path. */
  files?: Record<string, string | Uint8Array>;
  /** Already-known packages from the same lockfile, used as version hints for transitive deps. */
  hints?: ScanPackage[];
  /** How many days to move the clock before the second import. Default 30. */
  days?: number;
  onStep?: (step: string) => void;
  signal?: AbortSignal;
}

const ECOSYSTEMS: Record<EcosystemName, Ecosystem> = { npm, pypi, sh: shell, go, cargo, gem, vsix };

/**
 * Hosts that install scripts often download from. Package code may reach them, so that a
 * downloaded program runs in the scan and not first on the computer of the user.
 */
export const DOWNLOAD_HOSTS = [
  "github.com",
  "codeload.github.com",
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
  "raw.githubusercontent.com",
  "nodejs.org",
];

const SETUP_TIMEOUT = 15 * 60_000;
const SCRIPT_SECONDS = 600;
const IMPORT_SECONDS = 20;
const BIN_SECONDS = 20;
const IMPORT_BATCH_SIZE = 25;
const BATCH_OK = "__AIRLOCK_BATCH_OK__:";

interface Found extends Item {
  dir: string;
  ours: Set<string>;
  scriptResult?: StepResult;
  extraFindings?: Finding[];
}

/** The result of one traced step: the exit code ("timeout" when it did not stop), and its output. */
interface StepResult {
  exit: string;
  output: string;
}

/** A finding for the result of the install scripts, or undefined when they passed. */
function scriptFinding(result: StepResult | undefined): Finding | undefined {
  if (!result || result.exit === "0") return undefined;
  const output = result.output.trim().split("\n").slice(-6).join("\n").slice(-600);
  if (result.exit === "timeout") {
    return {
      severity: "medium",
      phase: "install",
      title: `The install script did not stop in ${SCRIPT_SECONDS} s`,
    };
  }
  if (/gyp ERR!|not found: make|g\+\+|cc: not found/.test(result.output)) {
    return {
      severity: "info",
      phase: "install",
      title: "Airlock cannot compile native code, thus the build stopped",
      detail: output,
    };
  }
  return {
    severity: "medium",
    phase: "install",
    title: "The install script failed in Airlock",
    detail: `Exit code ${result.exit}. ${output}`.trim(),
  };
}

/** Scan npm packages in a new guest with fake secrets, and report what each one did. */
export async function scan(opts: ScanOptions): Promise<Report> {
  const startedAt = new Date();
  const days = opts.days ?? 30;
  const step = opts.onStep ?? (() => {});
  const bait = makeBait(HOME);
  const net = new PolicyNetwork(opts.upstream, bait.tokens);
  const env = stepEnv(bait.env);
  const signal = (ms: number) =>
    AbortSignal.any([AbortSignal.timeout(ms), ...(opts.signal ? [opts.signal] : [])]);

  const groups = new Map<EcosystemName, ScanPackage[]>();
  for (const p of opts.packages) {
    const name = p.ecosystem ?? "npm";
    groups.set(name, [...(groups.get(name) ?? []), p]);
  }
  const used = [...groups.keys()].map((n) => ECOSYSTEMS[n]);
  const apk = ["strace", "curl", "su-exec", ...new Set(used.flatMap((e) => e.apk))];
  const setup = used.flatMap((e) => (e.setup ? [e.setup] : []));

  // The root file system is in memory. The Go and Rust tool chains need more space.
  const big = opts.packages.some((p) => p.ecosystem === "go" || p.ecosystem === "cargo");
  step("Starting Linux");
  const booted = await opts.boot(net, big ? 3072 : 1024, { apk, setup });
  const vm = "vm" in booted ? booted.vm : booted;
  const prepared = "vm" in booted && Boolean(booted.prepared);
  const closeBoot = "vm" in booted ? booted.close : undefined;
  try {
    const sh = async (what: string, cmd: string, input?: string | Uint8Array, user = "root") => {
      const r = await vm.exec("sh", ["-c", cmd], { user, input, signal: signal(SETUP_TIMEOUT) });
      if (r.exitCode !== 0)
        throw new Error(`${what} failed: ${(r.stderr || r.stdout).slice(-2000)}`);
      return r;
    };
    const write = (path: string, data: string | Uint8Array, mode = "644") => {
      const q = shQuote(path);
      return sh(
        `Writing ${path}`,
        `mkdir -p "$(dirname ${q})" && cat > ${q} && chmod ${mode} ${q}`,
        data,
      );
    };
    const extract = async (dir: string, tar: Uint8Array) => {
      const q = shQuote(dir);
      await sh(
        `Extracting ${dir}`,
        `mkdir -p ${q} && tar -xf - -C ${q} && chown -R ${USER}:${USER} ${q}`,
        tar,
      );
    };
    /** Run one traced step as the user, and give its output with the exit code on the last line. */
    const runTraced = async (
      dir: string,
      phase: string,
      project: string,
      cmd: string,
      seconds: number,
      extra: Record<string, string> = {},
      ours?: Set<string>,
    ): Promise<StepResult> => {
      net.phase = `${dir}/${phase}`;
      const id = `${dir}-${phase}`;
      const script = `${STEP_DIR}/${id}.sh`;
      ours?.add(script);
      const body = `cd ${shQuote(project)} || exit 1\n${cmd}\necho $? > ${STEP_DIR}/${id}.exit\n`;
      const args = [
        RUNNER,
        `${TRACE_DIR}/${dir}/${phase}`,
        script,
        `${STEP_DIR}/${id}.exit`,
        String(seconds),
      ];
      try {
        const r = await vm.exec("sh", args, {
          user: "root",
          env: { ...env, ...extra },
          input: body,
          signal: signal((seconds + 30) * 1000),
        });
        const lines = r.stdout.trimEnd().split("\n");
        const exit = lines.pop() ?? "timeout";
        return { exit, output: `${lines.join("\n")}\n${r.stderr}` };
      } catch (error) {
        opts.signal?.throwIfAborted();
        return { exit: "timeout", output: String(error) };
      } finally {
        net.phase = "idle";
      }
    };
    const traced = (
      f: Found,
      phase: string,
      cmd: string,
      seconds: number,
      extra: Record<string, string> = {},
    ) => runTraced(f.dir, phase, f.project, cmd, seconds, extra, f.ours);

    if (!prepared) {
      step("Installing tools");
      await sh(
        "Setup",
        `${toolsCommand({ apk, setup })} && hostname devbox && echo devbox > /etc/hostname`,
      );
    }

    const toTarPath = (p: string) => p.replace(/^\/+/, "");
    const baitEntries: TarEntry[] = Object.entries(bait.files).map(([path, data]) => ({
      path: toTarPath(path),
      data,
      mode: 0o600,
    }));
    const baitTar = writeTar(baitEntries);
    const setupTar = writeTar([
      { path: toTarPath(RUNNER), data: RUNNER_SCRIPT, mode: 0o700 },
      { path: toTarPath(PRELOAD), data: preloadScript(Object.keys(bait.env)), mode: 0o644 },
      ...Object.entries({ ...HOME_FILES, ...opts.files }).map(([path, data]) => ({
        path: toTarPath(path),
        data,
        mode: 0o644,
      })),
      ...baitEntries,
    ]);
    await sh(
      "Guest files",
      [
        ...(prepared
          ? [`rm -f ${IMAGE_STAMP}`, "hostname devbox && echo devbox > /etc/hostname"]
          : []),
        `mkdir -p ${TRACE_DIR} ${STEP_DIR} ${ENV_TRAP_DIR} ${LOCAL_DIR}`,
        `chmod 700 ${TRACE_DIR} && chmod 1777 ${STEP_DIR}`,
        "tar -xf - -C /",
        `chown -R ${USER}:${USER} ${HOME} ${LOCAL_DIR}`,
      ].join(" && "),
      setupTar,
    );

    const guest = {
      sh,
      write: (path: string, data: string) => write(path, data),
      extract,
      user: (cmd: string, extra: Record<string, string> = {}) =>
        vm.exec("sh", ["-c", cmd], {
          user: USER,
          env: { HOME, ...extra },
          signal: signal(SETUP_TIMEOUT),
        }),
      watched: Object.keys(bait.env),
      files: opts.files,
      hints: opts.hints,
      signal: opts.signal,
      step,
      async project(name: string, files: Record<string, string> = {}) {
        const dir = `${HOME}/projects/${name}`;
        const all = {
          ...projectFiles(dir),
          ...Object.fromEntries(Object.entries(files).map(([f, d]) => [`${dir}/${f}`, d])),
        };
        const entries: TarEntry[] = Object.entries(all).map(([path, data]) => ({
          path: path.slice(dir.length + 1),
          data,
          mode: 0o644,
        }));
        await extract(dir, writeTar(entries));
        return dir;
      },
    };
    const newFound = (item: Item): Found => ({
      ...item,
      dir: String(found.length),
      ours: new Set(),
    });
    const found: Found[] = [];
    net.allow = new Set([
      ...used.flatMap((e) => e.hosts),
      ...DOWNLOAD_HOSTS,
      ...(opts.allow ?? []),
    ]);
    for (const [name, list] of groups) {
      const eco = ECOSYSTEMS[name];
      let packages = list;
      const resolve = eco.resolve?.(list);
      if (resolve) {
        // Resolving can build source packages, which runs their code. Trace it as one step.
        step(`Resolving ${name} requirements`);
        const item = newFound({
          spec: "resolve",
          ecosystem: name,
          name: `${name} resolve`,
          version: list.map((p) => p.spec).join(" "),
          project: HOME,
          bins: [],
        });
        found.push(item);
        item.scriptResult = await traced(item, "install", resolve.cmd, SCRIPT_SECONDS);
        const text = await vm.exec("cat", [resolve.file], { user: "root" });
        const resolved = text.exitCode === 0 ? resolve.read(text.stdout) : [];
        // Keep the exact requirements, and add what the resolver chose for the others.
        const exact = list.filter((p) => p.spec.includes("==") || p.spec.startsWith("/"));
        packages = [...new Map([...exact, ...resolved].map((p) => [p.spec, p])).values()];
      }
      net.phase = "setup";
      for (const it of await eco.download(guest, packages)) found.push(newFound(it));
    }
    const scanned = found.filter((f) => !f.error && f.spec !== "resolve");

    for (const f of scanned.filter((f) => f.install)) {
      step(`Running the install step of ${f.name}`);
      f.scriptResult = await traced(f, "install", f.install ?? "", SCRIPT_SECONDS);
    }

    let batchSeq = 0;
    const inspectBatch = async (
      batchDir: string,
      phase: string,
      ours: Set<string>,
      res: StepResult,
      expectedCount: number,
    ): Promise<{ clean: boolean; findings: Finding[] }> => {
      const batchPhase = `${batchDir}/${phase}`;
      const batchNet = net.events
        .filter((e) => e.phase === batchPhase)
        .map((e) => ({ ...e, phase }));
      const dump = await sh(
        "Batch trace",
        `cd ${TRACE_DIR} && for f in ${batchDir}/${phase}*; do [ -f "$f" ] && echo "${DUMP_HEADER} $f" && cat "$f"; done; true`,
      );
      const parsed = parseDump(dump.stdout);
      const trace: Trace = {
        procs: parsed.procs.map((e) => ({ ...e, phase })),
        files: parsed.files.map((e) => ({ ...e, phase })),
        forks: parsed.forks.map((e) => ({ ...e, phase })),
      };
      const { findings } = buildFindings({ bait, network: batchNet, trace, ours });
      if (batchNet.length > 0 || findings.length > 0) return { clean: false, findings };
      if (res.exit !== "0" || !res.output.includes(`${BATCH_OK}${expectedCount}`)) {
        return { clean: false, findings: [] };
      }
      // Any subprocess spawned beyond our wrapper sh and node itself requires individual attribution.
      let nodeCount = 0;
      for (const p of trace.procs) {
        const prog = p.argv[0]?.split("/").pop() ?? "";
        if (prog === "su-exec" || prog === "strace" || p.argv.some((a) => ours.has(a))) continue;
        if (prog === "node") {
          nodeCount++;
          if (nodeCount > 1) return { clean: false, findings: [] };
          continue;
        }
        return { clean: false, findings: [] };
      }
      // Any filesystem write outside /dev and STEP_DIR requires individual attribution.
      for (const f of trace.files) {
        if (f.ok && f.write && !f.path.startsWith("/dev/") && !f.path.startsWith(`${STEP_DIR}/`)) {
          return { clean: false, findings: [] };
        }
      }
      return { clean: true, findings: [] };
    };

    const runImportBatch = async (
      batch: Found[],
      phase: string,
      label: string,
      extra: Record<string, string>,
      parentFindings = false,
    ): Promise<boolean> => {
      if (batch.length === 0) return false;
      if (batch.length === 1) {
        const f = batch[0] as Found;
        step(`${label} ${f.name}`);
        const res = await traced(f, phase, f.load ?? "", IMPORT_SECONDS, extra);
        if (!parentFindings) return false;
        const single = await inspectBatch(f.dir, phase, f.ours, res, 1);
        return single.findings.length > 0;
      }
      const project = (batch[0] as Found).project;
      const batchDir = `_b${batchSeq++}`;
      const ours = new Set<string>();
      const names = batch.map((f) => f.name);
      step(`${label} ${batch.length} packages`);
      const harness = [
        "const __origEnv = process.env;",
        "const __write = process.stdout.write.bind(process.stdout);",
        `const __pkgs = ${JSON.stringify(names)};`,
        "let __ok = 0;",
        "for (const __n of __pkgs) {",
        "  try { await import(__n); } catch {}",
        "  if (process.env !== __origEnv) process.exit(99);",
        "  __ok++;",
        "}",
        `__write(${JSON.stringify(BATCH_OK)} + __ok + "\\n");`,
      ].join("\n");
      const cmd = `node --input-type=module -e ${shQuote(harness)}`;
      const seconds = Math.min(120, Math.max(IMPORT_SECONDS, batch.length * 4));
      const res = await runTraced(batchDir, phase, project, cmd, seconds, extra, ours);
      const checked = await inspectBatch(batchDir, phase, ours, res, batch.length);

      // Remove batch trace files & batch network events so they never leak into final report.
      const batchPhase = `${batchDir}/${phase}`;
      for (let i = net.events.length - 1; i >= 0; i--) {
        if (net.events[i]?.phase === batchPhase) net.events.splice(i, 1);
      }
      await sh("Clean batch trace", `rm -rf ${TRACE_DIR}/${batchDir}`);

      if (checked.clean) return false;
      // Restore bait files in case a package in the batch modified or deleted them, then binary-split.
      await sh("Restore bait", `tar -xf - -C / && chown -R ${USER}:${USER} ${HOME}`, baitTar);
      const mid = Math.ceil(batch.length / 2);
      const hasFindings = parentFindings || checked.findings.length > 0;
      const leftFound = await runImportBatch(batch.slice(0, mid), phase, label, extra, hasFindings);
      const rightFound = await runImportBatch(batch.slice(mid), phase, label, extra, hasFindings);
      // Fail closed: if a one-shot package triggered findings in the batch but neither split reproduced them, keep them.
      if (checked.findings.length > 0 && !leftFound && !rightFound) {
        for (const f of batch) f.extraFindings = [...(f.extraFindings ?? []), ...checked.findings];
        return true;
      }
      return leftFound || rightFound;
    };

    const imports = async (phase: string, label: string, extra: Record<string, string> = {}) => {
      const loadable = scanned.filter((f) => f.load);
      const npmByProject = new Map<string, Found[]>();
      const other: Found[] = [];
      for (const f of loadable) {
        if (f.ecosystem === "npm") {
          const list = npmByProject.get(f.project) ?? [];
          list.push(f);
          npmByProject.set(f.project, list);
        } else {
          other.push(f);
        }
      }
      for (const list of npmByProject.values()) {
        for (let i = 0; i < list.length; i += IMPORT_BATCH_SIZE) {
          await runImportBatch(list.slice(i, i + IMPORT_BATCH_SIZE), phase, label, extra);
        }
      }
      for (const f of other) {
        step(`${label} ${f.name}`);
        await traced(f, phase, f.load ?? "", IMPORT_SECONDS, extra);
      }
    };
    await imports("load", "Importing");
    for (const f of scanned) {
      for (const [i, bin] of f.bins.entries()) {
        step(`Running the programs of ${f.name}`);
        await traced(f, i ? `bin${i}` : "bin", bin, BIN_SECONDS);
      }
    }
    step(`Moving the clock ${days} days forward`);
    await sh("Clock change", `date -s @$(( $(date +%s) + ${days * 86400} ))`);
    await imports("later", "Importing again, as in CI:", CI_ENV);

    step("Reading the traces");
    const dump = await sh(
      "Trace dump",
      `cd ${TRACE_DIR} && for f in */*; do [ -f "$f" ] && echo "${DUMP_HEADER} $f" && cat "$f"; done; true`,
    );
    const trace = parseDump(dump.stdout);
    const packages = found.map((f): PackageReport => {
      const prefix = `${f.dir}/`;
      const mine = <T extends { phase: string }>(list: T[]) =>
        list
          .filter((e) => e.phase.startsWith(prefix))
          .map((e) => ({ ...e, phase: e.phase.slice(prefix.length) }));
      const own: Trace = {
        procs: mine(trace.procs),
        files: mine(trace.files),
        forks: mine(trace.forks),
      };
      const network = mine(net.events);
      const extra: Finding[] = [...(f.extraFindings ?? [])];
      if (f.error) {
        extra.push({
          severity: "medium",
          phase: "download",
          title: "Airlock could not scan this package",
          detail: f.error,
        });
      } else if (f.integrity && f.integrity !== f.got) {
        extra.push({
          severity: "critical",
          phase: "download",
          title: "The registry sent a file with a different hash",
          detail: `Expected ${f.integrity}. Got ${f.got}.`,
        });
      }
      const script = scriptFinding(f.scriptResult);
      if (script) extra.push(script);
      return {
        spec: f.spec,
        ecosystem: f.ecosystem,
        name: f.name,
        version: f.version,
        integrity: f.got,
        expected: f.integrity,
        ...(f.error && { error: f.error }),
        ...buildFindings({ bait, network, trace: own, ours: f.ours, extra }),
        network,
      };
    });
    return {
      verdict: worst(packages.map((p) => p.verdict)),
      packages,
      bait: bait.tokens.map(({ label, where }) => ({ label, where })),
      days,
      startedAt: startedAt.toISOString(),
      seconds: Math.round((Date.now() - startedAt.getTime()) / 1000),
      output: "",
    };
  } finally {
    await vm.stop().catch(() => {});
    closeBoot?.();
  }
}
