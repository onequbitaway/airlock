import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { availableParallelism, homedir } from "node:os";
import { join } from "node:path";
import { Worker } from "node:worker_threads";
import {
  bundledBoot,
  bundledKernelUrl,
  createImageFromKwsparse,
  createKernel,
  defaultCacheDir,
  directBackend,
  fetchDistro,
  fetchRoutes,
  openDisk,
} from "unkernel";
import { npm } from "./core/ecosystems/npm.ts";
import { USER } from "./core/guest.ts";
import { type Report, worst } from "./core/report.ts";
import { ALPINE_CDN, guestRoutes } from "./core/routes.ts";
import { type BootSetup, type ScanOptions, scan } from "./core/scan.ts";

const IMAGE_SCHEMA = 1;
const MIN_SHARD_SIZE = 25;
const require = createRequire(import.meta.url);
const unkernelVersion: string = (require("unkernel/package.json") as { version: string }).version;

let compiledKernel: Promise<WebAssembly.Module> | undefined;

function getKernelModule(): Promise<WebAssembly.Module> {
  if (!compiledKernel) {
    compiledKernel = WebAssembly.compile(new Uint8Array(readFileSync(bundledKernelUrl)));
  }
  return compiledKernel;
}

/** Fast path for the pinned Alpine image: skip GitHub distros.json once cached locally. */
export async function getAlpineDistro(): Promise<string> {
  if (!process.env.UNKERNEL_RELEASE_URL) {
    const cached = join(defaultCacheDir(), `v${unkernelVersion}`, "alpine.erofs");
    try {
      if (statSync(cached).size > 0) return cached;
    } catch {}
  }
  return fetchDistro("alpine");
}

function imageDir() {
  const home = process.env.AIRLOCK_HOME ?? join(homedir(), ".airlock");
  return join(home, "images");
}

function imagePathFor(distro: string, prep: BootSetup): string {
  const alpineSize = statSync(distro).size;
  const key = createHash("sha256")
    .update(
      JSON.stringify({
        schema: IMAGE_SCHEMA,
        unkernel: unkernelVersion,
        alpineSize,
        apk: [...prep.apk].sort(),
        setup: prep.setup,
      }),
    )
    .digest("hex")
    .slice(0, 16);
  return join(imageDir(), `alpine-${key}.img`);
}

interface ClosableDisk {
  close?: () => void;
}

/**
 * Prepare (once) a persistent ext4 kwdata image with the ecosystem's Alpine packages installed.
 * Scans open it with `{ snapshot: true }` (copy-on-write in RAM), so boots take ~20 ms and every
 * scan starts from a clean slate.
 */
async function ensurePreparedDisk(
  distro: string,
  kernel: WebAssembly.Module,
  prep: BootSetup,
  onStep?: (step: string) => void,
  signal?: AbortSignal,
): Promise<string | undefined> {
  if (process.env.AIRLOCK_NO_IMAGE_CACHE === "1") return undefined;
  const imgPath = imagePathFor(distro, prep);
  if (existsSync(imgPath)) return imgPath;

  const dir = imageDir();
  mkdirSync(dir, { recursive: true });
  const tmp = `${imgPath}.${process.pid}.${Date.now()}.tmp`;
  let disk: (Awaited<ReturnType<typeof openDisk>> & ClosableDisk) | undefined;
  let vm: Awaited<ReturnType<typeof createKernel>> | undefined;
  try {
    const datadisk = bundledBoot(kernel).datadisk;
    if (!datadisk) return undefined;
    onStep?.("Preparing cached Linux image (first run only)");
    await createImageFromKwsparse(tmp, datadisk);
    disk = await openDisk(tmp);
    const net = fetchRoutes(directBackend(), guestRoutes());
    vm = await createKernel({ kernel, distro, net, disks: [disk], memoryMiB: 1024 });
    const cmd = [
      "v=$(cut -d. -f1,2 /etc/alpine-release)",
      `printf 'http://${ALPINE_CDN}/alpine/v%s/main\\nhttp://${ALPINE_CDN}/alpine/v%s/community\\n' $v $v > /etc/apk/repositories`,
      `apk add -q --no-cache ${prep.apk.join(" ")}`,
      ...prep.setup,
      `adduser -D -s /bin/sh -g 'Alex Rivera' ${USER}`,
    ].join(" && ");
    const r = await vm.exec("sh", ["-c", cmd], {
      user: "root",
      signal: signal ?? AbortSignal.timeout(15 * 60_000),
    });
    if (r.exitCode !== 0) {
      throw new Error(`Image setup failed: ${(r.stderr || r.stdout).slice(-1000)}`);
    }
    await vm.sync();
    await vm.stop();
    vm = undefined;
    disk.close?.();
    disk = undefined;
    renameSync(tmp, imgPath);
    return imgPath;
  } catch {
    await vm?.stop().catch(() => {});
    disk?.close?.();
    rmSync(tmp, { force: true });
    return undefined;
  }
}

export interface DirectScanOptions extends Omit<ScanOptions, "boot" | "upstream"> {
  distro?: string;
  kernel?: WebAssembly.Module;
  preparedDisk?: string;
}

/** Run a scan in this thread (used both directly and inside parallel scan workers). */
export async function scanInThread(opts: DirectScanOptions): Promise<Report> {
  const [distro, kernel] = await Promise.all([
    opts.distro ? Promise.resolve(opts.distro) : getAlpineDistro(),
    opts.kernel ? Promise.resolve(opts.kernel) : getKernelModule(),
  ]);
  return scan({
    ...opts,
    boot: async (net, memoryMiB, prep) => {
      const imgPath =
        opts.preparedDisk ??
        (await ensurePreparedDisk(distro, kernel, prep, opts.onStep, opts.signal));
      if (imgPath) {
        const cow = (await openDisk(imgPath, { snapshot: true })) as Awaited<
          ReturnType<typeof openDisk>
        > &
          ClosableDisk;
        try {
          const vm = await createKernel({ kernel, distro, net, disks: [cow], memoryMiB });
          return { vm, prepared: true, close: () => cow.close?.() };
        } catch {
          cow.close?.();
        }
      }
      const vm = await createKernel({ kernel, distro, net, memoryMiB });
      return { vm, prepared: false };
    },
    upstream: fetchRoutes(directBackend(), guestRoutes()),
  });
}

function workerCount(packageCount: number): number {
  const env = process.env.AIRLOCK_WORKERS;
  if (env !== undefined) {
    const n = Number.parseInt(env, 10);
    return Number.isFinite(n) && n >= 1 ? Math.min(n, packageCount) : 1;
  }
  if (packageCount < MIN_SHARD_SIZE * 2) return 1;
  const max = Math.min(4, Math.max(1, Math.floor(availableParallelism() / 2)));
  return Math.min(max, Math.ceil(packageCount / MIN_SHARD_SIZE));
}

function runShardWorker(
  workerUrl: URL,
  data: {
    distro: string;
    kernel: WebAssembly.Module;
    preparedDisk?: string;
    packages: ScanOptions["packages"];
    hints?: ScanOptions["hints"];
    allow?: string[];
    days?: number;
  },
  onStep?: (step: string) => void,
  signal?: AbortSignal,
): Promise<Report> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(workerUrl, { workerData: data });
    const onAbort = () => {
      worker.terminate().catch(() => {});
      reject(signal?.reason ?? new Error("Aborted"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
    let done = false;
    worker.on(
      "message",
      (
        msg:
          | { type: "step"; step: string }
          | { type: "done"; report: Report }
          | { type: "error"; message: string },
      ) => {
        if (msg.type === "step") onStep?.(msg.step);
        else if (msg.type === "done") {
          done = true;
          signal?.removeEventListener("abort", onAbort);
          resolve(msg.report);
        } else if (msg.type === "error") {
          done = true;
          signal?.removeEventListener("abort", onAbort);
          reject(new Error(msg.message));
        }
      },
    );
    worker.on("error", (err) => {
      if (!done) {
        done = true;
        signal?.removeEventListener("abort", onAbort);
        reject(err);
      }
    });
    worker.on("exit", (code) => {
      if (!done) {
        done = true;
        signal?.removeEventListener("abort", onAbort);
        reject(new Error(`Scan worker exited with code ${code}`));
      }
    });
  });
}

/** Scan in this Node.js process (or parallel workers for large npm batches), with no browser. */
export async function scanHere(opts: Omit<ScanOptions, "boot" | "upstream">): Promise<Report> {
  const allNpmRegistry =
    (!opts.files || Object.keys(opts.files).length === 0) &&
    opts.packages.every((p) => (p.ecosystem ?? "npm") === "npm" && !p.spec.startsWith("/"));
  const workers = allNpmRegistry ? workerCount(opts.packages.length) : 1;
  if (workers <= 1) return scanInThread(opts);

  const startedAt = new Date();
  const [distro, kernel] = await Promise.all([getAlpineDistro(), getKernelModule()]);
  const npmPrep: BootSetup = {
    apk: ["strace", "curl", "su-exec", ...npm.apk],
    setup: npm.setup ? [npm.setup] : [],
  };
  const preparedDisk = await ensurePreparedDisk(distro, kernel, npmPrep, opts.onStep, opts.signal);

  const shards: ScanOptions["packages"][] = Array.from({ length: workers }, () => []);
  opts.packages.forEach((p, i) => {
    shards[i % workers]?.push(p);
  });
  const ext = import.meta.url.endsWith(".ts") ? ".ts" : ".js";
  const workerUrl = new URL(`./scan-worker${ext}`, import.meta.url);
  const hints = [...(opts.hints ?? []), ...opts.packages];
  opts.onStep?.(`Scanning ${opts.packages.length} packages across ${workers} parallel Linux VMs`);

  const reports = await Promise.all(
    shards
      .filter((s) => s.length > 0)
      .map((packages, idx) =>
        runShardWorker(
          workerUrl,
          {
            distro,
            kernel,
            preparedDisk,
            packages,
            hints,
            allow: opts.allow,
            days: opts.days,
          },
          opts.onStep ? (s) => opts.onStep?.(`[${idx + 1}/${workers}] ${s}`) : undefined,
          opts.signal,
        ),
      ),
  );
  const packages = reports.flatMap((r) => r.packages);
  return {
    verdict: worst(reports.map((r) => r.verdict)),
    packages,
    bait: reports[0]?.bait ?? [],
    days: opts.days ?? 30,
    startedAt: startedAt.toISOString(),
    seconds: Math.round((Date.now() - startedAt.getTime()) / 1000),
    output: "",
  };
}
