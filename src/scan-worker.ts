import { parentPort, workerData } from "node:worker_threads";
import type { ScanPackage } from "./core/scan.ts";
import { scanInThread } from "./node.ts";

interface WorkerInput {
  distro: string;
  kernel: WebAssembly.Module;
  preparedDisk?: string;
  packages: ScanPackage[];
  hints?: ScanPackage[];
  allow?: string[];
  days?: number;
}

const input = workerData as WorkerInput;

scanInThread({
  distro: input.distro,
  kernel: input.kernel,
  preparedDisk: input.preparedDisk,
  packages: input.packages,
  hints: input.hints,
  allow: input.allow,
  days: input.days,
  onStep: (step) => parentPort?.postMessage({ type: "step", step }),
})
  .then((report) => parentPort?.postMessage({ type: "done", report }))
  .catch((err) =>
    parentPort?.postMessage({
      type: "error",
      message: err instanceof Error ? err.message : String(err),
    }),
  );
