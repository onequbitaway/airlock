// Time a scan of the packages in an npm lockfile, as the hook does after a cache miss.
// Usage: node scripts/bench.ts <package-lock.json> [--all] [--runs N]
// --all scans the packages for all platforms. The default keeps the packages that npm installs here.
import { readFileSync } from "node:fs";
import { arch, platform } from "node:os";
import { scanPackage } from "../src/core/api.ts";
import { parseNpmLock } from "../src/hook/lockfiles.ts";
import { scanHere } from "../src/node.ts";

const [file, ...rest] = process.argv.slice(2);
if (!file) throw new Error("Usage: node scripts/bench.ts <package-lock.json> [--all] [--runs N]");
const runs = Number(rest[rest.indexOf("--runs") + 1]) || 1;
const archs = arch() === "arm64" && platform() !== "linux" ? ["arm64", "x64"] : [arch()];
const fits = (list: string[] | undefined, values: string[]) =>
  !list?.length ||
  values.some(
    (v) => !list.includes(`!${v}`) && (list.every((x) => x.startsWith("!")) || list.includes(v)),
  );
const all = parseNpmLock(readFileSync(file, "utf8")) as ReturnType<typeof parseNpmLock> &
  { os?: string[]; cpu?: string[] }[];
const locked = rest.includes("--all")
  ? all
  : all.filter((p) => fits(p.os, [platform()]) && fits(p.cpu, archs));
const packages = locked.map(scanPackage);

for (let run = 1; run <= runs; run++) {
  const start = Date.now();
  const steps: [number, string][] = [];
  const report = await scanHere({
    packages,
    hints: packages,
    onStep: (s) => steps.push([Date.now() - start, s]),
  });
  const seconds = (Date.now() - start) / 1000;
  const setup = steps.find(([, s]) => /^Downloading|Scanning \d+ packages/.test(s))?.[0] ?? 0;
  console.log(
    JSON.stringify({
      run,
      packages: packages.length,
      verdict: report.verdict,
      failed: report.packages.filter((p) => p.error).length,
      firstError: report.packages.find((p) => p.error)?.error?.slice(0, 300),
      setupSeconds: setup / 1000,
      seconds,
    }),
  );
}
