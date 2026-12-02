#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { basename } from "node:path";
import { createInterface } from "node:readline/promises";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { api, type SessionPackage, specOf } from "./core/api.ts";
import type { EcosystemName } from "./core/ecosystems/types.ts";
import { LOCAL_DIR } from "./core/guest.ts";
import { formatReport, RULES_VERSION } from "./core/report.ts";
import { makeKeys, signVerdict } from "./core/sign.ts";
import { SERVER } from "./hook/check.ts";
import { init, uninstall } from "./hook/init.ts";
import { TOOLS, type Tool } from "./hook/plan.ts";
import { run } from "./hook/run.ts";

const HELP = `Usage: airlock <command>

Airlock checks each package that npm, pnpm, yarn, bun, npx or bunx installs or runs.
It runs new packages in a temporary Linux machine with fake secrets, and stops the
command if a package is bad.

Commands:
  init                 check all installs from now on (adds shims to PATH)
  uninstall            stop the checks
  run <tool> [args]    check and run one command (the shims use this)
  scan [options] <spec>...
                       scan packages here, with no browser. A spec is name@version,
                       pypi:<requirement>, go:<module>@<version>, cargo:<crate>@<version>,
                       gem:<gem>@<version>, vsix:<publisher.name>, or the path of a
                       .tgz, .tar.gz, .whl or .sh file
  sh <url> [args]      check a shell install script, then run it if it is safe
                       (in place of curl -fsSL <url> | sh)
  scanner [--once]     scan the packages that the server asks for, and sign the verdicts
                       (needs AIRLOCK_TOKEN and AIRLOCK_SIGNING_KEY)
  keygen               make a key pair for the trusted scanner

Scan options:
  --allow <host>       let package code reach this host ("*" for all); repeat for more
  --days <n>           move the clock this many days before the second import (default 30)
  --json               print the report as JSON

Environment:
  AIRLOCK_SERVER       the Airlock server (now ${SERVER})
  AIRLOCK_OPEN         always, needed or never: when to open the report in the browser
  AIRLOCK_PUBLIC_KEY   accept only server verdicts signed with this key
  AIRLOCK_TRUST_SERVER=0  do not use server verdicts; scan unknown packages yourself
  AIRLOCK_FORCE=1      run the command even if a package is bad
  AIRLOCK_SKIP=1       run the command with no check`;

const [command = "", ...rest] = process.argv.slice(2);
const fail = (msg: string): never => {
  console.error(`airlock: ${msg}`);
  process.exit(2);
};

if (Number(process.versions.node.split(".")[0]) < 24) {
  fail(
    `Airlock needs Node.js 24 or later. This is ${process.version}. Set AIRLOCK_NODE to a newer node.`,
  );
}

async function scanCommand(args: string[]) {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      allow: { type: "string", multiple: true },
      days: { type: "string", default: "30" },
      json: { type: "boolean" },
    },
  });
  const days = Number(values.days);
  if (!Number.isInteger(days) || days < 0) fail("--days needs a whole number of 0 or more");
  if (!positionals.length) fail("give one or more packages to scan");
  const files: Record<string, Uint8Array> = {};
  const packages = positionals.map((arg) => {
    const prefix = /^(npm|pypi|go|cargo|gem|vsix|sh):/.exec(arg)?.[1] as EcosystemName | undefined;
    const spec = arg.replace(/^\w+:/, "");
    const ecosystem: EcosystemName =
      prefix ?? (/\.(tar\.gz|zip|whl)$/.test(arg) ? "pypi" : /\.sh$/.test(arg) ? "sh" : "npm");
    if (!existsSync(spec)) return { spec, ecosystem };
    const guest = `${LOCAL_DIR}/${basename(spec)}`;
    files[guest] = readFileSync(spec);
    return { spec: guest, ecosystem };
  });
  const { scanHere } = await import("./node.ts");
  const report = await scanHere({
    packages,
    files,
    allow: values.allow,
    days,
    onStep: (step) => !values.json && console.error(`> ${step}`),
  });
  console.log(values.json ? JSON.stringify(report, null, 2) : `\n${formatReport(report)}`);
  return report.verdict === "malicious" || report.verdict === "suspicious" ? 1 : 0;
}

/** Download an install script, scan it, and run it on this computer when the verdict lets it. */
async function shellCommand([url = "", ...args]: string[]) {
  if (!/^https:\/\//.test(url)) fail("sh needs an https URL");
  const res = await fetch(url);
  if (!res.ok) fail(`${url}: HTTP ${res.status}`);
  const script = new Uint8Array(await res.arrayBuffer());
  const guest = `${LOCAL_DIR}/install.sh`;
  const { scanHere } = await import("./node.ts");
  const report = await scanHere({
    packages: [{ spec: guest, ecosystem: "sh" }],
    files: { [guest]: script },
    // The script can download from its own host.
    allow: [new URL(url).hostname],
    onStep: (step) => console.error(`> ${step}`),
  });
  console.error(`\n${formatReport(report)}\n`);
  if (report.verdict === "malicious" || report.verdict === "suspicious") {
    if (process.env.AIRLOCK_FORCE !== "1")
      fail("Airlock did not run the script. To run it anyway, set AIRLOCK_FORCE=1.");
  }
  if (report.verdict === "review" && process.stdin.isTTY && !process.env.CI) {
    const rl = createInterface({ input: process.stdin, output: process.stderr });
    const answer = await rl.question("airlock: Read the findings. Run the script? [y/N] ");
    rl.close();
    if (!/^y(es)?$/i.test(answer.trim())) return 1;
  }
  const shell = new TextDecoder().decode(script.slice(0, 64)).includes("bash") ? "bash" : "sh";
  return (
    spawnSync(shell, ["-s", "--", ...args], {
      input: script,
      stdio: ["pipe", "inherit", "inherit"],
    }).status ?? 1
  );
}

async function scanner(args: string[]) {
  const token = process.env.AIRLOCK_TOKEN ?? fail("set AIRLOCK_TOKEN");
  const key =
    process.env.AIRLOCK_SIGNING_KEY ?? fail("set AIRLOCK_SIGNING_KEY (run airlock keygen)");
  const auth = { authorization: `Bearer ${token}` };
  const once = args.includes("--once");
  const { scanHere } = await import("./node.ts");
  const scanAndSave = async (packages: SessionPackage[]) => {
    console.error(`> Scanning ${packages.map(specOf).join(", ")}`);
    const report = await scanHere({
      packages: packages.map((p) => ({ spec: specOf(p), integrity: p.integrity })),
    });
    const signatures: Record<string, string> = {};
    for (const p of report.packages) {
      if (p.integrity && p.integrity === p.expected) {
        signatures[p.integrity] = await signVerdict(key, p.integrity, p.verdict, RULES_VERSION);
      }
    }
    await api(SERVER, "/api/verdicts", { report, rules: RULES_VERSION, signatures }, auth);
    console.error(formatReport(report));
  };
  for (;;) {
    const { packages } = await api<{ packages: SessionPackage[] }>(
      SERVER,
      "/api/queue",
      undefined,
      auth,
    );
    try {
      if (packages.length) await scanAndSave(packages);
    } catch {
      // One bad package stops a batch. Scan them one at a time, and drop the ones that fail.
      for (const p of packages) {
        await scanAndSave([p]).catch(async (error) => {
          console.error(`> Cannot scan ${specOf(p)}: ${error}`);
          await api(SERVER, "/api/queue/drop", { integrities: [p.integrity] }, auth);
        });
      }
    }
    if (once) return 0;
    if (!packages.length) await new Promise((r) => setTimeout(r, 10_000));
  }
}

try {
  if (command === "init") console.log(init(fileURLToPath(import.meta.url)));
  else if (command === "uninstall") console.log(uninstall());
  else if (command === "run") {
    const [tool = "", ...args] = rest;
    if (!TOOLS.includes(tool as Tool)) fail(`run needs one of: ${TOOLS.join(", ")}`);
    process.exit(await run(tool as Tool, args));
  } else if (command === "scan") process.exit(await scanCommand(rest));
  else if (command === "scanner") process.exit(await scanner(rest));
  else if (command === "sh") process.exit(await shellCommand(rest));
  else if (command === "keygen") {
    const { privateKey, publicKey } = await makeKeys();
    console.log(`AIRLOCK_SIGNING_KEY=${privateKey}\nAIRLOCK_PUBLIC_KEY=${publicKey}`);
    console.error(
      "Keep AIRLOCK_SIGNING_KEY secret, on the scanner only. Give AIRLOCK_PUBLIC_KEY to the users.",
    );
  } else {
    console.log(HELP);
    process.exit(command === "help" || command === "-h" || command === "--help" ? 0 : 2);
  }
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
}
