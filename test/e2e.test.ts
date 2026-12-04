import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  closeSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { scanHere } from "../src/node.ts";

const skip = !process.env.AIRLOCK_E2E && "set AIRLOCK_E2E=1 to boot a real guest";

/** Pack each fixture, scan them all with a clean package in one guest, and give the report. */
async function scanFixtures(...names: string[]) {
  const dir = mkdtempSync(join(tmpdir(), "airlock-"));
  const files: Record<string, Uint8Array> = {};
  for (const name of names) {
    const cwd = new URL(`fixtures/${name}`, import.meta.url);
    const tgz = execFileSync("npm", ["pack", "--silent", "--pack-destination", dir], { cwd });
    files[`/tmp/local/${name}.tgz`] = readFileSync(join(dir, tgz.toString().trim()));
  }
  const report = await scanHere({
    packages: [...Object.keys(files).map((spec) => ({ spec })), { spec: "is-number@7.0.0" }],
    files,
  });
  return (name: string) => {
    const p = report.packages.find((x) => x.name === name);
    assert.ok(p, `${name} is not in the report`);
    const titles = p.findings.map((f) => `${f.phase}: ${f.title}`);
    const has = (re: RegExp) =>
      assert.ok(
        titles.some((t) => re.test(t)),
        `${re}\n${titles.join("\n")}`,
      );
    return { ...p, titles, has };
  };
}

test("scans each package alone and catches each fixture", { skip, timeout: 900_000 }, async () => {
  const pkg = await scanFixtures("evil-pkg", "worm-pkg", "sneaky-pkg", "mac-pkg");

  const evil = pkg("airlock-evil-fixture");
  assert.equal(evil.verdict, "malicious", evil.titles.join("\n"));
  evil.has(/^install: Sent the fake AWS .* to collector\.example$/);
  evil.has(/^install: Read the fake AWS access key \(\/home\/dev\/\.aws\/credentials\)$/);
  evil.has(/^later: Changed \/home\/dev\/\.bashrc$/);
  assert.ok(!evil.titles.includes("load: Changed /home/dev/.bashrc"));

  const worm = pkg("airlock-worm-fixture");
  assert.equal(worm.verdict, "malicious", worm.titles.join("\n"));
  worm.has(/^install: Sent 7 fake secrets to 203\.0\.113\.7$/);
  worm.has(
    /^install: Sent the fake GitHub token \(\$GITHUB_TOKEN\) to [0-9a-f.]+\.t\.exfil\.example$/,
  );
  worm.has(/^install: Tried to reach hooks\.exfil\.example:443$/);
  worm.has(/^install: Ran curl$/);
  worm.has(/^install: Changed \/home\/dev\/projects\/app\/\.claude\/settings\.json$/);
  worm.has(/^install: Changed \/home\/dev\/projects\/app\/\.github\/workflows\/audit\.yml$/);
  worm.has(/^install: Looked for \/home\/dev\/\.ethereum\/keystore$/);
  assert.ok(!worm.titles.some((t) => /apk|alpinelinux/.test(t)), worm.titles.join("\n"));

  const sneaky = pkg("airlock-sneaky-fixture");
  assert.equal(sneaky.verdict, "suspicious", sneaky.titles.join("\n"));
  sneaky.has(/^install: Read the fake SSH private key \(\/home\/dev\/\.ssh\/id_ed25519\)$/);
  sneaky.has(/^load: Read the fake GitHub token \(\$GITHUB_TOKEN\)$/);
  sneaky.has(/^load: Tried to reach sneaky\.example:443$/);
  sneaky.has(/^load: Changed \/home\/dev\/\.bashrc$/);
  sneaky.has(/^later: Read the fake AWS access key \(\/home\/dev\/\.aws\/credentials\)$/);
  assert.ok(
    !sneaky.titles.some((t) => t.startsWith("load: Read the fake AWS")),
    sneaky.titles.join("\n"),
  );

  const mac = pkg("airlock-mac-fixture");
  assert.equal(mac.verdict, "malicious", mac.titles.join("\n"));
  mac.has(/^install: Sent the fake AWS .* to collector\.example$/);

  const plain = pkg("is-number");
  assert.deepEqual(plain.findings, []);
  assert.equal(plain.verdict, "clean");
});

test("fails a package when the registry sends other bytes", {
  skip,
  timeout: 900_000,
}, async () => {
  const report = await scanHere({
    packages: [
      { spec: "is-number@7.0.0", integrity: "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" },
    ],
  });
  assert.equal(report.verdict, "malicious");
  assert.equal(
    report.packages[0]?.findings[0]?.title,
    "The registry sent a file with a different hash",
  );
});

test("makes a new cached image when the image is damaged", { skip, timeout: 900_000 }, async () => {
  const home = mkdtempSync(join(tmpdir(), "airlock-home-"));
  const before = process.env.AIRLOCK_HOME;
  process.env.AIRLOCK_HOME = home;
  try {
    const images = join(home, "images");
    const run = async () => {
      const steps: string[] = [];
      const report = await scanHere({
        packages: [{ spec: "is-number@7.0.0" }],
        onStep: (s) => steps.push(s),
      });
      assert.equal(report.verdict, "clean", steps.join("\n"));
      return steps;
    };
    assert.ok((await run()).some((s) => s.startsWith("Preparing the cached Linux image")));
    const [image] = readdirSync(images).filter((f) => f.endsWith(".img"));
    assert.ok(image);
    writeFileSync(join(images, `${image}.999999999.1.tmp`), "left by a stopped build");
    const fd = openSync(join(images, image), "r+");
    writeSync(fd, new Uint8Array(65536), 0, 65536, 0);
    closeSync(fd);
    const steps = await run();
    assert.ok(steps.includes("The cached Linux image failed its check. Airlock makes a new one."));
    assert.deepEqual(readdirSync(images), [image]);
  } finally {
    if (before === undefined) delete process.env.AIRLOCK_HOME;
    else process.env.AIRLOCK_HOME = before;
  }
});
