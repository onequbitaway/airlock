import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { hostArchs, platformOverride } from "../src/hook/platform.ts";

function dirs() {
  const root = mkdtempSync(join(tmpdir(), "airlock-platform-"));
  const home = join(root, "home");
  const project = join(root, "project");
  mkdirSync(home);
  mkdirSync(project);
  const env = { npm_config_globalconfig: join(root, "none") };
  return { home, project, env };
}

test("hostArchs adds x64 where the computer can run x64 code", () => {
  assert.deepEqual(hostArchs("darwin", "arm64"), ["arm64", "x64"]);
  assert.deepEqual(hostArchs("win32", "arm64"), ["arm64", "x64"]);
  assert.deepEqual(hostArchs("linux", "arm64"), ["arm64"]);
  assert.deepEqual(hostArchs("darwin", "x64"), ["x64"]);
});

test("platformOverride finds nothing in a plain project", () => {
  const { home, project, env } = dirs();
  writeFileSync(join(project, "package.json"), '{"name":"app"}');
  writeFileSync(join(project, ".npmrc"), "registry=https://registry.npmjs.org/\n");
  assert.equal(platformOverride(["ci"], [project], env, home), undefined);
});

test("platformOverride finds options and variables", () => {
  const { home, project, env } = dirs();
  for (const args of [["--os=linux"], ["--cpu", "x64"], ["--libc=musl"], ["--force"], ["-f"]]) {
    assert.ok(platformOverride(["ci", ...args], [project], env, home), args.join(" "));
  }
  assert.equal(platformOverride(["ci", "--osx"], [project], env, home), undefined);
  for (const name of [
    "npm_config_os",
    "NPM_CONFIG_CPU",
    "npm_config_force",
    "YARN_SUPPORTED_ARCHITECTURES_OS",
  ]) {
    assert.equal(
      platformOverride(["ci"], [project], { ...env, [name]: "linux" }, home),
      `the ${name} variable`,
    );
  }
  assert.equal(platformOverride(["ci"], [project], { ...env, npm_config_os: "" }, home), undefined);
});

test("platformOverride finds settings in config files", () => {
  const cases: [string, string, string][] = [
    ["project", ".npmrc", "os=linux\n"],
    ["project", ".npmrc", "  cpu = x64\n"],
    ["project", "bunfig.toml", '[install]\nos = "linux"\n'],
    ["project", "pnpm-workspace.yaml", "supportedArchitectures:\n  os: [linux]\n"],
    ["project", "package.json", '{"pnpm":{"supportedArchitectures":{"os":["win32"]}}}'],
    ["project", ".yarnrc.yml", "supportedArchitectures:\n  os: [linux]\n"],
    ["home", ".npmrc", "force=true\n"],
    ["home", ".yarnrc.yml", "supportedArchitectures:\n  cpu: [x64]\n"],
    ["home", ".config/pnpm/rc", "supported-architectures=linux\n"],
    ["home", "Library/Preferences/pnpm/rc", "os=linux\n"],
  ];
  for (const [where, file, text] of cases) {
    const { home, project, env } = dirs();
    const path = join(where === "home" ? home : project, file);
    mkdirSync(join(path, ".."), { recursive: true });
    writeFileSync(path, text);
    assert.equal(platformOverride(["ci"], [project], env, home), path, `${where}/${file}`);
  }
  const { home, project, env } = dirs();
  const user = join(home, "custom-npmrc");
  writeFileSync(user, "os=linux\n");
  assert.equal(
    platformOverride(["ci"], [project], { ...env, npm_config_userconfig: user }, home),
    user,
  );
  const global = join(home, "global-npmrc");
  writeFileSync(global, "cpu=x64\n");
  assert.equal(
    platformOverride(["ci"], [project], { npm_config_globalconfig: global }, home),
    global,
  );
});
