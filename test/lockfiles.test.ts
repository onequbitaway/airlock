import assert from "node:assert/strict";
import { test } from "node:test";
import {
  matchesPlatform,
  parseBunLock,
  parseNpmLock,
  parsePnpmLock,
  parseYarnLock,
} from "../src/hook/lockfiles.ts";

const MS =
  "sha512-GsCCIZDE/p3i96vtEqx+7dBUGXrc7zeSK3wwPHIaRThS+9OhWIXRqzs4d6k1SVU8g91DrNRWxWUGhp5KXQb2VA==";
const IS =
  "sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==";
const expected = [
  { name: "@types/ms", version: "2.1.0", integrity: MS },
  { name: "is-number", version: "7.0.0", integrity: IS },
];

test("reads package-lock.json, and skips the root and links", () => {
  const lock = {
    lockfileVersion: 3,
    packages: {
      "": { name: "x", version: "1.0.0" },
      "node_modules/@types/ms": { version: "2.1.0", integrity: MS },
      "node_modules/is-number": { version: "7.0.0", integrity: IS },
      "node_modules/local": { resolved: "packages/local", link: true },
      "node_modules/tar": { version: "1.0.0", resolved: "file:vendor/tar.tgz", integrity: IS },
    },
  };
  assert.deepEqual(parseNpmLock(JSON.stringify(lock)), [
    ...expected,
    { name: "tar", version: "1.0.0", integrity: IS, file: "vendor/tar.tgz" },
  ]);
});

test("reads pnpm-lock.yaml", () => {
  const lock = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      is-number:
        specifier: 7.0.0
        version: 7.0.0

packages:

  '@types/ms@2.1.0':
    resolution: {integrity: ${MS}}

  is-number@7.0.0:
    resolution: {integrity: ${IS}}
    engines: {node: '>=0.12.0'}

  tar@file:vendor/tar.tgz:
    resolution: {integrity: ${IS}, tarball: file:vendor/tar.tgz}
    version: 1.0.0

  repo@git+https://github.com/x/repo.git#abc:
    resolution: {tarball: https://codeload.github.com/x/repo/tar.gz/abc}

snapshots:

  '@types/ms@2.1.0': {}
`;
  assert.deepEqual(parsePnpmLock(lock), [
    ...expected,
    { name: "tar", version: "1.0.0", integrity: IS, file: "vendor/tar.tgz" },
    {
      name: "repo",
      version: "git+https://github.com/x/repo.git#abc",
      integrity: "",
      unchecked: "git",
    },
  ]);
});

test("reads bun.lock", () => {
  const lock = `{
  "lockfileVersion": 2,
  "workspaces": { "": { "name": "x", "dependencies": { "is-number": "7.0.0", }, }, },
  "packages": {
    "@types/ms": ["@types/ms@2.1.0", "", {}, "${MS}"],

    "is-number": ["is-number@7.0.0", "", {}, "${IS}"],

    "tar": ["tar@../vendor/tar.tgz", {}, "${IS}"],
  }
}`;
  assert.deepEqual(parseBunLock(lock), [
    ...expected,
    { name: "tar", version: "local", integrity: IS, file: "../vendor/tar.tgz" },
  ]);
});

test("reads yarn.lock, classic and berry", () => {
  const classic = `# yarn lockfile v1


"@types/ms@^2.1.0":
  version "2.1.0"
  resolved "https://registry.yarnpkg.com/@types/ms/-/ms-2.1.0.tgz"
  integrity ${MS}

is-number@^7.0.0, is-number@~7.0.0:
  version "7.0.0"
  integrity ${IS}
`;
  assert.deepEqual(parseYarnLock(classic), expected);
  const berry = `__metadata:
  version: 8

"is-number@npm:^7.0.0":
  version: 7.0.0
  resolution: "is-number@npm:7.0.0"
  checksum: 10c0/abc

"x@workspace:.":
  version: 0.0.0-use.local
  resolution: "x@workspace:."
`;
  assert.deepEqual(parseYarnLock(berry), [{ name: "is-number", version: "7.0.0", integrity: "" }]);
});

test("reads npm lockfile v1, aliases, and Git and URL sources", () => {
  const v1 = {
    lockfileVersion: 1,
    dependencies: {
      "is-number": {
        version: "7.0.0",
        integrity: IS,
        dependencies: { "@types/ms": { version: "2.1.0", integrity: MS } },
      },
    },
  };
  assert.deepEqual(parseNpmLock(JSON.stringify(v1)), [expected[1], expected[0]]);
  const v3 = {
    lockfileVersion: 3,
    packages: {
      "node_modules/my-alias": { name: "is-number", version: "7.0.0", integrity: IS },
      "node_modules/from-git": {
        version: "1.0.0",
        resolved: "git+ssh://git@github.com/x/y.git#abc",
      },
      "node_modules/from-url": {
        version: "1.0.0",
        resolved: "https://example.com/x.tgz",
        integrity: MS,
      },
    },
  };
  assert.deepEqual(parseNpmLock(JSON.stringify(v3)), [
    { name: "is-number", version: "7.0.0", integrity: IS },
    { name: "from-git", version: "1.0.0", integrity: "", unchecked: "git" },
    { name: "from-url", version: "1.0.0", integrity: MS, unchecked: "url" },
  ]);
});

test("reads pnpm-lock.yaml version 6 keys", () => {
  const lock = `lockfileVersion: '6.0'

packages:

  /@types/ms@2.1.0:
    resolution: {integrity: ${MS}}
    dev: false

  /is-number@7.0.0:
    resolution: {integrity: ${IS}}
`;
  assert.deepEqual(parsePnpmLock(lock), expected);
});

test("reads Python requirements, uv.lock and poetry.lock", async () => {
  const { parsePythonLock, parseRequirements } = await import("../src/hook/lockfiles.ts");
  const H = `sha256:${"a".repeat(64)}`;
  assert.deepEqual(
    parseRequirements(`# comment\nRequests==2.32.3 \\\n    --hash=${H}\nidna>=3\n-e .\n`),
    [
      { ecosystem: "pypi", name: "requests", version: "2.32.3", integrity: "", hashes: [H] },
      { ecosystem: "pypi", name: "idna>=3", version: "", integrity: "", spec: "idna>=3" },
    ],
  );
  const uv = `version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "six"
version = "1.17.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://x/six.tar.gz", hash = "${H}" }
wheels = [{ url = "https://x/six.whl", hash = "${H}" }]
`;
  assert.deepEqual(parsePythonLock(uv), [
    { ecosystem: "pypi", name: "six", version: "1.17.0", integrity: "", hashes: [H] },
  ]);
  const poetry = `[[package]]
name = "Typing_Extensions"
version = "4.12.2"
files = [
    {file = "t.whl", hash = "${H}"},
]
`;
  assert.deepEqual(parsePythonLock(poetry), [
    { ecosystem: "pypi", name: "typing-extensions", version: "4.12.2", integrity: "", hashes: [H] },
  ]);
});

test("reads go.sum, Cargo.lock and Gemfile.lock", async () => {
  const { parseCargoLock, parseGemfileLock, parseGoSum } = await import("../src/hook/lockfiles.ts");
  const H = "a".repeat(64);
  assert.deepEqual(
    parseGoSum(
      "github.com/x/y v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\ngithub.com/x/y v1.0.0/go.mod h1:BBB=\n",
    ),
    [
      {
        ecosystem: "go",
        name: "github.com/x/y",
        version: "v1.0.0",
        integrity: "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      },
    ],
  );
  assert.deepEqual(
    parseCargoLock(
      `[[package]]\nname = "app"\nversion = "0.1.0"\n\n[[package]]\nname = "itoa"\nversion = "1.0.11"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "${H}"\n`,
    ),
    [{ ecosystem: "cargo", name: "itoa", version: "1.0.11", integrity: `sha256:${H}` }],
  );
  assert.deepEqual(
    parseGemfileLock(
      `GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.2.1)\n    nokogiri (1.16.0-arm64-darwin)\n\nCHECKSUMS\n  rake (13.2.1) sha256=${H}\n`,
    ),
    [
      { ecosystem: "gem", name: "rake", version: "13.2.1", integrity: `sha256:${H}` },
      { ecosystem: "gem", name: "nokogiri", version: "1.16.0", integrity: "" },
    ],
  );
});

test("reads os and cpu constraints and filters by platform", () => {
  const pnpm = `lockfileVersion: '9.0'

packages:

  '@esbuild/darwin-arm64@0.25.0':
    resolution: {integrity: ${IS}}
    cpu: [arm64]
    os: [darwin]

  '@esbuild/win32-x64@0.25.0':
    resolution: {integrity: ${MS}}
    cpu:
      - x64
    os:
      - win32

  is-number@7.0.0:
    resolution: {integrity: ${IS}}
`;
  const parsed = parsePnpmLock(pnpm);
  assert.deepEqual(
    parsed.filter((p) => matchesPlatform(p, "darwin", ["arm64"])).map((p) => p.name),
    ["@esbuild/darwin-arm64", "is-number"],
  );
  assert.deepEqual(
    parsed.filter((p) => matchesPlatform(p, "win32", ["x64"])).map((p) => p.name),
    ["@esbuild/win32-x64", "is-number"],
  );
  assert.equal(matchesPlatform({ os: ["!win32"] }, "darwin", ["arm64"]), true);
  assert.equal(matchesPlatform({ os: ["!win32"] }, "win32", ["x64"]), false);

  const npm = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "node_modules/@esbuild/linux-x64": {
        version: "0.25.0",
        integrity: MS,
        os: ["linux"],
        cpu: ["x64"],
      },
      "node_modules/is-number": { version: "7.0.0", integrity: IS },
    },
  });
  assert.deepEqual(
    parseNpmLock(npm)
      .filter((p) => matchesPlatform(p, "darwin", ["arm64"]))
      .map((p) => p.name),
    ["is-number"],
  );
});
