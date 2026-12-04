# Airlock

Airlock checks each package before npm, pnpm, yarn or bun installs it, and before npx or bunx runs it.
It runs new packages in a temporary Linux machine that has fake secrets.
If a package tries to steal the secrets, Airlock stops the install.

```text
$ npm install is-number@7.0.0 ./airlock-worm-fixture-1.0.0.tgz
airlock: npm makes the lockfile. No package code runs.
airlock: 2 packages. 0 known. 2 to scan.
airlock: Scanning in your browser: https://airlock.example/s/1ec65f64-80be-46fd-bb92-e5e59d780bc0
airlock: MALICIOUS  airlock-worm-fixture@1.0.0
airlock: Verdict: MALICIOUS. Report: https://airlock.example/s/1ec65f64-80be-46fd-bb92-e5e59d780bc0
airlock: Airlock stopped the npm command. To run it anyway, set AIRLOCK_FORCE=1.
```

The report in the browser shows what the package did:

```text
MALICIOUS  airlock-worm-fixture@1.0.0
  CRITICAL  Sent 7 fake secrets to 203.0.113.7 (in an install script)
  CRITICAL  Sent the fake GitHub token ($GITHUB_TOKEN) to 6768...t.exfil.example (in an install script)
  HIGH      Read the fake SSH private key (/root/.ssh/id_ed25519) (in an install script)
  HIGH      Changed /root/project-0/.claude/settings.json (in an install script)
  HIGH      Changed /root/project-0/.github/workflows/audit.yml (in an install script)
  MEDIUM    Tried to reach hooks.exfil.example:443 (in an install script)
```

This example uses the test package in `test/fixtures/worm-pkg`. That package acts like malware.

## Why use Airlock

Attackers put malware into packages on npm and other registries.
The malware runs when you install the package or when you import it.
Usually, it steals tokens and keys from your computer and sends them to the attacker.

Airlock lets each new package do these things in a machine that has no real secrets.
Then it tells you what the package tried to do, before the package gets to your computer.

## How Airlock works

1. You run your package manager as usual, for example `pnpm add left-pad`.
   The Airlock shim for `pnpm` runs first.
2. Airlock finds the packages that the command will install or run:
   - For an install in a project, the package manager updates only the lockfile. No package code runs.
     Airlock finds the lockfile also from a package directory of a workspace.
   - For a global install, `npx`, `npm create`, `pnpm dlx` and similar commands,
     Airlock resolves the packages in a temporary project.
3. Airlock reads the name, the version and the hash (`integrity`) of each package.
4. Airlock looks for each hash on the Airlock server, and then in the cache on your computer.
   A package with a known hash needs no scan.
5. Airlock opens a report in your browser. The browser scans the packages that have no verdict.
   Airlock scans local tarballs on your computer, with no browser, and it does not send them to the server.
6. If a package is malicious or suspicious, Airlock stops the command.
   It also puts back `package.json` and the lockfile.
   If a package needs a review, Airlock shows the findings and asks you before the command continues.
   Else, Airlock runs your command.

### The scan

1. The scan starts [unkernel](https://github.com/pithings/unkernel): a real Linux kernel compiled to WebAssembly.
2. Airlock makes the machine look like the computer of a developer.
   The user is not root, and the home directory has a Git configuration, a shell history and a project with a `.git` directory.
3. Airlock puts fake secrets in the machine, for example `~/.aws/credentials` and `GITHUB_TOKEN`.
4. npm downloads the packages without their scripts. Airlock compares each hash with the lockfile.
5. Airlock runs the install scripts of each package, one package at a time.
   This includes packages that have only a `binding.gyp` file, because node-gyp runs commands from it.
   `strace` records each program and each file.
6. Airlock imports each package. It also runs the program of each package one time, with `--version`.
7. Airlock moves the clock 30 days forward and imports each package again, as in GitHub Actions.
   This finds malware that waits, or that acts only in CI.

During the scan:

- Timers in Node.js fire in 1 second or less. Thus, code that waits 10 minutes runs during the scan.
- Airlock records when Node.js code reads a fake secret from the environment.
- After each step, Airlock stops each process that the step started. A process that stays cannot affect the next package.
- Package code cannot read or change the records of the scan.

Airlock also controls the network of the machine:

- Package code can connect to the npm registry and to some download hosts, for example GitHub releases.
  Thus, a program that an install script downloads also runs in the scan.
- A connection to a different host goes to a "sink".
  The sink keeps the bytes and sends nothing to the internet.
- A DNS lookup of a different host gets a fake address.
  Thus, the lookup does not go to the DNS server of the attacker.
- The machine can never connect to a private address, for example `127.0.0.1`.
- Airlock looks for the fake secrets in each DNS name and in each byte that the machine sends.
  It also looks for them in base64, base64url, hex, URL encoding, and hex that is split into DNS labels.

The browser gets the packages from the registry with `fetch()`, because the npm registry lets each website do this.
The download hosts do not, thus the server relays the connections to them, and only to them.

### The cached Linux image

When the scan runs in Node.js, Airlock installs the tools one time into a Linux disk image in `~/.airlock/images`.
Each scan starts from a copy of this image in memory, so a scan does not change the image.

- Airlock makes a new image when unkernel, the Alpine image or the tools change, and when the image is 14 days old.
- Before it uses an image, Airlock starts it one time to make sure that it is complete. If the image is damaged, Airlock makes a new one.
- If Airlock cannot make an image, for example with no network, it uses the old image or installs the tools in the scan. It tries again after 10 minutes.
- Airlock removes parts of interrupted builds and images that no scan used for 30 days.

## The shared cache

The Airlock server keeps a verdict for each package hash.
When one person installs a package, the next person gets its verdict immediately.

- The server keeps only verdicts from the trusted scanner.
  A scan in your browser protects you, but it does not go into the shared cache.
- The trusted scanner keeps a verdict only when the registry sent the bytes with the expected hash.
  Thus, a false hash cannot change the verdict of a real package.
- The trusted scanner signs each verdict. With `AIRLOCK_PUBLIC_KEY`, Airlock accepts only signed verdicts.
  Thus, a person who controls the server cannot add false verdicts.
- Airlock sends the first 13 characters of each hash to the server, not the full hash.
  The server gives all verdicts that start with these characters.
- When the detection rules change, or after 30 days, the trusted scanner scans each package again.
- A verdict on the server is more important than a verdict in the cache on your computer.

An npm version cannot change after it is published.
Thus, the same name, version and hash always identify the same bytes.

## Requirements

- Node.js 24 or later.
- A browser for the report: Chrome 137, Firefox 153 or Safari 27, or later.
- macOS or Linux. Windows is not supported at this time.

## Install

Airlock is not on npm at this time. To use it, get the source code.

1. Clone the repository and install the dependencies:

   ```sh
   git clone https://github.com/onequbitaway/airlock.git
   cd airlock
   npm install
   ```

2. Install the shims:

   ```sh
   node src/cli.ts init
   ```

   This writes shims for `npm`, `pnpm`, `yarn` and `bun` to `~/.airlock/bin`.
   It also adds `~/.airlock/bin` to the start of `PATH` in `~/.zshrc` or `~/.bashrc`.
3. Open a new terminal.
4. Use your package manager as usual.

To remove the shims, run `node src/cli.ts uninstall`.

> **Note:** If you move the Airlock directory, run `init` again.

## Supported package managers

| Tool         | Commands that Airlock checks                                                                         | Lockfile                                   |
| ------------ | ---------------------------------------------------------------------------------------------------- | ------------------------------------------ |
| npm          | `install`, `ci`, `update` and their aliases, `exec`, `create`, `init <package>`, and global installs | `package-lock.json`, `npm-shrinkwrap.json` |
| npx          | each command                                                                                         | –                                          |
| pnpm         | `install`, `add`, `update` and their aliases, `dlx`, `create`, and global installs                   | `pnpm-lock.yaml` (versions 5, 6 and 9)     |
| bun          | `install`, `add`, `update` and their aliases, `x`, `create`, and global installs                     | `bun.lock`                                 |
| bunx         | each command                                                                                         | –                                          |
| yarn         | `install`, `add`, `up`, `upgrade`, `dlx`, `create`, `global add`                                     | `yarn.lock` (yarn 1, and yarn 2 and later) |
| pip, pip3    | `install` (packages and `-r` files)                                                                  | `requirements.txt` with hashes             |
| uv, uvx      | `sync`, `run`, `add`, `pip install`, `pip sync`, `tool install`, `tool run`, and each `uvx` command  | `uv.lock`                                  |
| poetry       | `install`, `sync`, `add`                                                                             | `poetry.lock`                              |
| pipx         | `install`, `run`                                                                                     | –                                          |
| go           | `get`, `install`, `run` with a module, and builds and tests with `go.sum`                            | `go.sum`                                   |
| cargo        | `install`, `add`, and builds, runs, tests and checks with `Cargo.lock`                               | `Cargo.lock`                               |
| gem, bundle  | `gem install`, `bundle install`, `bundle update`, `bundle add`                                       | `Gemfile.lock`                             |
| code, cursor | `--install-extension` (from Open VSX)                                                                | –                                          |

Airlock also checks local tarballs, for example `npm install ./my-package-1.0.0.tgz`.

To check a shell install script before it runs, use `airlock sh <URL>` in place of `curl -fsSL <URL> | sh`.

What the scan runs for each ecosystem:

- npm: the install scripts, an import, and the programs with `--version`.
- Python: the build of a source package, an import (`.pth` files run when Python starts), and the console scripts with `--version`.
  A requirement with no exact version is resolved in the scan, because the resolver can build source packages.
- Go: a small program that imports the package, thus its `init()` functions run. A main package runs with `--version`.
- Rust: `cargo build`, thus build scripts (`build.rs`) and procedural macros run.
- Ruby: `gem install`, thus native extension scripts (`extconf.rb`) run, and a `require`.
- Editor extensions: the `activate()` function, with a fake `vscode` module.
- Shell scripts: the script.

Airlock lets all other commands, for example `npm run build`, go to the tool with no check.

Airlock cannot scan a package from Git or from a URL that is not the registry.
It shows these packages as "not checked", and it asks you before the command continues.

A lockfile can have packages for other operating systems and CPUs, for example `@esbuild/win32-x64`.
The package manager does not install these packages on your computer, so Airlock does not scan them.
The report shows them as "not installed".
On a Mac with Apple silicon, Airlock also scans the packages for x64, because Rosetta can run them.

Airlock scans the packages for all platforms if the package manager can install packages for a different platform.
These settings cause this:

- The `--os`, `--cpu`, `--libc` and `--force` options.
- The `npm_config_os`, `npm_config_cpu`, `npm_config_libc` and `npm_config_force` variables.
- `os`, `cpu`, `libc` or `force` in `.npmrc`, `bunfig.toml` or the pnpm `rc` file.
- `supportedArchitectures` in `package.json`, `pnpm-workspace.yaml` or `.yarnrc.yml`.

> **Note:** bun older than 1.2 writes `bun.lockb`, which Airlock cannot read.
> To make `bun.lock`, run `bun install --save-text-lockfile` one time.

## Settings

| Variable                   | Function                                                                                                                                                  |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AIRLOCK_SERVER`           | The Airlock server. The default is `http://localhost:8787`.                                                                                               |
| `AIRLOCK_OPEN`             | When to open the report: `always` (the default), `needed` (only when there is a scan) or `never`. With `never`, the scan runs in Node.js with no browser. |
| `AIRLOCK_FORCE=1`          | Runs the command, also when a package is malicious or suspicious.                                                                                         |
| `AIRLOCK_SKIP=1`           | Runs the package manager with no check.                                                                                                                   |     | `AIRLOCK_PUBLIC_KEY` | The public key of the trusted scanner. With it, Airlock accepts only signed verdicts from the server. |
| `AIRLOCK_TRUST_SERVER=0`   | Does not use verdicts from the server. Airlock scans each unknown package itself.                                                                         |
| `AIRLOCK_NODE`             | The Node.js that the shims use. The default is the Node.js that ran `init`.                                                                               |
| `AIRLOCK_HOME`             | The directory for the shims and the local cache. The default is `~/.airlock`.                                                                             |
| `AIRLOCK_NO_IMAGE_CACHE=1` | Does not use the cached Linux image. Each scan installs the tools again.                                                                                  |
| `AIRLOCK_WORKERS`          | The number of Linux machines for a large npm scan. The default is 1 to 4, from the number of CPUs.                                                        |

When the `CI` variable is set, Airlock does not open a browser, and it does not ask questions. The scan runs in Node.js.

## Commands

| Command                            | Function                                                                                           |
| ---------------------------------- | -------------------------------------------------------------------------------------------------- |
| `airlock init`                     | Installs the shims.                                                                                |
| `airlock uninstall`                | Removes the shims.                                                                                 |
| `airlock run <pm> [args]`          | Checks and runs one package manager command. The shims use this command.                           |
| `airlock scan [options] <spec>...` | Scans packages in Node.js, with no browser. A spec is `name@version` or the path of a `.tgz` file. |                                   | `airlock scanner [--once]` | Scans the packages in the queue of the server, and signs the verdicts. This is the trusted scanner. It needs `AIRLOCK_TOKEN` and `AIRLOCK_SIGNING_KEY`. |
| `airlock keygen`                   | Makes a key pair for the trusted scanner.                                                          | `airlock scan` has these options: |

| Option           | Function                                                                                                   |
| ---------------- | ---------------------------------------------------------------------------------------------------------- |
| `--allow <host>` | Lets package code connect to this host. Use `*` for all hosts. You can use this option more than one time. |
| `--days <n>`     | Moves the clock this number of days before the second import. The default is 30.                           |
| `--json`         | Writes the report as JSON.                                                                                 |

Before you install `airlock` globally, run the commands with `node src/cli.ts`, for example `node src/cli.ts scan left-pad@1.3.0`.

## Read the report

Each finding has a severity. The verdict of a package comes from its highest severity.
The verdict of a command comes from its worst package.

| Severity | Verdict    | Examples                                                                                                                                              |
| -------- | ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| Critical | Malicious  | The package sent a fake secret to a host. The registry sent a file with a different hash.                                                             |
| High     | Suspicious | The package read a file with a fake secret. The package changed `~/.bashrc`, a cron file, a CI workflow or an AI agent configuration.                 |
| Medium   | Review     | The package tried to connect to a host that is not the registry. The package looked for a wallet or an SSH key. The package started `curl` or `wget`. |     | Info | Clean | The package has an install script. The package downloaded a file from GitHub. | Each finding also tells you when it occurred: |

- "in an install script": when Airlock ran the install scripts of the package.
- "on import": when Airlock imported the package.
- "when its program ran": when Airlock ran the program of the package with `--version`.
- "on import, 30 days later, as in CI": after Airlock moved the clock. A finding that occurs only here can be a time bomb, or malware that acts only in CI.

Each report has a link. Only the tab that your terminal opens can run the scan. Other people who open the link see the progress and the result.
The server deletes each report after 7 days.

## Run the server

The server is a Cloudflare Worker with a D1 database. It has these parts:

- The web page that shows the report and runs the scan.
- The API for the cache, the checks and the queue.
- A mirror of the Alpine Linux packages. The Alpine CDN does not let websites use `fetch()`, thus the Worker gets the packages for the browser.
- A relay to the download hosts, for install scripts that download programs.

To run the server on your computer:

1. Make a file with the name `.dev.vars` that has a token for the trusted scanner:

   ```sh
   echo "SCANNER_TOKEN=$(openssl rand -hex 32)" > .dev.vars
   ```

2. Start the server:

   ```sh
   npm run dev
   ```

3. Open <http://localhost:8787>.

To change the web page with live reload, keep the server running, and start Vite in a different terminal:

```sh
npx vite web
```

Then open <http://localhost:5173>. Vite sends the API requests to the server.

To run the trusted scanner on your computer:

1. Make a key pair, and keep it:

   ```sh
   node src/cli.ts keygen
   ```

2. Start the scanner:

   ```sh
   AIRLOCK_TOKEN=<the token in .dev.vars> AIRLOCK_SIGNING_KEY=<the private key> node src/cli.ts scanner
   ```

3. Give the public key to the users as `AIRLOCK_PUBLIC_KEY`.

To put the server on Cloudflare:

1. Make a D1 database:

   ```sh
   npx wrangler d1 create airlock
   ```

2. Write the `database_id` from the output into `wrangler.jsonc`.
3. Make the tables:

   ```sh
   npx wrangler d1 execute airlock --remote --file worker/schema.sql
   ```

4. Set the token of the trusted scanner:

   ```sh
   npx wrangler secret put SCANNER_TOKEN
   ```

5. Deploy:

   ```sh
   npm run deploy
   ```

## Speed

These times are for a scan in Node.js with no cache hit, on an Apple M5 Pro with 48 GB (Node.js 26, unkernel 0.2.0).
"Cold" is the first scan, which makes the cached Linux image. "Warm" is a later scan.
The `vite@6.0.0` lockfile has 60 packages. 13 of them install on a Mac with Apple silicon.

| Scan                           | Before #7                                 | Now, cold | Now, warm                     |
| ------------------------------ | ----------------------------------------- | --------- | ----------------------------- |
| `is-number` (1 package)        | 24 s                                      | 17 s      | 1.3 s                         |
| vite, 13 packages for this Mac | 130 s                                     | 32 s      | 16 s                          |
| vite, all 60 packages          | Failed: no space in the guest after 188 s | n/a       | 16–19 s (4 parallel machines) |

To measure, run `node scripts/bench.ts <package-lock.json>`.
Add `--all` to scan the packages for all platforms, and `--runs N` to scan more than one time.

## Limits

Airlock finds much malware, but it cannot find all malware.
A "clean" verdict does not prove that a package is safe.

- Airlock cannot read encrypted (HTTPS) traffic. It sees only the host and the number of bytes.
- Airlock finds reads of fake secrets from the environment only in Node.js code, and only when the code reads one variable by its name.
- Malware can find that it runs in a test machine. These signs show it:
  `TracerPid` in `/proc/self/status` (from `strace`), "unkernel" in `/proc/version`, one CPU, and a short uptime.
- The machine is Alpine Linux on arm64. A package that acts only on macOS, on Windows or on x86 can hide.
  A package that needs glibc can fail.
- Airlock cannot compile native code. node-gyp runs the commands in `binding.gyp`, and then it stops.
- Airlock imports only the main entry point of each package.
- The first install in a large project can take many minutes, because each package gets a scan.
  The local cache and the shared cache make the next installs fast.
- Airlock does not check Git dependencies, packages from a URL, or packages from a private registry.
- The shims work only in a shell that has `~/.airlock/bin` on `PATH`.
  Programs that start a package manager by its full path, many IDEs, and Docker builds do not use the shims.
  Airlock helps you, but it does not enforce a policy. In CI, run `airlock run npm ci` as a step.

## Privacy

- Your browser sends the list of packages of each check to the server, to show the report.
  The server deletes it after 7 days.
- Local tarballs stay on your computer.
- For the cache, Airlock sends only the start of each hash.

## Safety

Airlock runs the code of the package.
The code runs in a Linux machine inside WebAssembly, and it has no access to your files.
The machine can connect only to the hosts that Airlock lets it connect to.

Do not use `--allow '*'` on a package that you think is malware.
With this option, the package can connect to all public hosts.

## Development

| Command             | Function                                                                |
| ------------------- | ----------------------------------------------------------------------- |
| `npm test`          | Runs the unit tests.                                                    |
| `npm run test:e2e`  | Boots a real machine and scans the test packages that act like malware. |
| `npm run lint`      | Checks the code with Biome.                                             |
| `npm run format`    | Formats the code with Biome.                                            |
| `npm run typecheck` | Checks the types of the CLI, the web page and the Worker.               |
| `npm run build`     | Compiles the command line tool to `dist/`.                              |
| `npm run build:web` | Builds the web page to `web/dist/`.                                     |
| `npm run dev`       | Builds the web page and starts the server on your computer.             |

### Project layout

| Path | Contents |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- || `src/core/scan.ts` | Runs a scan. Node.js and the browser both use it. |
| `src/core/guest.ts` | The scripts and files in the machine: the step runner, the Node.js preload and the home directory. |
| `src/core/sign.ts` | The signatures of verdicts. || `src/core/bait.ts` | The fake secrets, and the search for them in data. |
| `src/core/network.ts` | The network rules, the sink and the network records. |
| `src/core/trace.ts` | Reads the `strace` records. |
| `src/core/report.ts` | The detection rules and the verdicts. |
| `src/core/api.ts` | The API types and the API client. |
| `src/hook/` | The shims, the package managers and the lockfiles. |
| `src/cli.ts` | The command line tool. || `worker/` | The server: a Cloudflare Worker, the relay and the database tables. || `web/` | The web page. |
| `test/` | The tests. The packages in `test/fixtures` act like malware. They send data only to reserved names (`.example`) and documentation addresses. |

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before you open an issue or a pull request.

## Security

To report a security problem, read [SECURITY.md](SECURITY.md).
Do not open a public issue for it.

## License

Airlock is available under the [MIT License](LICENSE).
unkernel, which Airlock uses, is available under the MIT License and GPL-2.0.
