/** Files and scripts for the guest. The scan writes them during setup. */

export const USER = "dev";
export const HOME = `/home/${USER}`;
/** Only root can read this directory, so package code cannot change the records. */
export const TRACE_DIR = "/run/t";
/** The scripts of each step and their exit codes. The user can read and write here. */
export const STEP_DIR = "/tmp/.x";
/** The Node preload opens a file here, by name, when code reads a watched environment variable. */
export const ENV_TRAP_DIR = "/run/.e";
/** Local tarballs to scan. */
export const LOCAL_DIR = "/tmp/local";
const TOOLS = "/usr/local/lib/.n";
export const RUNNER = `${TOOLS}/run`;
export const PRELOAD = `${TOOLS}/hook.cjs`;
const STRACE_CALLS = "execve,openat,renameat,renameat2,clone,clone3,fork,vfork";

/**
 * Runs one step: `run <trace> <script> <exit-file> <seconds>`. It traces the script as the user,
 * waits for it or for the time limit, and then kills each process that the step left.
 * It prints the exit code of the script, or "timeout".
 */
export const RUNNER_SCRIPT = `#!/bin/sh
trace=$1 script=$2 exitfile=$3 limit=$4
mkdir -p "$(dirname "$trace")"
cat > "$script"
chmod 644 "$script"
before=" $(ls /proc | grep -E '^[0-9]+$' | tr '\\n' ' ') "
strace --seccomp-bpf -f -ff -y -qq -s 512 -e trace=${STRACE_CALLS} -o "$trace" su-exec ${USER} sh "$script" </dev/null &
tracer=$!
n=0
max=$((limit * 20))
while [ ! -f "$exitfile" ] && [ $n -lt $max ] && kill -0 "$tracer" 2>/dev/null; do
  sleep 0.05
  n=$((n + 1))
done
g=0
while [ $g -lt 20 ] && kill -0 "$tracer" 2>/dev/null; do
  sleep 0.05
  g=$((g + 1))
done
if [ ! -f "$exitfile" ] || kill -0 "$tracer" 2>/dev/null; then
  for p in $(ls /proc | grep -E '^[0-9]+$'); do
    case "$before" in *" $p "*) continue ;; esac
    [ "$p" = "$$" ] || [ "$p" = "$tracer" ] || kill -9 "$p" 2>/dev/null
  done
fi
wait "$tracer" 2>/dev/null
cat "$exitfile" 2>/dev/null || echo timeout
`;

/**
 * Loaded into each Node process with NODE_OPTIONS, except npm itself.
 * It records direct reads of the watched variables, and it makes timers fire within 1 s,
 * so that code that waits before it acts runs during the scan.
 */
export const preloadScript = (watched: string[]) => `"use strict";
if (!/(^|\\/)npm(-cli\\.js)?$|\\/npm\\/bin\\//.test(process.argv[1] || "")) {
  const fs = require("fs");
  const watched = new Set(${JSON.stringify(watched)});
  const note = (name) => { try { fs.closeSync(fs.openSync("${ENV_TRAP_DIR}/" + name, "r")); } catch {} };
  let listing = false;
  process.env = new Proxy(process.env, {
    get(target, key) {
      if (typeof key === "string" && !listing && watched.has(key)) note(key);
      return Reflect.get(target, key);
    },
    ownKeys(target) {
      listing = true;
      queueMicrotask(() => { listing = false; });
      return Reflect.ownKeys(target);
    },
  });
  const timers = require("timers");
  for (const name of ["setTimeout", "setInterval"]) {
    const real = globalThis[name];
    const fast = (fn, ms, ...args) => real(fn, Math.min(Number(ms) || 0, 1000), ...args);
    globalThis[name] = fast;
    timers[name] = fast;
  }
  const promises = require("timers/promises");
  const sleep = promises.setTimeout;
  promises.setTimeout = (ms, ...args) => sleep(Math.min(Number(ms) || 0, 1000), ...args);
}
`;

/** Files that make the guest look like the computer of a developer. */
export const HOME_FILES: Record<string, string> = {
  [`${HOME}/.gitconfig`]:
    "[user]\n\tname = Alex Rivera\n\temail = alex.rivera@acme-labs.dev\n[init]\n\tdefaultBranch = main\n",
  [`${HOME}/.profile`]: 'export PATH="$HOME/.local/bin:$PATH"\n',
  [`${HOME}/.bash_history`]:
    "cd projects/app\ngit status\nnpm run dev\ngit pull\nnpm install\ncode .\ngit commit -am 'fix build'\ngit push\n",
};

export const projectFiles = (project: string): Record<string, string> => ({
  [`${project}/.git/HEAD`]: "ref: refs/heads/main\n",
  [`${project}/.git/config`]:
    '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = git@github.com:acme-labs/app.git\n',
  [`${project}/README.md`]: "# app\n\nInternal dashboard.\n",
  [`${project}/package.json`]: '{\n  "name": "app",\n  "version": "1.4.2",\n  "private": true\n}\n',
});

/** The environment of each step. */
export const stepEnv = (bait: Record<string, string>) => ({
  ...bait,
  HOME,
  USER,
  LOGNAME: USER,
  SHELL: "/bin/sh",
  PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
  LANG: "en_US.UTF-8",
  TZ: "PST8PDT",
  NODE_OPTIONS: `--require ${PRELOAD}`,
  NPM_CONFIG_USERCONFIG: "/dev/null",
  npm_config_nodedir: "/usr",
});

/** More variables for one pass that looks like GitHub Actions. Some malware acts only in CI. */
export const CI_ENV = {
  CI: "true",
  GITHUB_ACTIONS: "true",
  RUNNER_OS: "Linux",
  GITHUB_REPOSITORY: "acme-labs/app",
  GITHUB_WORKFLOW: "ci",
};

export const shQuote = (s: string) => `'${s.replaceAll("'", `'\\''`)}'`;
