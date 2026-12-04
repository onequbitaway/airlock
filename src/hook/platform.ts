import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

const FLAG = /^(--(os|cpu|libc|force)(=.*)?|-f)$/;
const ENV = /^(npm_config_(os|cpu|libc|force)|yarn_supported_architectures\w*)$/i;
const RC = /^\s*(os|cpu|libc|force)\s*=/m;
const ARCHITECTURES = /supportedArchitectures|supported-architectures/;

/** The CPUs that this computer can run. Apple silicon and Windows on Arm also run x64 code. */
export function hostArchs(platform = process.platform, arch = process.arch): string[] {
  return arch === "arm64" && (platform === "darwin" || platform === "win32")
    ? [arch, "x64"]
    : [arch];
}

/**
 * Why the package manager can install packages for other platforms, or `undefined` when it installs
 * only for this computer. Airlock then scans the packages for all platforms.
 */
export function platformOverride(
  args: string[],
  dirs: string[],
  env: Record<string, string | undefined> = process.env,
  home = homedir(),
): string | undefined {
  const flag = args.find((a) => FLAG.test(a));
  if (flag) return `the ${flag.split("=")[0]} option`;
  const name = Object.keys(env).find((k) => ENV.test(k) && env[k]);
  if (name) return `the ${name} variable`;
  const config = env.XDG_CONFIG_HOME ?? join(home, ".config");
  const files: [string, RegExp][] = [
    ...dirs.flatMap((d): [string, RegExp][] => [
      [join(d, ".npmrc"), RC],
      [join(d, "bunfig.toml"), RC],
      [join(d, "package.json"), ARCHITECTURES],
      [join(d, "pnpm-workspace.yaml"), ARCHITECTURES],
      [join(d, ".yarnrc.yml"), ARCHITECTURES],
    ]),
    [env.npm_config_userconfig ?? env.NPM_CONFIG_USERCONFIG ?? join(home, ".npmrc"), RC],
    [
      env.npm_config_globalconfig ??
        env.NPM_CONFIG_GLOBALCONFIG ??
        join(dirname(dirname(process.execPath)), "etc", "npmrc"),
      RC,
    ],
    [join(home, ".bunfig.toml"), RC],
    [join(home, ".yarnrc.yml"), ARCHITECTURES],
    [join(config, "pnpm", "rc"), RC],
    [join(home, "Library", "Preferences", "pnpm", "rc"), RC],
  ];
  for (const [file, re] of files) {
    if (!existsSync(file)) continue;
    const text = readFileSync(file, "utf8");
    if (re.test(text) || ARCHITECTURES.test(text)) return file;
  }
  return undefined;
}
