import type { ExecResult } from "unkernel";

export type EcosystemName = "npm" | "pypi" | "sh" | "go" | "cargo" | "gem" | "vsix";

/** A package to scan. */
export interface ScanPackage {
  /** npm: `name@version` or a tarball path. PyPI: `name==version`, or any requirement to resolve. */
  spec: string;
  ecosystem?: EcosystemName;
  /** The hash from the lockfile. The scan fails the package if the registry sends other bytes. */
  integrity?: string;
  /** More hashes that the lockfile allows (PyPI lists one for each file of a version). */
  hashes?: string[];
}

/** A package that the download step found, with the commands of its traced steps. */
export interface Item {
  spec: string;
  ecosystem: EcosystemName;
  name: string;
  version: string;
  project: string;
  integrity?: string;
  hashes?: string[];
  /** The hash of the file that the scan got. */
  got?: string;
  error?: string;
  install?: string;
  load?: string;
  bins: string[];
}

/** What an ecosystem can do in the guest. */
export interface Guest {
  /** Run as root. Throw when the command fails. */
  sh(what: string, cmd: string, input?: string | Uint8Array): Promise<ExecResult>;
  /** Run as the user, with no trace. */
  user(cmd: string, env?: Record<string, string>): Promise<ExecResult>;
  /** Write a file as root, readable by all. */
  write(path: string, data: string): Promise<unknown>;
  /** Extract an uncompressed tar archive into `dir` and chown it to the guest user. */
  extract(dir: string, tar: Uint8Array): Promise<void>;
  /** The environment variables that hold fake secrets. */
  watched: string[];
  /** Host-side files provided to the scan, by guest path. */
  files?: Readonly<Record<string, string | Uint8Array>>;
  /** Already-known packages from the same lockfile, used as version hints for transitive deps. */
  hints?: readonly ScanPackage[];
  signal?: AbortSignal;
  /** Make a project directory that looks real, and give its path. */
  project(name: string, files?: Record<string, string>): Promise<string>;
  step(text: string): void;
}

export interface Ecosystem {
  /** Alpine packages that the steps need. */
  apk: string[];
  /** Shell commands, as root, after the Alpine packages. */
  setup?: string;
  /** Registry hosts that package code may reach. */
  hosts: string[];
  /** Get the packages with no package code, and give the steps for each. */
  download(guest: Guest, list: ScanPackage[]): Promise<Item[]>;
  /**
   * For requirements with no exact version: a traced step that resolves them (it can run package code),
   * the file that it writes, and how to read that file as exact packages.
   */
  resolve?(
    list: ScanPackage[],
  ): { cmd: string; file: string; read: (text: string) => ScanPackage[] } | undefined;
}
