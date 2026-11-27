// The source tree that a machine elsewhere builds from, with the dependencies vendored so that
// the machine builds without a network.

import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { must, root } from "../../xtun/scripts/vm/common.ts";

export const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/// The files of the repository that git knows or would add.
function files(): string[] {
  return must("git", ["ls-files", "--cached", "--others", "--exclude-standard", "-z"], { cwd: repo })
    .split("\0")
    .filter((file) => file !== "" && existsSync(resolve(repo, file)));
}

/// The source tree as one archive, in a directory `tcpip`, with the dependencies of this
/// workspace vendored next to it and a cargo configuration that builds from those.
export function sourceArchive(): Buffer {
  // A directory of this process alone, so that runs on several systems can go on at once.
  const staging = resolve(root, `tcpip-source-${process.pid}`);
  rmSync(staging, { recursive: true, force: true });
  mkdirSync(resolve(staging, ".cargo"), { recursive: true });
  try {
    const vendor = resolve(staging, "vendor");
    const config = must("cargo", ["vendor", "--locked", "--versioned-dirs", vendor], { cwd: repo });
    writeFileSync(resolve(staging, ".cargo/config.toml"), config.replaceAll(vendor, "vendor"));
    const archive = resolve(staging, "source.tar");
    // The attributes macOS keeps next to a file mean nothing to a guest, whose tar fails on them.
    const plain = ["--no-xattrs", "--no-mac-metadata"];
    must("tar", ["-cf", archive, ...plain, "-C", staging, "vendor", ".cargo"]);
    const list = resolve(staging, "files");
    writeFileSync(list, files().join("\0"));
    must("tar", ["-rf", archive, ...plain, "-s", ",^,tcpip/,", "-C", repo, "--null", "-T", list]);
    return readFileSync(archive);
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
}

/// The oldest Rust that builds the library, from its manifest.
export function oldestRust(): [number, number] {
  const manifest = readFileSync(resolve(repo, "Cargo.toml"), "utf8");
  const found = /^rust-version = "(\d+)\.(\d+)"/m.exec(manifest);
  if (found === null) {
    throw new Error("the manifest names no rust-version");
  }
  return [Number(found[1]), Number(found[2])];
}

/// Fails unless `version`, what `rustc --version` printed, is at least the oldest Rust that
/// builds the library.
export function checkRust(version: string): void {
  const [major, minor] = version.split(" ")[1].split(".").map(Number);
  const [needMajor, needMinor] = oldestRust();
  if (major < needMajor || (major === needMajor && minor < needMinor)) {
    throw new Error(`the machine has ${version}, older than the ${needMajor}.${needMinor} the library needs`);
  }
}
