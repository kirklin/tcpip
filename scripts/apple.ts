// Runs the tests on this Mac and in the iOS Simulator: the unit tests and the loop that drives a
// port, the tests against the kernel's TCP over real utun interfaces, and the scripts that have
// the kernel's TCP as their target. Builds as the current user, runs what needs no interface
// as the user, and asks for the administrator password once for the rest, which runs as root.
// The iOS part needs Xcode with an iOS runtime and the source of Rust's standard library
// (`rustup component add rust-src`); it uses xtun's script, which lies next to this repository.
//
//   node scripts/apple.ts            everything
//   node scripts/apple.ts <filter>   only the tests and scripts against the kernel whose names
//                                    contain <filter>
//
// A program in a simulator runs as the user, who may not make a utun interface: the tests on
// interfaces that are built for iOS run as root as programs of the simulator's runtime outside
// a simulated iPhone, which find their system libraries under the runtime's files.

import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { inSimulator, runtime, target as simulator } from "../../xtun/scripts/ios.ts";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const rustup = `${process.env.HOME}/.cargo/bin`;

/// What is built: the programs that need no interface, and those that run on interfaces.
const selections: [string[], boolean][] = [
  [["--lib", "--test", "drive"], false],
  [["--features", "xtun", "--test", "kernel"], true],
  [["-p", "tcpip-sim", "--features", "kernel", "--test", "both"], true],
];

interface Built {
  units: string[];
  onInterfaces: string[];
}

/// Builds the test programs for this Mac, or for the simulator when `target` is given.
function build(target?: string): Built {
  // The compiler of rustup comes first. For the simulator it builds the standard library from
  // its source, which a stable compiler does only when told that it may.
  const env = { ...process.env, PATH: `${rustup}:${process.env.PATH}`, ...(target === undefined ? {} : { RUSTC_BOOTSTRAP: "1" }) };
  const forTarget = target === undefined ? [] : ["-Zbuild-std", "--target", target];
  const built: Built = { units: [], onInterfaces: [] };
  for (const [selection, onInterfaces] of selections) {
    const listing = spawnSync(`${rustup}/cargo`, ["test", "--release", "--locked", ...forTarget, ...selection, "--no-run", "--message-format=json"], {
      cwd: repo,
      env,
      encoding: "utf8",
      maxBuffer: 256 * 1024 * 1024,
    });
    if (listing.status !== 0) {
      throw new Error(`building the tests${target === undefined ? "" : ` for ${target}`} failed:\n${listing.stderr}`);
    }
    for (const line of listing.stdout.trim().split("\n")) {
      const message = JSON.parse(line);
      if (message.reason === "compiler-artifact" && message.executable) {
        (onInterfaces ? built.onInterfaces : built.units).push(message.executable as string);
      }
    }
  }
  return built;
}

/// Runs a program as it is, and says whether it passed.
function passes(program: string, args: string[], env: NodeJS.ProcessEnv = process.env): boolean {
  console.log(`\n${program.split("/").pop()}`);
  return spawnSync(program, args, { stdio: "inherit", cwd: repo, env }).status === 0;
}

function main(): void {
  const [mode, ...rest] = process.argv.slice(2);
  if (mode === "--privileged") {
    // The part that runs as root: the macOS programs, then those of the simulator.
    const [filter, root, macCount, ...programs] = rest;
    const args = ["--ignored", "--test-threads=1", ...(filter === "" ? [] : [filter])];
    let passed = true;
    programs.forEach((program, index) => {
      const env = index < Number(macCount) ? process.env : { ...process.env, DYLD_ROOT_PATH: root };
      passed = passes(program, args, env) && passed;
    });
    process.exit(passed ? 0 : 1);
  }
  const filter = mode ?? "";
  const mac = build();
  const ios = build(simulator);
  const chosen = runtime();
  let passed = true;
  if (filter === "") {
    for (const program of mac.units) {
      passed = passes(program, []) && passed;
    }
    passed = inSimulator(chosen, ios.units) && passed;
  }
  console.log("built; the tests on interfaces run as root and ask for the password");
  const privileged = spawnSync(
    "sudo",
    [process.execPath, fileURLToPath(import.meta.url), "--privileged", filter, chosen.runtimeRoot, String(mac.onInterfaces.length), ...mac.onInterfaces, ...ios.onInterfaces],
    { stdio: "inherit" },
  );
  process.exit(privileged.status === 0 && passed ? 0 : 1);
}

main();
