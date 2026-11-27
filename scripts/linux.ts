// Runs the tests on Linux inside a privileged container: the unit tests, the scripts and the
// simulations, the tests against the kernel's TCP over real interfaces, and the scripts that
// have the kernel's TCP as their target.
//
//   node scripts/linux.ts            everything
//   node scripts/linux.ts <filter>   only the tests and scripts against the kernel whose names contain <filter>

import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, "..");
/// xtun lies next to this repository: the bench builds xtun's reflector from it.
const xtun = resolve(repo, "..", "xtun");
const image = "tcpip-test";

export const volumes = [
  "-v", `${repo}:/src/tcpip:ro`,
  "-v", `${xtun}:/src/xtun:ro`,
  "-v", "tcpip-target:/target",
  "-v", "tcpip-cargo:/usr/local/cargo/registry",
];

export const privileged = [
  "--privileged",
  "--sysctl", "net.ipv6.conf.all.disable_ipv6=0",
  "--sysctl", "net.ipv6.conf.default.disable_ipv6=0",
  "--sysctl", "net.ipv4.conf.all.rp_filter=0",
  "--sysctl", "net.ipv4.conf.default.rp_filter=0",
];

export const environment = [
  "-e", "CARGO_TARGET_DIR=/target",
];

export function buildImage(): string {
  const result = spawnSync(
    "docker",
    ["build", "-q", "-t", image, resolve(here, "linux")],
    { encoding: "utf8" },
  );
  if (result.status !== 0) {
    throw new Error(`building the image failed:\n${result.stderr}`);
  }
  return image;
}

function main(): void {
  const filter = process.argv[2] ?? "";
  buildImage();
  const summary = "grep -E '^test result|FAILED|panicked|^error'";
  const script = [
    "set -e",
    "uname -r",
    filter === "" ? `cargo test --release --locked --workspace --features tokio 2>&1 | ${summary}` : "true",
    `cargo test --release --locked --no-fail-fast --features xtun --test kernel -- --ignored --test-threads=1 --nocapture ${filter} 2>&1 | grep -vE '^\\s*$'`,
    `cargo test --release --locked --no-fail-fast -p tcpip-sim --features kernel --test both -- --ignored --test-threads=1 ${filter} 2>&1 | grep -vE '^\\s*$'`,
  ].join("\n");
  const result = spawnSync(
    "docker",
    ["run", "--rm", ...privileged, ...volumes, ...environment, "-w", "/src/tcpip", image, "sh", "-c", script],
    { stdio: "inherit" },
  );
  process.exit(result.status ?? 1);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main();
}
