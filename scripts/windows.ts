// Runs the tests on a Windows machine over SSH: the unit tests and the loop that drives a port,
// the tests against the kernel's TCP over real Wintun adapters, and the scripts that have the
// kernel's TCP as their target. The machine is the one xtun's script describes: an SSH server
// that lets the key of xtun's `scripts/vm/common.ts` in as an administrator, a Rust toolchain
// and the Microsoft C++ build tools. This script brings `wintun.dll` along, and the source tree
// with its dependencies.
//
//   node scripts/windows.ts <user@address>            everything
//   node scripts/windows.ts <user@address> <filter>   only the tests and scripts against the
//                                                     kernel whose names contain <filter>
//
// While the tests run, Windows Firewall is off for the public profile, where Windows puts a new
// adapter as a network it has not identified, and a firewall rule lets inbound traffic to the
// test subnets through on adapters of any other profile. With the firewall on, its stealth
// mode answers a packet for a port nobody listens on with nothing, neither a reset nor a port
// unreachable, and on the test machine no setting of stealth mode alone changed that; the tests
// need the answers of the kernel's TCP and UDP. Every other interface of the public
// profile goes without the firewall for as long. When the run ends, the profile is on again if
// it was on, and the rule is gone.

import process from "node:process";

import { type Guest, guest, powershell, pushTools, sshMust, sshShown, withFirewall } from "../../xtun/scripts/vm/windows.ts";
import { checkRust, sourceArchive } from "./source.ts";

/// The subnets of the tests against the kernel and of the scripts that have it as their target.
const testAddresses = "10.88.0.0/15,fd88::/16";

/// Runs `action` with the firewall off for the public profile, and turns it on again
/// afterwards if it was on.
function withoutPublicFirewall<T>(machine: Guest, action: () => T): T {
  const enabled = powershell(machine.target, "(Get-NetFirewallProfile -Name Public).Enabled").trim();
  if (enabled !== "True") {
    return action();
  }
  powershell(machine.target, "Set-NetFirewallProfile -Name Public -Enabled False");
  try {
    return action();
  } finally {
    powershell(machine.target, "Set-NetFirewallProfile -Name Public -Enabled True");
  }
}

function main(): void {
  const [target, filter = ""] = process.argv.slice(2);
  const machine = guest(target, "node scripts/windows.ts <user@address> [filter]");
  checkRust(sshMust(machine.target, "rustc --version").trim());
  pushTools(machine);
  const profile = sshMust(machine.target, "echo %USERPROFILE%").trim();
  const source = `${profile}\\tcpip-test`;
  const targetDir = `${profile}\\tcpip-target`;
  // Without the parentheses, `if` would take everything after its condition as its own.
  sshMust(machine.target, `(if exist "${source}" rmdir /s /q "${source}") & mkdir "${source}" && tar -xf - -C "${source}"`, sourceArchive());
  const status = withoutPublicFirewall(machine, () => withFirewall(machine, testAddresses, () => {
    const cargo = `cd /d "${source}\\tcpip" && set CARGO_TARGET_DIR=${targetDir}&& set XTUN_WINTUN=${machine.tools}\\wintun.dll&& cargo test --release --offline --locked`;
    const kernel = `--no-fail-fast -- --ignored --test-threads=1 ${filter}`;
    const steps = [
      filter === "" ? `${cargo} --lib --test drive` : "",
      `${cargo} --features xtun --test kernel ${kernel}`,
      `${cargo} -p tcpip-sim --features kernel --test both ${kernel}`,
    ].filter((step) => step !== "");
    let failed = 0;
    for (const step of steps) {
      const ended = sshShown(machine.target, step);
      failed = failed === 0 ? ended : failed;
    }
    return failed;
  }));
  process.exit(status);
}

main();
