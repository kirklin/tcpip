// Runs the tests on an Android emulator, as root: the unit tests and the loop that drives a
// port, the tests against the kernel's TCP over real interfaces, and the scripts that have the
// kernel's TCP as their target. The emulator is the one of xtun's script, which lies next to
// this repository, with what it needs: the Android SDK with its emulator, a system image with
// Google APIs for this machine's processor, the NDK, and the Rust target for Android.
//
//   node scripts/android.ts            everything
//   node scripts/android.ts <filter>   only the tests and scripts against the kernel whose
//                                      names contain <filter>

import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { adb, boot, linker, serial, shell, target, waitUntilGone } from "../../xtun/scripts/android.ts";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const guest = "/data/local/tmp/tcpip";

/// A test program, and whether it runs on real interfaces.
interface Program {
  path: string;
  onInterfaces: boolean;
}

/// Builds the test programs and returns where they are.
function build(): Program[] {
  const rustup = `${process.env.HOME}/.cargo/bin`;
  const variable = `CARGO_TARGET_${target.toUpperCase().replaceAll("-", "_")}_LINKER`;
  // The compiler of rustup comes first: only it has the target.
  const env = { ...process.env, PATH: `${rustup}:${process.env.PATH}`, [variable]: linker() };
  const builds: [string[], boolean][] = [
    [["--lib", "--test", "drive"], false],
    [["--features", "xtun", "--test", "kernel"], true],
    [["-p", "tcpip-sim", "--features", "kernel", "--test", "both"], true],
  ];
  const programs: Program[] = [];
  for (const [selection, onInterfaces] of builds) {
    const listing = spawnSync(`${rustup}/cargo`, ["test", "--release", "--locked", "--target", target, ...selection, "--no-run", "--message-format=json"], {
      cwd: repo,
      env,
      encoding: "utf8",
      maxBuffer: 256 * 1024 * 1024,
    });
    if (listing.status !== 0) {
      throw new Error(`building the tests failed:\n${listing.stderr}`);
    }
    for (const line of listing.stdout.trim().split("\n")) {
      const message = JSON.parse(line);
      if (message.reason === "compiler-artifact" && message.executable) {
        programs.push({ path: message.executable as string, onInterfaces });
      }
    }
  }
  return programs;
}

function main(): void {
  const filter = process.argv[2] ?? "";
  const programs = build();
  const started = boot();
  let status = 1;
  try {
    console.log(`Android ${shell("getprop ro.build.version.release").out}, ${shell("uname -rm").out}`);
    shell(`rm -rf ${guest} && mkdir -p ${guest}`);
    for (const program of programs) {
      const pushed = spawnSync(adb, ["-s", serial, "push", program.path, `${guest}/`], { encoding: "utf8" });
      if (pushed.status !== 0) {
        throw new Error(`pushing ${program.path} failed:\n${pushed.stderr}`);
      }
    }
    const rules = ["ip rule", "ip -6 rule"];
    // An application reaches its interface through the network the system made for it; the
    // tests reach theirs through the main routing table, which a rule puts first while they
    // run. Android keeps the IPv6 routes of each interface in a table of the interface's own;
    // with 0 a new interface has them in the main table, as its IPv4 routes are.
    const table = "/proc/sys/net/ipv6/conf/default/accept_ra_rt_table";
    const lines = [
      `cd ${guest}`,
      "export TMPDIR=/data/local/tmp",
      ...rules.map((rule) => `${rule} add pref 1 lookup main`),
      `table=$(cat ${table})`,
      `echo 0 > ${table}`,
      "status=0",
    ];
    for (const program of programs) {
      const name = program.path.split("/").pop() as string;
      if (program.onInterfaces) {
        lines.push(`./${name} --ignored --test-threads=1 ${filter} || status=1`);
      } else if (filter === "") {
        lines.push(`./${name} || status=1`);
      }
    }
    lines.push(`echo $table > ${table}`, ...rules.map((rule) => `${rule} del pref 1`), "exit $status");
    status = spawnSync(adb, ["-s", serial, "shell", lines.join("\n")], { stdio: "inherit" }).status ?? 1;
  } finally {
    if (started) {
      spawnSync(adb, ["-s", serial, "emu", "kill"]);
      waitUntilGone();
    }
  }
  process.exit(status);
}

main();
