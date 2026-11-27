// Runs the tests of the stack under shuttle: threads at work on the same connections and
// sockets, in schedules that shuttle draws. The build gets shuttle's locks and atomics with
// `--cfg tcpip_shuttle` and a target directory of its own.
//
//   node scripts/shuttle.ts                2,000 schedules of each kind for every test
//   node scripts/shuttle.ts <schedules>    as many as that

import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");

function main(): void {
  const schedules = process.argv[2];
  const env: NodeJS.ProcessEnv = { ...process.env, RUSTFLAGS: "--cfg tcpip_shuttle" };
  if (schedules !== undefined) {
    env.TCPIP_SHUTTLE_ITERATIONS = schedules;
  }
  const result = spawnSync(
    "cargo",
    ["test", "--release", "-p", "tcpip-sim", "--test", "shuttle", "--target-dir", resolve(repo, "target", "shuttle")],
    { cwd: repo, env, stdio: "inherit" },
  );
  process.exit(result.status ?? 1);
}

main();
