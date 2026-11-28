// Measures the stack against the kernel's TCP on a real Linux interface in a privileged
// container: servers on the stack, the kernel's sockets as their clients. The same servers on
// gVisor's netstack and on smoltcp are measured the same way, and xtun's reflector, which does
// no TCP of its own, says what the interface carries at most.
//
//   node scripts/bench.ts [rounds] [filter]
//
// With a filter, only the configurations whose names contain it are measured. Ends with a
// comparison of the stack with netstack, and fails if the stack is behind in any measurement.

import { spawnSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { buildImage, environment, privileged, volumes } from "./linux.ts";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const container = "tcpip-bench";
const load = "/target/release/load";
/// xtun's programs are built apart: one of them has the name of a program of this repository.
const reflect = "/target/xtun/release/reflect";
const peer = "10.80.0.2";

interface Run {
  code: number;
  out: string;
  err: string;
}

function run(command: string, args: string[], options: { cwd?: string; env?: NodeJS.ProcessEnv } = {}): Run {
  const result = spawnSync(command, args, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024, ...options });
  if (result.error) {
    throw result.error;
  }
  return { code: result.status ?? -1, out: (result.stdout ?? "").trim(), err: (result.stderr ?? "").trim() };
}

function shell(command: string): Run {
  return run("docker", ["exec", container, "sh", "-c", command]);
}

function sleep(seconds: number): void {
  spawnSync("sleep", [String(seconds)]);
}

/// What is measured of a server.
type Measure = "up" | "down" | "up1k" | "down1k" | "up10k" | "connects" | "echo" | "udp" | "idle";

interface Config {
  name: string;
  /// The name of the server's process.
  process: string;
  /// The program and its arguments, as the container runs them.
  command: string;
  /// The measurements that are taken; all of them without it.
  only?: Measure[];
  /// Whether a measurement that fails ends the run. It does for the stack itself.
  strict: boolean;
}

interface Result {
  up: number;
  down: number;
  up1k: number;
  down1k: number;
  up10k: number;
  connects: number;
  echo: number;
  echoTail: number;
  /// Millions of datagrams of 100 bytes a second that the sink for datagrams received.
  udp: number;
  idleKb: number;
  cpu: number;
}

/// A result with nothing measured.
function nothing(): Result {
  return { up: NaN, down: NaN, up1k: NaN, down1k: NaN, up10k: NaN, connects: NaN, echo: NaN, echoTail: NaN, udp: NaN, idleKb: NaN, cpu: NaN };
}

/// Waits until the kernel has let go of the connections of what ran before. Connections whose
/// program is gone linger as orphans and send what they had queued; while there are thousands
/// of them the kernel's TCP is short of memory and keeps the buffers of every new connection
/// small, and a transfer measured then is measured wrong. The count is the kernel's own,
/// across all its network namespaces.
function settled(): void {
  const orphans = (): number => Number(shell("awk '/^TCP:/ { print $5 }' /proc/net/sockstat").out);
  const began = Date.now();
  while (orphans() > 100) {
    if (Date.now() - began > 300_000) {
      throw new Error(`the kernel still has ${orphans()} orphaned connections after five minutes`);
    }
    sleep(1);
  }
  const waited = (Date.now() - began) / 1000;
  if (waited > 2) {
    console.log(`  waited ${waited.toFixed(0)} s for the kernel to let go of orphaned connections`);
  }
}

function start(config: Config): number {
  shell("pkill -x load; for name in serve smol netstack reflect iperf3; do pkill -x $name; done; while pgrep -x 'serve|smol|netstack|reflect' > /dev/null; do sleep 0.1; done");
  settled();
  const pid = Number(shell(`${config.command} > /tmp/serve.log 2>&1 & echo $!`).out);
  for (let i = 0; i < 300; i += 1) {
    if (shell("grep -q '^ready' /tmp/serve.log").code === 0) {
      sleep(0.3);
      return pid;
    }
    sleep(0.1);
  }
  throw new Error(`${config.name} did not start:\n${shell("cat /tmp/serve.log").out}`);
}

function stop(config: Config): string {
  shell(`pkill -x load; pkill -TERM -x ${config.process}; while pgrep -x ${config.process} > /dev/null; do sleep 0.1; done`);
  return shell("cat /tmp/serve.log").out;
}

function cpuSeconds(pid: number): number {
  const fields = shell(`cat /proc/${pid}/stat`).out.split(") ")[1].split(" ");
  return (Number(fields[11]) + Number(fields[12])) / 100;
}

function residentKb(pid: number): number {
  return Number(shell(`awk '/^VmRSS/ { print $2 }' /proc/${pid}/status`).out);
}

function measured(args: string): number[] {
  // A measurement that hangs is ended: nothing here takes five minutes.
  const result = shell(`timeout 300 ${load} ${args}`);
  if (result.code !== 0) {
    throw new Error(`load ${args} failed:\n${result.out}\n${result.err}\n${shell("tail -5 /tmp/serve.log").out}`);
  }
  console.log(`  ${args}: ${result.out}`);
  return result.out.split(/\s+/).map(Number);
}

/// The memory of the servers' process that 10,000 open connections with nothing on them
/// account for, per connection, in KiB. Taken first, of a process that has done nothing else:
/// what a server keeps from earlier work would hide it.
function idleMemory(pid: number): number {
  const count = 10_000;
  const before = residentKb(pid);
  shell(`${load} hold ${peer} ${count} > /tmp/hold.log 2>&1 &`);
  for (let i = 0; i < 600; i += 1) {
    if (shell("grep -q '^held' /tmp/hold.log").code === 0) {
      sleep(1);
      const after = residentKb(pid);
      shell("pkill -x load; while pgrep -x load > /dev/null; do sleep 0.1; done");
      sleep(1);
      console.log(`  hold ${count}: ${before} KiB before, ${after} KiB with them`);
      return (after - before) / count;
    }
    sleep(0.1);
  }
  shell("pkill -x load");
  throw new Error(`the connections did not open:\n${shell("cat /tmp/hold.log").out}`);
}

function measure(config: Config): Result {
  const result = nothing();
  // Each group of measurements has a server of its own that has done nothing before: what
  // thousands of connections leave behind in a server does not weigh on what is measured
  // next.
  const group = (measures: [Measure, (pid: number) => void][]): void => {
    const wanted = measures.filter(([what]) => config.only === undefined || config.only.includes(what));
    if (wanted.length === 0) {
      return;
    }
    const pid = start(config);
    for (const [what, how] of wanted) {
      try {
        how(pid);
      } catch (error) {
        if (config.strict) {
          throw error;
        }
        console.log(`  ${what} failed: ${String(error).split("\n").slice(0, 3).join(" | ")}`);
      }
    }
    // What the server counted, for whoever wonders about a number.
    for (const line of stop(config).split("\n").filter((line) => /^(dropped|segments)/.test(line))) {
      console.log(`  ${line}`);
    }
  };
  group([
    ["idle", (pid) => {
      result.idleKb = idleMemory(pid);
    }],
  ]);
  group([
    ["udp", () => {
      result.udp = measured(`udp ${peer} 6 100`)[0] / 1e6;
    }],
  ]);
  group([
    ["up", (pid) => {
      const before = cpuSeconds(pid);
      [result.up] = measured(`up ${peer} 6 1`);
      // The upload runs seven seconds: one before the count starts, six counted.
      result.cpu = (cpuSeconds(pid) - before) / Math.max((result.up * 7) / 8, 0.001);
    }],
    ["down", () => {
      [result.down] = measured(`down ${peer} 6 1`);
    }],
    ["echo", () => {
      [result.echo, result.echoTail] = measured(`echo ${peer} 20000 64`);
    }],
  ]);
  group([
    ["connects", () => {
      [result.connects] = measured(`connect ${peer} 5 64`);
    }],
  ]);
  group([
    ["up1k", () => {
      [result.up1k] = measured(`up ${peer} 6 1000`);
    }],
    ["down1k", () => {
      [result.down1k] = measured(`down ${peer} 6 1000`);
    }],
  ]);
  group([
    ["up10k", () => {
      [result.up10k] = measured(`up ${peer} 6 10000`);
    }],
  ]);
  return result;
}

/// What the interface carries when nothing but the kernel does TCP: xtun's reflector hands
/// what it reads back to the kernel, and iperf3 runs through it from the kernel to the kernel.
function reflected(config: Config): Result {
  start(config);
  shell("iperf3 -s -B 10.80.0.1 -D");
  sleep(0.5);
  const gbit = (extra: string): number => {
    const result = shell(`iperf3 -c ${peer} -t 6 -O 1 -J ${extra}`);
    if (result.code !== 0) {
      throw new Error(`iperf3 ${extra} failed:\n${result.out}\n${result.err}`);
    }
    return JSON.parse(result.out).end.sum_received.bits_per_second / 1e9;
  };
  const up = gbit("");
  const down = gbit("-R");
  console.log(`  up ${up.toFixed(3)}, down ${down.toFixed(3)}`);
  shell("pkill -x iperf3");
  stop(config);
  return { ...nothing(), up, down };
}

const serve = "/target/release/serve";
const smol = "/target/release/smol";
const netstack = "/src/tcpip/target/bench/netstack";

const configs: Config[] = [
  { name: "tcpip, segments of 64 KiB", process: "serve", command: `${serve} --offload on`, strict: true },
  { name: "tcpip, packets of the MTU", process: "serve", command: `${serve} --offload off`, strict: true },
  { name: "tcpip, segments of 64 KiB, 4 queues", process: "serve", command: `${serve} --offload on --queues 4`, strict: true },
  { name: "netstack, segments of 64 KiB", process: "netstack", command: `${netstack} --offload on`, strict: false },
  { name: "netstack, packets of the MTU", process: "netstack", command: `${netstack} --offload off`, strict: false },
  // smoltcp looks at every socket in every poll and gives each its buffers for good: it is
  // given as many sockets as a measurement needs.
  { name: "smoltcp, 256 sockets", process: "smol", command: `${smol} --sinks 256 --sources 8`, only: ["up", "down", "connects", "echo", "udp"], strict: false },
  { name: "smoltcp, 1,100 sockets", process: "smol", command: `${smol} --sinks 1100 --sources 1100`, only: ["up1k", "down1k"], strict: false },
  { name: "smoltcp, 10,500 sockets", process: "smol", command: `${smol} --sinks 10500 --sources 8`, only: ["up10k"], strict: false },
  { name: "reflector, segments of 64 KiB", process: "reflect", command: `${reflect} xtun pass --offload on`, strict: false },
  { name: "reflector, packets of the MTU", process: "reflect", command: `${reflect} xtun pass --offload off`, strict: false },
];

function percentile(values: number[], fraction: number): number {
  const sorted = values.filter((value) => !Number.isNaN(value)).sort((a, b) => a - b);
  return sorted.length === 0 ? NaN : sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * fraction))];
}

/// Builds the servers on netstack for the container's processor, from the Go modules this
/// machine has.
function buildNetstack(): void {
  const arch = run("docker", ["version", "--format", "{{.Server.Arch}}"]).out;
  const out = resolve(repo, "target/bench/netstack");
  mkdirSync(dirname(out), { recursive: true });
  const built = run("go", ["build", "-o", out, "."], {
    cwd: resolve(repo, "bench/netstack"),
    env: { ...process.env, GOOS: "linux", GOARCH: arch, CGO_ENABLED: "0", GOFLAGS: "-mod=mod" },
  });
  if (built.code !== 0) {
    throw new Error(`building the servers on netstack failed:\n${built.err}`);
  }
}

/// The measurements in which more is better, and those in which less is.
const more: (keyof Result)[] = ["up", "down", "up1k", "down1k", "up10k", "connects", "udp"];
const less: (keyof Result)[] = ["echo", "echoTail", "idleKb", "cpu"];

function main(): void {
  const rounds = Number(process.argv[2] ?? "3");
  const chosen = configs.filter((config) => config.name.includes(process.argv[3] ?? ""));
  if (chosen.some((config) => config.process === "netstack")) {
    buildNetstack();
  }
  const image = buildImage();
  run("docker", ["rm", "-f", container]);
  const started = run("docker", [
    "run", "-d",
    // Reaps the servers that exit; a zombie would still match `pgrep`.
    "--init",
    "--name", container,
    ...privileged,
    "--ulimit", "nofile=1048576:1048576",
    "--sysctl", "net.ipv4.ip_local_port_range=1024 65535",
    // The client ports come back in every run; without TIME_WAIT a closed connection frees
    // its port at once.
    "--sysctl", "net.ipv4.tcp_max_tw_buckets=0",
    ...volumes, ...environment, "-w", "/src/tcpip", image, "sleep", "infinity",
  ]);
  if (started.code !== 0) {
    throw new Error(started.err);
  }
  console.log(shell("uname -r; nproc").out.split("\n").join(", "));
  console.log(shell("cargo build --release --locked --manifest-path bench/Cargo.toml 2>&1 | tail -1").out);
  if (chosen.some((config) => config.process === "reflect")) {
    console.log(shell("cd /src/xtun && CARGO_TARGET_DIR=/target/xtun cargo build --release --locked -p xtun-bench 2>&1 | tail -1").out);
  }
  const results = new Map<string, Result[]>();
  for (let round = 0; round < rounds; round += 1) {
    for (const config of chosen) {
      console.log(`round ${round + 1} ${config.name}`);
      const result = config.process === "reflect" ? reflected(config) : measure(config);
      results.set(config.name, [...(results.get(config.name) ?? []), result]);
      console.log(`  ${JSON.stringify(result)}`);
    }
  }
  const median = (name: string, key: keyof Result): number => percentile((results.get(name) ?? []).map((result) => result[key]), 0.5);
  const shown = (value: number, digits: number): string => (Number.isNaN(value) ? "-" : value.toFixed(digits));
  console.log("\nmedians over rounds");
  console.log(
    "config | up Gbit/s | down Gbit/s | up, 1,000 connections | down, 1,000 connections | up, 10,000 connections | " +
      "connections a second | echo µs | p99 µs | million datagrams a second | KiB per idle connection | CPU s per GB up",
  );
  for (const config of chosen) {
    const pick = (key: keyof Result, digits: number) => shown(median(config.name, key), digits);
    console.log(
      `${config.name} | ${pick("up", 2)} | ${pick("down", 2)} | ${pick("up1k", 2)} | ${pick("down1k", 2)} | ${pick("up10k", 2)} | ` +
        `${pick("connects", 0)} | ${pick("echo", 1)} | ${pick("echoTail", 1)} | ${pick("udp", 3)} | ${pick("idleKb", 2)} | ${pick("cpu", 3)}`,
    );
  }
  // The stack against netstack, each way of carrying packets against the same.
  let behind = 0;
  for (const kind of ["segments of 64 KiB", "packets of the MTU"]) {
    const [ours, theirs] = [`tcpip, ${kind}`, `netstack, ${kind}`];
    if (!results.has(ours) || !results.has(theirs)) {
      continue;
    }
    console.log(`\ntcpip against netstack, ${kind}`);
    for (const key of [...more, ...less]) {
      const [a, b] = [median(ours, key), median(theirs, key)];
      if (Number.isNaN(a) || Number.isNaN(b)) {
        console.log(`  ${key}: ${shown(a, 3)} against ${shown(b, 3)}: not measured on both`);
        continue;
      }
      const ahead = more.includes(key) ? a >= b : a <= b;
      behind += ahead ? 0 : 1;
      console.log(`  ${key}: ${a.toFixed(3)} against ${b.toFixed(3)}: ${ahead ? "ahead or level" : "BEHIND"}`);
    }
  }
  run("docker", ["rm", "-f", container]);
  process.exit(behind === 0 ? 0 : 1);
}

main();
