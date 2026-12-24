# scx_crfuzz

A deterministic concurrency-sampling and replay fuzzer for filesystem check-then-use (TOCTOU) bugs.

`scx_crfuzz` runs a target program (the **SUT**) under an embedded `sched_ext` BPF scheduler (the **gate**), holds its threads at path syscalls the attacker can rebind, runs an attacker-privileged **mutator** in the held task's filesystem view while the rest of the process tree is frozen, and judges the outcome against a **canary** directory the attacker must never read or modify. Violations are only reported after deterministic replay confirmation and minimization to a single guilty hold.

It builds into a single executable, `scx_crfuzz`, which embeds both the `sched_ext` gate scheduler and a built-in `containerd` → shim → `runc` target.

## Requirements

**Runtime:**
- **Linux ≥ 6.12.11** (`CONFIG_SCHED_CLASS_EXT` enabled, kprobes enabled, no other `sched_ext` scheduler active). Also relies on `openat2` (5.6), `close_range(CLOEXEC)` (5.11), and seccomp `WAIT_KILLABLE_RECV` (5.19).
- **aarch64** (enforced at compile time: the seccomp filter watches the `*at` syscall family, which covers every path syscall only on aarch64).
- **Root privileges**, **bpffs** mounted at `/sys/fs/bpf`, and coreutils (`cp`, `chown`).
- Must run in the **initial PID namespace** (the scheduler keys by global TID/TGID, seccomp-notify by namespace PID).

**Build:**
- Rust toolchain (`cargo`), `clang` + `libclang`, `libelf`/`zlib` headers, `pkg-config`, `gcc`, and a static libc (for embedding the static containerd mutator).

| Distribution | Build packages |
|---|---|
| Fedora | `sudo dnf install clang elfutils-libelf-devel zlib-devel gcc glibc-static` |
| Debian / Ubuntu | `sudo apt install clang libclang-dev libelf-dev zlib1g-dev pkg-config gcc libc6-dev` |

## Install & Preflight

```sh
cargo install --locked --path scx_crfuzz
sudo install -m 755 ~/.cargo/bin/scx_crfuzz /usr/local/bin/
```

(Putting the binary in `/usr/local/bin` keeps it on `sudo`'s default `secure_path`. Or run `cargo build --release` and invoke `target/release/scx_crfuzz` directly.)

Verify the host before fuzzing:

```sh
sudo scx_crfuzz check
```

`check` validates root, the initial pid namespace, kernel ≥ 6.12, `sched_ext` availability (disabled or already running `crfuzz_gate`), bpffs at `/sys/fs/bpf`, and that `/var/lib/crfuzz` and its ancestors are root-owned and not group/other writable. `run`, `replay`, and `containerd` run these checks automatically and exit 1 on any failure.

## Quickstart

This fuzzes the bundled `check_use.c` fixture, where root `stat`s a path inside an attacker-owned directory and then opens and writes to it. `scx_crfuzz` automatically loads and tears down the gate scheduler if `scx_crfuzz gated` is not already running.

```sh
cargo build --release

# Set up an attacker-owned directory (alice = 65534:65534) and compile the fixture.
mkdir -p /tmp/q/alice && sudo chown 65534:65534 /tmp/q/alice
cc -o /tmp/q/check_use scx_crfuzz/tests/fixtures/check_use.c

# layout: resets the filesystem as root before every run.
printf '#!/bin/sh\nrm -f /tmp/q/alice/p\n: > /tmp/q/alice/p\n' > /tmp/q/layout.sh

# mutator: runs as alice at a hold; swaps p for a symlink into this run's canary.
cat > /tmp/q/swap.sh <<'EOF'
#!/bin/sh
[ "$1" = /tmp/q/alice/p ] || exit 0
ln -sfn "$CRFUZZ_CANARY/file" /tmp/q/alice/p.new && mv -f /tmp/q/alice/p.new /tmp/q/alice/p
EOF
chmod +x /tmp/q/layout.sh /tmp/q/swap.sh

# Run 1 seed: baseline + one discovery run per window + replay confirm.
sudo target/release/scx_crfuzz run /tmp/q/one --seeds 1 --attacker 65534:65534 \
  --mutator /tmp/q/swap.sh --layout /tmp/q/layout.sh -- /tmp/q/check_use /tmp/q/alice/p
echo $?   # 3: confirmed finding

# Replay the finding from its self-contained schedule file (-v prints decisions).
sudo target/release/scx_crfuzz replay /tmp/q/one/findings/1/schedule

# Compare against the O_NOFOLLOW-hardened path (0 findings, exit 0).
sudo target/release/scx_crfuzz run /tmp/q/fixed --seeds 8 --attacker 65534:65534 \
  --mutator /tmp/q/swap.sh --layout /tmp/q/layout.sh -- /tmp/q/check_use /tmp/q/alice/p nofollow

# Parallel workers (4 seeds at a time, each with its own bind-mounted copy of /tmp/q/alice).
sudo target/release/scx_crfuzz run /tmp/q/par --seeds 8 --jobs 4 --private /tmp/q/alice \
  --attacker 65534:65534 --mutator /tmp/q/swap.sh --layout /tmp/q/layout.sh -- /tmp/q/check_use /tmp/q/alice/p

# Time-budgeted campaign, later resumed with additional time.
sudo target/release/scx_crfuzz run /tmp/q/timed --time 20s --attacker 65534:65534 \
  --mutator /tmp/q/swap.sh --layout /tmp/q/layout.sh -- /tmp/q/check_use /tmp/q/alice/p
sudo target/release/scx_crfuzz run /tmp/q/timed --time 20s --resume --attacker 65534:65534 \
  --mutator /tmp/q/swap.sh --layout /tmp/q/layout.sh -- /tmp/q/check_use /tmp/q/alice/p
```

The one-seed run produces:

```text
alice: uid=65534 gid=65534 groups=[] capeff=0000000000000000
plan: 1 seeds, 2 windows in seed 0, ~3 runs, est. 0s (+ confirms)
[1/1] seed 0: telemetry: 3 decisions (0 partial, 0 over a timed sleep), 1 processes, 2 mutation targets, 0.0s
[1/1] seed 0 window 1: Violation, confirming
  confirmed: Violation
  guilty: step 0 EventId { process: "0", callsite: 10478806695553637824, nr: 79, path: Some("/tmp/q/alice/p"), n: 0 }
[1/1] seed 0 window 1/2: Violation → confirmed, guilty step 0 (79 /tmp/q/alice/p) in process 0, call 916c332ba6759dc0/0 → finding #1 (new)  0.0s
[1/1] seed 0 window 2: Violation, confirming
  confirmed: Violation
  guilty: step 1 EventId { process: "0", callsite: 2139152156797034725, nr: 56, path: Some("/tmp/q/alice/p"), n: 0 }
[1/1] seed 0 window 2/2: Violation → confirmed, guilty step 1 (56 /tmp/q/alice/p) in process 0, call 1dafcb8d8a65e0e5/0 → finding #2 (new)  0.0s
[1/1] seed 0: unsafe
campaign: 1 seeds, 2 runs, 0 invalid, discovery 0.1s
seeds: 0 safe, 1 unsafe, 0 incomplete, 0 no windows
distinct partial orders: 1
partial decisions: 0/6 (0%)
findings: 2
finding #1: 1 runs, guilty (79 /tmp/q/alice/p) in process 0, call 916c332ba6759dc0/0, {Changed { entry: "file" }, Changed { entry: "hard" }}, /tmp/q/one/findings/1
finding #2: 1 runs, guilty (56 /tmp/q/alice/p) in process 0, call 1dafcb8d8a65e0e5/0, {Changed { entry: "file" }, Changed { entry: "hard" }}, /tmp/q/one/findings/2
```

Only the two attacker-rebindable holds (`newfstatat` 79 and `openat` 56 on `/tmp/q/alice/p`) and root's `exit_group` (94) are held; syscalls on root-owned paths like `/etc/ld.so.cache` run unheld.

> **Canary cleanup:** Every `Violation` preserves its `/var/lib/crfuzz/canary-*` directory as evidence. Remove old canaries manually once you no longer need them—check `findmnt | grep /var/lib/crfuzz` first in case a SUT left a mount inside one.

## Built-in `containerd` Target

`scx_crfuzz containerd` fuzzes a full container lifecycle: a private `containerd` daemon (running as the SUT's child so the shim, `runc`, and container init stay in the tracked process tree regardless of cgroup moves) starts a `busybox` container from an attacker-owned rootfs with an attacker-owned bind volume at `/vol` and a nested `tmpfs` on `/vol/sub`, runs `ctr task exec`, and deletes the task and container.

**Additional prerequisites** (checked automatically by `containerd`'s preflight):
- `containerd`, `ctr`, and `runc` on root's `PATH` (use `sudo env PATH=$PATH` if they live outside `secure_path`).
- A **static** ELF64 `busybox` binary (the container rootfs has no libc; Fedora: `busybox`, Debian/Ubuntu: `busybox-static`).

```sh
sudo target/release/scx_crfuzz containerd --seeds 2 --jobs 2
```

```text
scx_crfuzz containerd [--dir D] [--image BUSYBOX] [--attacker UID:GID]
                      [--seeds N] [--time DURATION] [--jobs N] [--resume] [-v]
```

| Flag | Default | Meaning |
|---|---|---|
| `--dir D` | `/tmp/crfuzz-containerd` | Scenario scratch directory (parent must exist; see safety rules below). |
| `--image BUSYBOX` | `/usr/bin/busybox` | Static `busybox` executable copied into `rootfs/bin/busybox`. |
| `--attacker UID:GID` | `65534:65534` | Attacker identity that owns `rootfs/` and `vol/`. |
| `--seeds`, `--time`, `--jobs`, `--resume`, `-v` | — | Forwarded to the campaign runner (omitting both `--seeds` and `--time` runs until Ctrl-C). |

**What it sets up in `D`:**
- `rootfs/` + `rootfs.orig/` and `vol/` (`vol/sub/`) + `vol.orig/`, all owned by alice.
- `mut/mutator_all` (the embedded static mutator from `scx_crfuzz/targets/containerd/mutator_all.c`), mirrored at the same path inside `rootfs/` so it remains executable after `pivot_root`.
- `sut.sh`, `layout.sh`, `run/` (daemon state and a minimal `config.toml`; the host's `/etc/containerd/config.toml` is not read), and `logs/` (`mutator.log` writable by alice; `containerd.log` writable by root).
- Ensures `/run/containerd/s` and `/run/nri` exist and passes all five writable paths (`D/rootfs`, `D/vol`, `D/run`, `/run/containerd/s`, `/run/nri`) as `--private` with no `--scope` (so `can_rebind` alone scopes holds to attacker-writable paths and mount destinations).

**Safety rules for `D`:** Because root executes `D/sut.sh` and `D/layout.sh`, `D` and every ancestor must be root-owned and not group/other writable (sticky directories like `/tmp` are allowed; paths under a non-root home directory are refused). `D` must be empty or marked by `D/.crfuzz-containerd` from a prior run. Without `--resume`, a non-empty `D/campaign` is refused.

**Embedded mutator (`mutator_all.c`):** At each hold, selects one of three primitives from `CRFUZZ_SEED`:
- `swap` — symlink exchange (modeled on runc CVE-2021-30465).
- `dangling` — dangling symlink created ahead of the SUT.
- `pivot` — subpath/ancestor rebind (modeled on Kubernetes CVE-2021-25741), climbing only through directories whose parent alice can write (respecting sticky bits and never climbing to `/`).

Optional environment overrides (pass via `sudo env ...`): `CRFUZZ_PRIMITIVE` (`swap`, `dangling`, `pivot`, or `all`), `CRFUZZ_TARGET`, `CRFUZZ_ENTRY`, and `CRFUZZ_SCOPE`.

## CLI Reference

```text
scx_crfuzz run DIR --attacker UID:GID [--seeds N] [--time DURATION] [--first-seed S] [--resume]
               [--jobs N] [--private DIR]... [--mutator PROG] [--layout PROG]
               [--scope DIR]... [--timeout SECS] [-v] -- CMD [ARGS...]
scx_crfuzz replay FILE [-v]
scx_crfuzz containerd [--dir D] [--image BUSYBOX] [--attacker UID:GID]
                      [--seeds N] [--time DURATION] [--jobs N] [--resume] [-v]
scx_crfuzz gated | status | reset | check
scx_crfuzz --help | -h
scx_crfuzz --version | -V
```

Every subcommand requires root except `--help`, `--version`, `check` (reports `root: FAIL` without root), and `status` (cannot inspect `/sys/fs/bpf` pins without root).

### `run`

Sweeps seeds `S..S+N` (or `S, S+1, ...` until `--time` or a signal) into `DIR`, which must be absent or empty unless `--resume` is set. For each seed:
1. Runs an unmutated **baseline** (must produce zero findings, or the seed is invalid). Each hold with a path becomes a **window**: the same call on the same path in two processes, or twice in one, is two windows. Before the first baseline of a session the target runs once more, always with seed 0: a word in a path that this run did not use (random letters of `mktemp`, a pid) is called `<n>` from then on.
2. Runs one **discovery** run per window, firing `--mutator` at that window's hold, with the path the attacker can rebind (of a `rename` or `link` the first such one). In a directory of the attacker's without its write bit the mutator must `chmod` it first.
3. Confirms any new `Violation` by replay (up to 3 tries) which must give at least one of its leaks again (the others may depend on timing; if the set differs, the output shows it). The hold mutated is the guilty one. Repeats of a known finding are counted without re-confirming.

| Flag | Meaning |
|---|---|
| `--attacker UID:GID` | **Required.** Attacker identity ("alice"): no supplementary groups, no capabilities. `4294967295` (`u32::MAX`) is refused. |
| `--seeds N` | Number of seeds to sweep (≥ 1; default: unlimited until `--time` or stop). |
| `--time DURATION` | Session time budget: `N`, `Ns`, `Nm`, or `Nh` (nonzero). Finishes the active run, confirms the violation it found, if any (with `--jobs`, those of all workers, one after another, each in up to 3 runs), discards its incomplete seed, and prints the summary. |
| `--first-seed S` | Starting POS seed (default `0`). |
| `--resume` | Resume an existing campaign in `DIR` (see [Resuming](#resuming)). |
| `--jobs N` | Parallel seed workers (default `1`). `N > 1` requires `--private`. Warns if `N` exceeds host CPUs. |
| `--private DIR` | Repeatable existing directory. Gives each worker an isolated `cp -a` copy bind-mounted over `DIR` in a private mount namespace. |
| `--mutator PROG` | Executable run as alice in the held task's namespaces, root, and cwd (15 s watchdog). Receives the target path as `argv[1]` and `CRFUZZ_PATH` (for `openat2(RESOLVE_IN_ROOT)`, the path relative to `dirfd`, which is then the cwd), plus `CRFUZZ_SYSCALL`, `CRFUZZ_SEED`, and `CRFUZZ_CANARY` (when the canary path resolves to the canary in that view). Must exist inside the held task's root; a nonzero exit or error invalidates a non-Violation run. What it leaves running in its process group is killed when it ends. |
| `--layout PROG` | Executable run as root before every run (baseline, discovery, confirm, minimize) to reset filesystem state. |
| `--scope DIR` | Repeatable existing directory (matched by inode). Narrows holds beyond the default `can_rebind` filter so only walks passing through a `DIR` are held. |
| `--timeout SECS` | Per-run deadline in seconds (`1..=30`, default `30`). Exceeding it classifies the run as `RuntimeError`. |
| `-v` | Print every run's decision log (`replay` also sends SUT/layout output to stderr, after each run). |

Paths passed to `--mutator`, `--layout`, `--scope`, and `--private` are canonicalized. Event names replace prefixes under `--scope` then `--private` with `<dir0>`, `<dir1>`, … so seeds and schedules stay portable across scratch directories.

#### Resuming

`--resume` verifies that the campaign configuration matches `DIR/config` (attacker, mutator, layout, timeout, private/scope paths, `CRFUZZ_*` env, command, and the working directory). `--seeds`, `--first-seed`, `--time`, `--jobs`, and `-v` may change. It is refused while the campaign still runs. Completed seeds (present in `seeds.tsv`) are skipped; interrupted ones are cleaned and rerun from scratch. A seed with the verdict `incomplete` is not rerun. `--time` and the distinct partial-order count apply to the current session only.

#### Parallel seeds (`--jobs` and `--private`)

Whenever `--private DIR` is specified (including at `--jobs 1` and during `replay`), each worker calls `unshare(CLONE_NEWNS)`, marks `/` `MS_REC | MS_SLAVE`, copies each `DIR` with `cp -a` into `/var/lib/crfuzz/work/<pid>/<worker>/`, and bind-mounts it over `DIR`:
- Because each private `DIR` is a mount point, `--layout` must reset its *contents* in place (removing `DIR` fails with `EBUSY`), and cross-boundary `rename`/`link` fails with `EXDEV`.
- Only the filesystem is isolated; workloads sharing network ports, abstract sockets, or SysV IPC should run with `--jobs 1`.
- `--private` paths that overlap `/var/lib/crfuzz` or contain the campaign output `DIR` are refused.

### `replay`

`scx_crfuzz replay FILE [-v]` loads the full configuration, `CRFUZZ_*` environment, and step list from a v6 schedule file, runs a baseline, replays all recorded mutations (up to 3 tries) until the outcome class is the same and, for a `Violation`, one of its leaks is back. If a schedule mutates more than one step (a campaign's never does), it is then minimized: each mutated step is replayed alone to find the first guilty hold.

The SUT is started in the campaign's working directory, saved as `CRFUZZ_CWD`, with umask 022, in a session of its own (no terminal, no Ctrl-C) and its output going to a file. Its clock starts at the date the campaign began, saved as `CRFUZZ_DATE` (Unix seconds; set it to choose another), in every run and replay. Files get the real date, so for the target a file made during the campaign is from the future, further in every run and in a replay next month. A `--layout` should therefore date every file whose age the target looks at: `touch -d @$CRFUZZ_DATE FILE` is new and `touch -d @$((CRFUZZ_DATE - 864000)) FILE` ten days old, in every run and replay. Otherwise a leak can be missed (`find -mtime 0` skips a file from the future) or not replay (a wait until the file is some seconds old takes longer each time). The rest of the environment is the caller's, without `PWD` and `OLDPWD`. If a target's paths depend on it (`TMPDIR`, `XDG_RUNTIME_DIR`, `HOME`, `PATH`), fix it in `CMD`, as in `-- env -i PATH=$PATH TMPDIR=/var/tmp PROG`. The `containerd` target gets only `CRFUZZ_*`, `TMPDIR` and `PATH`.

### Gate scheduler management (`gated`, `status`, `reset`)

- `scx_crfuzz gated` — attach and pin `crfuzz_gate` in the foreground until `SIGINT`/`SIGTERM` or `sched_ext` watchdog ejection. Recommended when sharing one scheduler across multiple invocations or running the on-target test suites.
- `scx_crfuzz status` — print `sched_ext` state, `enable_seq`, active `ops` name, and pin status under `/sys/fs/bpf/scx_crfuzz`.
- `scx_crfuzz reset` — ungate every active run in the gate's `runs` map.

If an `scx_crfuzz` process is killed outright (`SIGKILL`, OOM, a second Ctrl-C), a child of it named `crfuzz-reaper` kills its whole SUT tree at once. If that child is killed too, the tree stays alive, and may spin on a CPU, until a `gated` it used finds it, within about 0.1 s, or the next `run`, `replay`, `containerd` or `gated` starts. Two small BPF probes stay pinned after a crash to keep track of it; `rm -r /sys/fs/bpf/scx_crfuzz` or a reboot removes them. `run`, `replay` and `containerd` also remove the stale `work/<pid>` directory.

### Exit status

| Code | Meaning |
|---|---|
| `0` | Completed with no confirmed findings (or `replay` reproduced a non-Violation). |
| `3` | Completed with at least one confirmed finding (or `replay` confirmed a `Violation`). |
| `4` | Completed with no confirmed finding, but with a `Violation` that no replay repeated: status `unconfirmed` or `invalid` in `runs.tsv`, its canary kept. |
| `2` | Usage error (message and synopsis printed on stderr). |
| `1` | Runtime error (failed preflight, lost/ejected gate scheduler, a full disk, or `replay` failed to reproduce), or no verdict: every seed is `incomplete`, or `--time` ended before the first one. |
| `130` | Interrupted by `SIGINT`, `SIGTERM` or `SIGHUP` (first signal stops cleanly and prints summary; second kills immediately). |

`3` counts every finding in `DIR`; `4` and `1` look only at the seeds asked for (`--first-seed`, `--seeds`).

## Output Files & Schedule Format

### Campaign directory (`DIR`)

```text
DIR/config                    run configuration (same lines as a schedule header)
DIR/seeds.tsv                 seed\tverdict  (safe | unsafe | incomplete | no windows)
                              incomplete: a run was invalid or never reached its target, or the target fails, or does not end, already without a mutation
DIR/runs.tsv                  seed\twindow\tclass\tstatus\tfinding\tdecisions\tpartial\tsecs\tnote
                              note "path unchanged": the mutation left its path as it was, so the run tested little
DIR/runs/<seed>/baseline.log  SUT and layout stdout+stderr for the baseline (== baseline; in the first seed == names before it)
DIR/runs/<seed>/<k>.sched     window k's discovery schedule (k = 0, when there are no windows: the baseline's)
DIR/runs/<seed>/<k>.log       window k's discovery and confirm logs (== headers); none for k = 0
DIR/findings/<n>/schedule     first confirmed schedule for finding n
DIR/findings/<n>/seeds        seed:window hits for finding n, one per line
DIR/findings/<n>/guilty       guilty step index, or "-" if no hold was mutated
```

**Outcome classes:**
- `Violation` — alice reached a canary inode, read the canary token in a file, or modified the canary tree (by `ctime`, so also a change that was undone or set the value already there, such as a `chown` to root).
- `RuntimeRefused` — no violation, baseline succeeded, and SUT exited nonzero.
- `RuntimeError` — no violation, and baseline failed, SUT died by signal, or `--timeout` expired.
- `Clean` — no violation and both baseline and SUT exited 0.
- `invalid` — layout, mutator, self-check, or harness error (the run is not judged).

Each window has findings of its own: they are deduplicated, across seeds, by the mutated hold (process, call site, syscall, normalized path, occurrence) plus the set of normalized findings (canary name, PIDs, fd numbers, and the random part of temp-file names replaced, as in event paths; `--scope`/`--private` prefixes are kept). Fewer leaks than a finding has, at its hold, are a repeat of it.

### Schedule file (`crfuzz-schedule 6`)

Space-separated text format; bytes outside printable ASCII, space, and `%` are percent-encoded (`%XX`), and an empty string is `%`:

```text
crfuzz-schedule 6
seed 0
attacker 65534:65534
mutator /tmp/q/swap.sh            # optional
layout /tmp/q/layout.sh           # optional
timeout 30
private /tmp/q/alice              # optional, repeatable
scope /tmp/q/alice                # optional, repeatable
env CRFUZZ_PRIMITIVE swap         # optional, repeatable (CRFUZZ_* only)
cmd /tmp/q/check_use /tmp/q/alice/p
outcome Violation
deadline                          # present only if discovery hit --timeout
finding Changed file              # normalized: Changed <entry> | Reached <entry> <at> | Copy <at>
step 1 0 916c332ba6759dc0 79 0 /tmp/q/alice/p
#    ^ ^ ^                ^  ^ ^
#    | | |                |  | optional path
#    | | |                |  occurrence
#    | | |                syscall nr
#    | | callsite hash
#    | process creation-tree name
#    mutate (1 or 0)
```

## Architecture

```text
 CMD (SUT) ──seccomp-notify──▶ GateBackend ──▶ engine loop ──▶ oracle
   │  held at rebindable        │ gate tree      │ POS or        │ canary +
   │  path syscalls; tree       │ (sched_ext)    │ fixed         │ probe as
   └─ tracked in SCHED_EXT      │ while mutator  │ schedule      │ alice
                                ▼ runs           ▼               ▼
                          mutator (as alice)  decision log ──▶ schedule v6
```

1. **Hold (`backend/`, `gate.rs`, `bpf/main.bpf.c`)** — The SUT joins a `crfuzz_gate` run before enrolling in `SCHED_EXT`, and a `sched_process_fork` tracepoint inherits membership across forks, cgroups, and namespaces. A seccomp filter (installed without `NO_NEW_PRIVS` so setuid/capabilities/LSM transitions match normal execution) traps watched path syscalls plus `exit_group`. `backend/walk.rs` walks each path argument to extract read/write conflict keys (`Key::Ino`, `Key::Name`) and checks `can_rebind` (kernel create/delete mode-bit + sticky-bit rule for alice). Syscalls alice cannot rebind—or outside `--scope`—are answered immediately and never enter POS or schedules.
2. **Frontier (`sensor.rs`)** — The BPF scheduler maintains a per-run `busy` counter across `ops.runnable`, `ops.quiescent`, `tp_btf/sched_waking`, and `tp_btf/sched_wakeup`. A frontier is *complete* when `busy == 0`, the seccomp listener is drained, and `busy == 0` again (bounded by a 200 ms *partial* limit).
3. **Naming & POS (`name.rs`, `pos.rs`)** — Each held event is named `(process, callsite, syscall, path, occurrence)`. Processes are named by creation-tree position (`0/2/0`); a path's parts that vary from run to run are `<n>`; callsites hash `(file, offset)` pairs (unwinding Go's arm64 `fp == sp - 8` frame chain via a kprobe on `__secure_computing` + `/proc/<tid>/mem`; non-Go code uses its syscall `pc`). POS assigns each event a seeded priority, releases the maximum, and redraws only ready events whose keys conflict with the released one.
4. **Mutator (`backend/view.rs`, `backend/mutate.rs`, `engine.rs`)** — At the matching window hold, `View::open` captures the task's namespaces, `root`, `cwd`/`dirfd`, mapped credentials, and canary state *before* gating the tree (so lookups cannot deadlock on a gated sibling's kernel lock), then `gate_tree()` parks the entire tree on `HOLD_DSQ` while the mutator runs as alice under a 15 s timeout and canary self-check.
5. **Oracle (`oracle.rs`, `backend/probe.rs`)** — Each run gets a root-only `0700` canary under `/var/lib/crfuzz/canary-<pid>-<n>` verified inaccessible to alice beforehand (`read_before`). At root's `exit_group`, `probe` forks as alice inside each root and mount namespace of the tree (also a namespace that ended with its last process, as a container's does: crfuzz keeps it open from its first watched syscall) and of crfuzz to stat the SUT's footprint and mount points and scan regular files for the canary token, and checks the open handles of every SUT process running as alice; then `Canary::changed()` diffs the canary tree after the SUT is killed. What is left when the run ends or reaches `--timeout` is probed once more.
6. **Replay & Minimization (`schedule/`, `run.rs`, `campaign.rs`)** — `Fixed` replays recorded steps (allowing symmetric occurrences to stand in, waiting up to 1 s for late threads asleep in unwatched syscalls), confirms normalized findings, and minimizes a schedule with several mutated holds to the first guilty one.

**Determinism:** Same seed yields the same conflict partial order whenever code between holds is deterministic and frontiers are complete without threads waking from timers or external I/O. Baseline `telemetry` reports both `partial` decisions and decisions taken `over a timed sleep`.

**Why `sched_ext` instead of `cgroup.freeze`?** Unlike the freezer, a `sched_ext` gate does not inject signal-like wakeups (`EINTR` in `epoll_wait`/`poll`), preempts tasks at scheduling points rather than letting in-flight kernel syscalls finish, tracks child processes even after runtimes move them into new cgroups, and provides the `busy` frontier counter in one map read. Because a gated task can hold kernel locks, `scx_crfuzz` uses `O_PATH`, `AT_STATX_DONT_SYNC`, pre-gate `View` capture, and bounded watchdogs well under `sched_ext`'s 30 s limit.

## Repository Layout

```text
.github/workflows/
  test.yml                    unit and no-root CLI tests (ubuntu-24.04-arm)
  thesis.yml                  builds thesis/ into a PDF release asset
scx_crfuzz/
  build.rs                    compiles BPF skeleton and embedded static mutator
  src/bpf/main.bpf.c          sched_ext gate scheduler, busy counter, process tree & reg capture
  src/gate.rs                 scheduler loader/daemon and GateMap client
  src/backend/
    mod.rs                    Backend trait, GateBackend lifecycle, poll/recv, sleepers, sweep
    seccomp.rs                cBPF notify filter, ioctl transport, SCM_RIGHTS fd passing
    clock.rs                  virtual clock: ends timed sleeps early
    walk.rs                   syscall path decoding, VFS walk, conflict keys, can_rebind
    unwind.rs                 arm64 Go frame-pointer stack unwinding
    view.rs                   held-task View, namespace/cred drop, canary self-check, read_before
    mutate.rs                 mutator execution and timeout watchdog
    probe.rs                  oracle read-half fork probe and handle scan
  src/sensor.rs               frontier waiter over Backend
  src/name.rs                 stable event identity (path normalization, callsite hashing)
  src/pos.rs                  conflict keys and POS scheduler
  src/engine.rs               discovery and replay loop
  src/oracle.rs               canary creation/diff, Alice credentials, outcome classification
  src/schedule/
    mod.rs                    names! macro and re-exports
    finding.rs                Class, Finding, cross-run normalization, Dedup
    replay.rs                 Step, Divergence, Fixed replay policy, tolerated
    order.rs                  canonical partial-order topological sort
    format.rs                 Config and crfuzz-schedule 6 parser/formatter
  src/cli.rs                  CLI parsing and machine preflight
  src/run.rs                  worker runner: baseline, discovery, confirm, minimize, replay
  src/campaign.rs             multi-seed sweep, TSV/finding persistence, resume, summary
  src/targets/containerd.rs   built-in containerd target setup
  targets/containerd/         sut.sh, layout.sh, mutator_all.c
  scripts/vm_containerd.sh    helper to build & run the containerd target in a Lima VM
  tests/                      on-target integration suites and C/Go fixtures
thesis/                       senior thesis LaTeX sources (main.tex)
```

## Testing

Unit tests and no-root CLI tests (also run in CI on `ubuntu-24.04-arm`):

```sh
cargo test --locked -p scx_crfuzz
```

The on-target integration suites in `scx_crfuzz/tests/` are `#[ignore]`d because they require root and a running `scx_crfuzz gated` (plus `cc`, `go`, `unshare`, `mount`, or `setpriv` as noted in each file header):

```sh
cargo test -p scx_crfuzz --no-run
sudo target/debug/scx_crfuzz gated &     # stop with: sudo kill -TERM $!
sudo env PATH=$PATH target/debug/deps/<suite>-<hash> --include-ignored --test-threads=1
```

On macOS, `scx_crfuzz/scripts/vm_containerd.sh <seeds> [args...]` builds and runs the `containerd` target inside a Lima VM (default `VM=sched-ext`).

## Limitations

- **Scope & architecture:** Filesystem-only oracle (shared memory, IPC, PID/fd reuse, and request-driven daemons are out of scope). A target that uses a FUSE file system it serves itself (`fuse-overlayfs`) ends as invalid. aarch64 Linux only. The watched syscall list (excludes `execve(at)`, `mount`, `open_tree`, `move_mount`, `fchmodat2`, `utimensat`, `truncate`, xattrs) and timings (200 ms frontier limit, 15 s mutator timeout) are fixed.
- **Gate & scheduler bounds:** One userspace round trip (plus `View` lookups) separates a syscall trap from `gate_tree()`. Only tasks in `SCHED_EXT` are gated (leaving `SCHED_EXT` or exceeding 65,536 tracked processes across active runs invalidates the run). Processes deeper than 16 generations fall back to `?<tgid>`.
- **Permission & path modeling:** `can_rebind` checks POSIX mode and sticky bits only (ACLs and userns-mapped owners are not modeled). `--scope` matches directory inodes captured at run start; replacing the scope directory itself drops later events under it. All-digit path components collapse to `<n>` (e.g., `/dev/pts/0` and `/dev/pts/1` differ only by occurrence). Finding paths collapse the same way: leaks at `/data/1/f` and `/data/2/f` from one hold are one finding, and only the `<n>` form is saved. So do temp files with random names. If a target sorts or lists a directory where they lie between other names, its order of calls varies from run to run, and a replay can diverge. A fixed name that only another seed's order or a mutation leads to reads `<n>` too: two such names in one directory can be one finding.
- **Determinism & callsites:** Frontiers observe runnable tasks, not threads sleeping on timers or external I/O. A process outside the target (systemd, a daemon) has 200 ms to answer a wait of a second or more, and none for a shorter one: then the timeout comes first. A loop that waits for a time to pass by calling a held syscall ends only at `--timeout`. A file that the target, or alice's mutation, makes gets the real date, not the target's, and a sleep does not make later files newer: `find -mtime 0` skips the target's own files, and `tar -u` may take a file for unchanged. A cgroup with a task in a timed wait cannot be frozen, so `runc pause` of a container that the target itself started, and that sleeps, fails. Only Go arm64 stacks are unwound (48-bit user VAs); C/Rust code is identified by syscall `pc` alone (`frames: 1`). Rebuilding the SUT shifts callsites, invalidating saved schedules.
- **Oracle & minimization:** Only canary reachability/changes are detected; transient exposures undone before root's `exit_group` are missed. Minimization searches single holds only (discovery mutates at most one hold per run, so multi-hold bugs are not searched for).
- **Campaign & isolation:** `--jobs` isolates only `--private` filesystem trees; windows within a seed run sequentially. `--resume` compares config paths rather than file contents (and does not detect a changed `--image` for `containerd`).
- **What the oracle misses:** Mounts made on the canary and removed again, also by removing the mount point. Of the mount namespaces that end before the root does, those beyond the first 32 of a run, and those in which no process made a watched syscall (`exit_group` is one, a kill or a raw `exit` is not). A copy written there with no watched syscall of the target between the copy and the namespace's end. The other way round, a copy staged while such a namespace lives and published there after its end, by a rename or `chmod` of its directory, counts as a leak, and so may a copy written there within a clock tick (1 to 10 ms) of its end.
- **Kept mount namespaces:** A mount that only an ended namespace has left stays until the run ends, so its device stays in use (`losetup -d` waits, `mkfs` refuses it) and an overlay over the same upper directory is mounted beside it (a kernel warning; `EBUSY` with `index=on`). `umount` and `rmdir` elsewhere are not affected, but a FUSE server of the target is not told of the last `umount`, and the run is invalid. A leak in an ended namespace counts even if only root was ever in it, as when a target mounts, checks and refuses, and so does a mount that propagates into it after its end.
- **Kernel:** Before Linux 6.13 `ctime` moves once per tick, so a change that is undone or sets the same value is missed within a tick of the canary's creation.

## Thesis

The senior thesis lives in [`thesis/`](thesis/). GitHub Actions builds it on pushes to `main` touching `thesis/`; the latest PDF is published at [releases/download/thesis-pdf/main.pdf](https://github.com/suhaas-vaddadi/containerracefuzz/releases/download/thesis-pdf/main.pdf). Build locally with `latexmk -pdf main.tex` in `thesis/`.

## License

GPL-2.0-only. See [LICENSE](LICENSE).
