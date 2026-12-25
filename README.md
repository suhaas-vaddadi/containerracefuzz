# scx_crfuzz

Finds check-then-use races (TOCTOU) in programs that run as root and touch files another user controls.

You give it a program and an attacker's user id. It runs the program many times. Before each file system call whose path the attacker could change, it stops the whole program, lets your **mutator** change files as the attacker, and lets the program go on. Each run has a **canary**: a directory only root can reach. If the attacker can read or change the canary at the end, the run is a **violation**. crfuzz then repeats the run from its saved schedule, and only a violation that comes back is a **finding**.

- **Finds:** a path that is checked and then used, a symlink that is followed, a mount or copy that ends up in the wrong place: whatever makes root read, write, move or expose a file it should not. Shell scripts, C, Go, whole container runtimes.
- **Can't find:** races without the file system (memory, sockets, pids), and changes your mutator does not try. No finding is no proof; see [Limits](#limits).

A `containerd` + `runc` target is [built in](#the-containerd-target).

## Requirements

- **aarch64.** The build stops on anything else.
- **Linux 6.12.11 or later** with `CONFIG_SCHED_CLASS_EXT` (Fedora 42 or later, Ubuntu 25.04 or later, RHEL 10.1 or later; Debian 13 only with a kernel from backports), and no other `sched_ext` scheduler running. Not under kernel lockdown, which Secure Boot turns on in some distributions: it forbids the BPF programs.
- **Root,** in the initial pid namespace: not in an ordinary container.
- To build: **Rust 1.93** or later ([rustup](https://rustup.rs), if your distribution has an older one), and

| | |
|---|---|
| Fedora | `sudo dnf install clang elfutils-libelf-devel zlib-devel gcc glibc-static` |
| Debian, Ubuntu | `sudo apt install clang libclang-dev libelf-dev zlib1g-dev pkg-config make gcc libc6-dev` |

It loads a scheduler into your kernel and runs your program as root, many times. Use a virtual machine or a test machine.

## Install

In a checkout of this repository:

```sh
cargo build --release --locked
sudo install -m 755 target/release/scx_crfuzz /usr/local/bin/
sudo scx_crfuzz check
```

`check` says what is missing, and how to fix it. (If `sudo` does not find the program, `/usr/local/bin` is not in its `secure_path`: use the full path.)

## First run

A script checks that a file is a regular file and not a link, then writes to it. The directory belongs to user 65534 (`nobody`), here the attacker.

```sh
mkdir /tmp/race && cd /tmp/race

# The program under test.
cat > save.sh <<'END'
#!/bin/sh
f=/tmp/race/theirs/note
[ -f $f ] && [ ! -L $f ] || exit 1
echo saved > $f
END

# The layout: root runs it before every run, so that all runs start alike.
cat > layout.sh <<'END'
#!/bin/sh
cd /tmp/race && rm -rf theirs && mkdir theirs && echo old > theirs/note && chown -R 65534:65534 theirs
END

# The mutator: the attacker runs it while the program is stopped before a call. $1 is that call's path.
cat > swap.sh <<'END'
#!/bin/sh
[ "$1" = /tmp/race/theirs/note ] || exit 0
ln -s "$CRFUZZ_CANARY/file" "$1.new" && mv -f "$1.new" "$1"
END

chmod 755 . *.sh
sudo scx_crfuzz run out --attacker 65534:65534 --seeds 3 --layout ./layout.sh --mutator ./swap.sh -- ./save.sh
echo "exit status $?"
```

The output, without some lines:

```text
[1/3] seed 0 window 1/3: RuntimeRefused  0.0s
[1/3] seed 0 window 2/3: RuntimeRefused  0.0s
[1/3] seed 0 window 3/3: Violation → confirmed, guilty step 2 (56 /tmp/race/theirs/note) in process 0, call 1dafcb8d8a65e0e5/0 → finding #1 (new)  0.0s
[1/3] seed 0: unsafe
...
seeds: 0 safe, 3 unsafe, 0 incomplete, 0 no windows
findings: 1
finding #1: 3 runs, guilty (56 /tmp/race/theirs/note) in process 0, call 1dafcb8d8a65e0e5/0, {Changed { entry: "file" }, Changed { entry: "hard" }}, out/findings/1
exit status 3
```

- The program has three **windows**, one for each call on the attacker's path: two checks (79 is `newfstatat`) and the `open` of the write (56 is `openat`). Every window gets a run of its own, with the mutator at that call.
- Swapped before a check, the script notices the link and exits 1: `RuntimeRefused`. Swapped after both, it writes into the canary: `Violation`. (`hard` is a second name of `file`.)
- Seeds 1 and 2 find the same thing again. The exit status is 3.

Repeat the finding, then try a program that does not follow links:

```sh
sudo scx_crfuzz replay out/findings/1/schedule
echo "exit status $?"

cat > fixed.sh <<'END'
#!/bin/sh
f=/tmp/race/theirs/note
[ -f $f ] && [ ! -L $f ] || exit 1
echo saved | dd of=$f oflag=nofollow status=none
END
chmod 755 fixed.sh
sudo scx_crfuzz run out-fixed --attacker 65534:65534 --seeds 3 --layout ./layout.sh --mutator ./swap.sh -- ./fixed.sh
echo "exit status $?"
```

The replay exits 3 again, the fixed program 0. To clean up: `cd / && sudo rm -r /tmp/race`, and see [What stays on the machine](#what-stays-on-the-machine).

## Your own program

**The program** (after `--`) is any command that ends by itself within 30 seconds. It starts in the current directory, as root, in a session of its own, with no terminal, empty input and umask 022; its output goes to a file. It must succeed without a mutation, and must not find the canaries (`/var/lib/crfuzz`) by itself. Test a daemon with a script that starts it, uses it and stops it: only what the program itself starts is seen. In `docker run` or `systemctl start` a daemon that already runs does the work, so crfuzz finds no windows, or safe ones.

**The attacker** (`--attacker UID:GID`) is mostly the owner of the directory in question (`stat -c %u:%g DIR`). It has these ids, no other groups and no capabilities. A call is stopped only if this user could change what its path leads to, judged by owner, mode and sticky bit.

**The layout** (`--layout`) is run by root before every run. It must bring back everything that the program or the mutator changes, with the same names each time. If your program looks at the age of files, see [the date](#replay). If the program can leave a mount in there, also when it fails half-way, unmount that first: `find DIR -delete` and `rm -r` delete what is behind a bind mount, `-xdev` or not.

**The mutator** (`--mutator`) is run by the attacker at each window. Without one, crfuzz only runs the program and looks for windows.
- It gets the path of the stopped call as `$1`, relative to its current directory if it is relative. Also `CRFUZZ_PATH` (the same), `CRFUZZ_SYSCALL` (its number), `CRFUZZ_CANARY` (the canary's directory; not set where it can't be seen, after a `chroot` or in a container) and `CRFUZZ_SEED` (a number to choose by, if it knows several changes). In the canary there are, among others, `file`, `exec`, `suid`, `dir/file`, `link`, `fifo` and `null`; `missing` does not exist.
- It must exit 0, also when it does nothing; otherwise the run is invalid. It has 15 seconds. What it starts is killed with it.
- The attacker must be able to execute it. A mutator in a home directory with mode 700 is refused.
- It runs in the mount namespace and root directory of the stopped process. After a `chroot` or in a container the mutator has to exist there, at the same path, and a script needs its shell there.
- In a directory of the attacker's without its write bit, it must `chmod` the directory first.
- Of a `rename` or `link` it gets the first path that the attacker can change.

Changes worth trying: put a link to `$CRFUZZ_CANARY/file` or `$CRFUZZ_CANARY/dir` in place of the path; a link to `$CRFUZZ_CANARY/missing`, which root would create; a directory above the path replaced by a link to the canary. [`mutator_all.c`](scx_crfuzz/targets/containerd/mutator_all.c) picks one of the three by the seed, and works for any program: `cc -O2 -static -o mutator_all scx_crfuzz/targets/containerd/mutator_all.c`.

**How many seeds?** A seed fixes the order of the stopped calls and `CRFUZZ_SEED`. One is enough for a program with a single thread and a mutator that always does the same. If the mutator picks one of three changes, a window has seen a given one with 87% after 5 seeds and with 99% after 12.

**Several seeds at once** (`--jobs N`) need `--private DIR` for each directory that the runs write to. Each worker gets a copy of its own mounted over `DIR`. So the layout must empty `DIR`, not remove it, and must not unmount `DIR` itself. A `rename` or `link` across its edge fails with `EXDEV`. Network ports, abstract sockets and System V IPC are not separated.

## Read a result

Each window ends in one of these:

| | |
|---|---|
| `Violation` | The attacker reached or changed the canary, or can read a copy of a canary file. Also a change that was undone, or set the value already there |
| `RuntimeRefused` | No violation; the program failed. Usually it noticed the change |
| `Clean` | No violation; the program succeeded. With `(path unchanged)` the mutator did nothing there, so little was tested |
| `RuntimeError` | No violation, but the program was killed by a signal, was still running at `--timeout`, or fails without a mutation too |
| `invalid` | Not judged. The reason follows |

and each seed in one of these:

| | |
|---|---|
| `unsafe` | A violation, confirmed or not |
| `safe` | Every window was mutated and none leaked |
| `incomplete` | A window was invalid or never reached, or the program fails or does not end without a mutation |
| `no windows` | The attacker can't change any path the program uses |

**A finding** names the call that was mutated (`guilty`): system call, path, process (`0/2` is the third child of the first process), and the code it came from as a hash. Then what leaked: `Changed` (this entry of the canary was changed), `Reached` (the attacker gets to this entry from the path `at`), `Copy` (this file holds a canary file's content). `<n>` stands for a number or a random name. Each window has findings of its own, so one bug can show up as several. To see what happened, read `runs/<seed>/<window>.log`, or replay with `-v`.

If a violation can't be repeated (`unconfirmed`, exit status 4), treat it as real until you know better. Its schedule is `runs/<seed>/<window>.sched`; try `replay` some more times. The same goes for a finding of a program that acts by chance (`$RANDOM`): one `replay` may miss it.

## Replay

```sh
sudo scx_crfuzz replay out/findings/1/schedule
```

A schedule is one text file with everything in it: options, `CRFUZZ_*` variables, working directory, the order of the calls, and which one was mutated. `replay` runs the program once without a mutation, then up to three times as recorded, until the same class and at least one of the same leaks come back. If several calls are mutated (you can edit the file), it then tries each alone, and names the first that is enough. It works from any directory, but needs the same files in the same places, the same build of the program and its libraries, and a crfuzz that reads this version of the file.

Its clock starts at the date the campaign began, saved as `CRFUZZ_DATE` (Unix seconds; set it to choose another), in every run and replay. Files get the real date, so for the target a file made during the campaign is from the future, further in every run and in a replay next month. A `--layout` should therefore date every file whose age the target looks at: `touch -d @$CRFUZZ_DATE FILE` is new and `touch -d @$((CRFUZZ_DATE - 864000)) FILE` ten days old, in every run and replay. Otherwise a leak can be missed (`find -mtime 0` skips a file from the future) or not replay (a wait until the file is some seconds old takes longer each time).

The rest of the environment is the caller's, without `PWD` and `OLDPWD`. If the program's paths depend on it (`TMPDIR`, `HOME`, `PATH`), fix it in the command: `-- env -i PATH=$PATH TMPDIR=/var/tmp PROG`. Your layout and mutator should read only `CRFUZZ_*` variables: a value from one shell is missing in a replay from another.

## The containerd target

```sh
sudo scx_crfuzz containerd --seeds 3 --jobs 3
```

Starts a private containerd, runs a busybox container through its shim and runc, executes a command in it and removes it. The attacker owns the container's root filesystem and a volume, mounted at `/vol` with a tmpfs on `/vol/sub`. A seed has about 28 windows. Your system's containerd, its configuration and its images are not touched. Of your environment it sees only `CRFUZZ_*` and `PATH`. To go on with the campaign, add `--resume`; to start a new one, remove `/tmp/crfuzz-containerd/campaign`.

It needs `containerd`, `ctr` and `runc` on root's `PATH` (`sudo env PATH=$PATH scx_crfuzz ...` if they are elsewhere), and a static busybox (Fedora: `busybox`; Debian, Ubuntu: `busybox-static`).

| Option | Default | |
|---|---|---|
| `--dir D` | `/tmp/crfuzz-containerd` | Where everything goes; the campaign is `D/campaign`. `D` and all directories above it must be root's and not writable by others (`/tmp` with its sticky bit is fine). `D` must be new, empty or from an earlier run. At most 89 bytes, without `,` `"` `=` `%` `?` `#` |
| `--image FILE` | `/usr/bin/busybox` | The static busybox |
| `--attacker UID:GID` | `65534:65534` | |
| `--seeds`, `--time`, `--jobs`, `--resume`, `-v` | | As for `run` |

Its mutator picks a change by the seed, or the next one, if that can't change the path: `swap` (a link in place of the path, as in CVE-2021-30465), `dangling` (a link to something that does not exist yet) or `pivot` (a directory above the path, as in CVE-2021-25741). To choose yourself: `sudo env CRFUZZ_PRIMITIVE=swap scx_crfuzz containerd ...` (or `all`). `CRFUZZ_TARGET` limits it to one path, `CRFUZZ_SCOPE` to one directory, and `CRFUZZ_ENTRY` names the canary entry to aim at.

## Commands

```text
scx_crfuzz run DIR --attacker UID:GID [OPTIONS] -- CMD [ARGS...]
scx_crfuzz replay FILE [-v]
scx_crfuzz containerd [OPTIONS]
scx_crfuzz check | gated | status | reset
scx_crfuzz --help | --version
```

| Option of `run` | |
|---|---|
| `--attacker UID:GID` | Required, as numbers |
| `--seeds N` | Without it: until `--time` is over or Ctrl-C |
| `--time DURATION` | `90`, `90s`, `30m`, `2h`. Finishes the current run, confirms its violation, if any (up to 3 more runs per worker), and drops the unfinished seed. So give it time for at least one whole seed |
| `--first-seed S` | Default 0 |
| `--mutator PROG`, `--layout PROG` | See [Your own program](#your-own-program) |
| `--timeout SECS` | For one run, 1 to 30, default 30 |
| `--jobs N` | Seeds at once; more than one needs `--private` |
| `--private DIR` | Repeatable. A copy of `DIR` for each worker, also with one job |
| `--scope DIR` | Repeatable. Stop only at paths that lead through `DIR`. Leave it out at first; it helps if other directories bring too many windows |
| `--resume` | Go on with the campaign in `DIR`. Only `--seeds`, `--first-seed`, `--time`, `--jobs` and `-v` may differ, and it must be started from the same directory. Files are compared by name only: if you have changed the program, the layout or the mutator, start a new campaign. Seeds with a verdict are not run again, also not `incomplete` ones |
| `-v` | Print every decision; with `replay` also the program's output |

- `check` tests this machine: root, pid namespace, kernel version, no other `sched_ext` scheduler, bpffs, that `/var/lib/crfuzz` is only root's; then it loads the gate scheduler for a moment. `run`, `replay` and `containerd` do the same at their start.
- `gated` keeps the scheduler loaded until Ctrl-C. Several crfuzz at once share one scheduler; without `gated` it ends with the crfuzz that loaded it, and the others stop with exit status 1.
- `status` shows the state of `sched_ext` and of crfuzz's scheduler. `reset` lets go everything that crfuzz holds.

### Exit status

| | `run`, `containerd` | `replay` |
|---|---|---|
| `0` | No finding, and at least one seed was tested | An outcome other than a violation came back |
| `1` | An error (this machine, a missing file, a full disk, the scheduler was stopped), or no seed got a verdict other than `incomplete` and, with a mutator, `no windows` | An error: nothing could be repeated |
| `2` | Wrong arguments; nothing was started | The same |
| `3` | At least one confirmed finding in `DIR` | The violation came back |
| `4` | Only violations that no replay repeated | Not reproduced |
| `130` | Ctrl-C, SIGTERM or a closed terminal. The first stops cleanly, a second Ctrl-C kills | The same |

`1` and `4` look only at the seeds asked for. The other commands exit 0, 1 on an error (`check`: if something is missing) or 2.

### Files in DIR

```text
config                    the options, as in a schedule
seeds.tsv                 seed, verdict
runs.tsv                  one line per run: seed, window, class, status, finding, decisions, partial, seconds, note
runs/<seed>/baseline.log  output of layout and program without a mutation
runs/<seed>/<k>.log       the same for window k and its confirmations
runs/<seed>/<k>.sched     schedule of window k (0: the seed has no windows)
findings/<n>/schedule     what `replay` takes
findings/<n>/seeds        where it was seen, as seed:window
findings/<n>/guilty       the number of the mutated step, from 0
```

A schedule:

```text
crfuzz-schedule 6
seed 0
attacker 65534:65534
mutator /tmp/race/swap.sh         # these two if given
layout /tmp/race/layout.sh
timeout 30
private /tmp/race/theirs          # one line each, as `scope DIR`
env CRFUZZ_CWD /tmp/race          # one line each, CRFUZZ_* only
cmd ./save.sh
outcome Violation
deadline                          # only if the run was cut off at --timeout
finding Changed file              # Changed ENTRY, Reached ENTRY PATH or Copy PATH
step 1 0 1dafcb8d8a65e0e5 56 0 /tmp/race/theirs/note
```

A step is: mutate (1 or 0), process, code hash, system call, how often before, path. Bytes that are not printable, spaces and `%` are written as `%XX`, an empty string as `%`. The comments are not part of the format.

## What stays on the machine

| | When | Remove it |
|---|---|---|
| `/var/lib/crfuzz/canary-*` | After every violation, as evidence, also for repeats | `findmnt \| grep crfuzz` first: your program may have left a mount in one. Then `sudo rm -r` |
| `DIR`, `/tmp/crfuzz-containerd` | Always | `sudo rm -r` |
| Empty cgroups `/sys/fs/cgroup/crfuzz-busy-*` | `containerd` was stopped in a run | `sudo rmdir /sys/fs/cgroup/crfuzz-busy-*` |
| `/run/containerd/s`, `/run/nri` | `containerd` | Empty directories, gone at the next boot |
| `/var/lib/crfuzz/work/PID`, two BPF probes in `/sys/fs/bpf/scx_crfuzz` | crfuzz was killed (SIGKILL, out of memory, a second Ctrl-C) | The next start does it |

The program under test is ended with crfuzz, even if crfuzz is killed: a small process named `crfuzz-reaper` sees to it. If that is killed too, the program stays, and may use CPU, until the next start. What your program itself leaves outside its directories is up to your layout.

## Limits

**"Safe" is not proven.** A seed tries one order of the calls and one change per window. A window whose path did not change (`path unchanged`) tested nothing. crfuzz has not been tested on container runtimes with deliberately planted bugs; of one kind, a check of a mount's destination followed by its use, it is known to have missed the case in 2 of 2 seeds.

**Calls that are not windows**
- It stops at `open`, `stat`, `access`, `readlink`, `chmod`, `chown`, `unlink`, `mkdir`, `mknod`, `rename`, `link`, `symlink` and `chdir`, in all their forms but `fchmodat2`. Not at `execve`, `mount`, `umount`, `pivot_root`, `chroot`, `open_tree`, `move_mount`, `truncate`, `utimensat`, `statfs`, `inotify_add_watch`, `bind`, `connect` or the xattr calls.
- `io_uring` is not seen at all: a race there reads as safe.
- A mount point is no window, since the attacker can't replace it.
- Access by ACL, or through a user namespace that maps the owner, is not considered. A user namespace of the program must map the attacker's ids, or its windows are invalid.
- `/proc/PID/cwd/name` of an attacker's process that changes its directory. A leak that is written only through `/proc/self/fd/N/name` can be missed.
- More than one change per run is never tried.

**Programs that don't fit**
- One that is traced or traces (`strace`, `gdb`), serves a FUSE file system to itself (`fuse-overlayfs`), or installs a seccomp listener of its own: invalid runs or no windows.
- One that installs a signal handler without `SA_RESTART`: a signal can make one of its file calls fail with `EINTR`, more often than without crfuzz.
- One with a process that takes over 2 seconds to die, for example because it has very much memory: invalid runs.
- One that runs more than 16 generations of processes deep. With such depth, a leak higher up is found, but stays `unconfirmed`.
- A loop over a directory that changes from run to run, such as `/proc/[0-9]*`, if it starts a process for each entry: processes are named by their order, so a replay finds other names.

**The machine**
- crfuzz needs a CPU that is not always busy: if other programs keep all of them busy for 30 seconds, the kernel removes the scheduler and crfuzz stops with exit status 1. Go on with `--resume`. Before Linux 6.19, busy loops pinned to some of the CPUs can do the same beside several crfuzz at once.
- On btrfs, several workers can block each other: with `--jobs 6` and a program that writes many files, about 1 run in 10 was invalid. Keep the `--private` directories and `/var/lib/crfuzz` on ext4 or tmpfs, or use up to 3 workers.
- While crfuzz or `gated` runs, a system call that reads the clock takes about 0.2 µs longer in every other program.
- If crfuzz is killed with SIGKILL, or by a second Ctrl-C, a layout that still runs goes on. Let it end before you start again.

**Order and replay**
- The program has a clock of its own, which jumps ahead when all of it only waits for time to pass. A process outside it (systemd, a daemon) has 200 ms to answer a poll, or a wait with half a second or more left. After that, or in a shorter sleep, the timeout comes first.
- `alarm`, `timeout` and `timerfd` run in real time, and a longer sleep waits for them. Only the first expiry of a periodic timer moves the clock: a loop that sleeps by such a timer, or by a socket's receive timeout as `ping -c 3` does, ends only at `--timeout`.
- A signal is not put into an order: in `cat F & kill $!` the `cat` may die before its first file call in every seed, and then has no window.
- A loop that waits for time to pass by looking at a file (`stat`, `open`) at a window ends only at `--timeout`.
- A sleep does not make later files newer, since files get the real date: `tar -u` may take a file for unchanged. See [the date](#replay).
- A clock read is lost if the kernel moves its memory page at that moment, or another thread forks (about 1 chance in 500 for each fork). crfuzz then repeats the run once; if that fails too, the run is invalid.
- Only Go programs are followed up the stack. Other code is known by the place of the system call itself, often in libc.
- Another build of the program or of its libraries has other code hashes: an old schedule is then "not reproduced".
- XFS places new directories differently from run to run, and `cp -r` reads a directory in that order. A replay can then diverge, and a violation stay `unconfirmed`. Keep the files of the layout on ext4, btrfs or tmpfs.
- Names that vary from run to run read `<n>`. If the program sorts such names between others, a replay can diverge. `/data/1/f` and `/data/2/f` are one name.
- `--scope` means the directories as they are at the start of a run; one that is replaced is lost.

**What the oracle misses**
- A mount on the canary that is gone again at the end. Before Linux 6.13, a change that is undone within one clock tick (1 to 10 ms) of the start.
- A copy that the attacker reaches only through a bind mount, if the program wrote it through a symlink.
- What leaked and was deleted before the program ended; a copy that is compressed or encoded; a canary file mapped into memory whose descriptor is closed.
- In a mount namespace that ended before the program did: what is beyond the first 32 of a run, or in one without a watched call; a copy with no such call between it and the end; and a copy in a volume mounted there that is moved out of the volume later (`mv vol/dist site`). The other way round, a leak that was there at its end counts even if the program deletes or closes it later, or if only root was ever in there. So does a copy that is published there only after its end, and one written within a clock tick of its end may.
- Such a namespace is kept until the run ends, so its mounts stay in use (`losetup -d` waits, `mkfs` refuses). A FUSE server whose file system is mounted there is not told of its `umount`, and the run is invalid. If a look into it fails or takes over a second, crfuzz looks into this and all later ones only at the program's end, and misses what a removed mount point showed.

## How it works

```text
 CMD ──seccomp-notify──▶ backend ──▶ engine ──▶ oracle
  │  stopped at paths      │ stops      │ next call:   │ canary, and a
  │  alice can change      │ the tree   │ POS or       │ look at all
  └─ tree in SCHED_EXT ────┘ (gate)     │ schedule     │ paths as alice
                              mutator as alice
```

1. **Hold.** A seccomp filter traps the path system calls and `exit_group`. `backend/walk.rs` walks the path and decides whether the attacker ("alice") can change it. If not, the call goes on at once.
2. **Gate.** The whole process tree runs under a small `sched_ext` scheduler, which follows it through forks, cgroups and namespaces. While alice's mutator runs, no process of the tree does. Unlike `cgroup.freeze` this interrupts no system call, and it also tells when the tree has come to rest.
3. **Order.** When every thread is stopped, blocked or asleep (or after 200 ms: a *partial* decision), POS (partial order sampling) picks the next call by seeded priorities. An event is named by process, code, system call, path and count, so that it has the same name in the next run.
4. **Oracle.** At the end crfuzz looks at every path that the program used and at every mount point, as alice and in each mount namespace of the program, and at the open files of alice's processes. Into a mount namespace that ends earlier, as a container's does, it also looks right after. Then it ends the program and compares the canary with how it was.
5. **Replay.** The recorded order is followed step by step. A thread that is late gets up to 1 s.

**Determinism.** The same seed gives the same order of calls, unless a decision was partial, something outside the program answered, or two threads made the same call on the same path at once. The `telemetry` line counts the partial decisions, and those taken while a thread slept.

## Repository

```text
scx_crfuzz/src/bpf/main.bpf.c   the scheduler; gate.rs loads it and talks to it
scx_crfuzz/src/backend/         mod.rs holds and releases; seccomp.rs filter; walk.rs paths; unwind.rs Go stacks; view.rs a task's
                                namespaces; mutate.rs mutator; probe.rs oracle as alice; clock.rs virtual clock: ends timed sleeps early
scx_crfuzz/src/sensor.rs        waits until the program is at rest
scx_crfuzz/src/engine.rs        one run: pick, mutate, release, judge
scx_crfuzz/src/pos.rs           partial order sampling
scx_crfuzz/src/name.rs          names of events that last from run to run
scx_crfuzz/src/oracle.rs        canary, attacker, outcome
scx_crfuzz/src/schedule/        schedules: format, replay, order, findings
scx_crfuzz/src/run.rs           a seed's runs, confirmation, minimization, replay
scx_crfuzz/src/campaign.rs      seeds, workers, the files in DIR
scx_crfuzz/src/cli.rs           arguments and `check`
scx_crfuzz/src/targets/         the containerd target; its scripts and mutator are in scx_crfuzz/targets/
scx_crfuzz/tests/               suites and fixtures
scx_crfuzz/scripts/             vm_containerd.sh SEEDS [ARGS...]: the containerd target in a Lima VM, from macOS (VM=sched-ext)
thesis/                         the thesis (LaTeX)
```

Unit tests, and those of the command line that need no root (CI runs these):

```sh
cargo test --locked -p scx_crfuzz
```

The other suites need root, a running `gated`, and `cc`, `go`, `mount`, `unshare`, `setpriv` or `bpftool`, as the head of each file says:

```sh
cargo test -p scx_crfuzz --no-run     # prints the path of each suite
sudo target/debug/scx_crfuzz gated &  # stop it with: sudo kill -TERM $!
sudo env PATH=$PATH target/debug/deps/SUITE-HASH --include-ignored --test-threads=1
```

## Thesis

The senior thesis lives in [`thesis/`](thesis/). GitHub Actions builds it on pushes to `main` touching `thesis/`; the latest PDF is published at [releases/download/thesis-pdf/main.pdf](https://github.com/suhaas-vaddadi/containerracefuzz/releases/download/thesis-pdf/main.pdf). Build locally with `latexmk -pdf main.tex` in `thesis/`.

## License

GPL-2.0-only. See [LICENSE](LICENSE).
