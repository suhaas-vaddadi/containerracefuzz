# scx_crfuzz

Finds file system race conditions (TOCTOU) in programs that run as root and touch files another user controls.

For example, root checks that `note` is a regular file, then writes to it. If an attacker replaces `note` with a symlink between those two steps, root writes to a file of the attacker's choosing.

Such races are hard to hit by luck. crfuzz controls both things they depend on:

- **Thread order:** which thread makes its file call first. A seed decides, so an order can be repeated.
- **Attack moment:** when the attacker changes the files. crfuzz tries each moment it finds, one per run.

## How it works

1. **Hold.** Each thread is paused before a file call (`open`, `stat`, `rename`, ...). If the attacker can't change anything on its path, the call continues at once. Otherwise it stays held.
2. **Wait.** crfuzz waits until every thread is held, blocked or asleep, so the next choice doesn't depend on machine speed. A custom `sched_ext` kernel scheduler tracks this. If the program is only waiting for time to pass, a virtual clock jumps ahead.
3. **Pick.** Partial order sampling (POS) gives each held call a priority from the seed, and the highest goes first. Held calls that conflict with it, because one changes a name or file the other uses, get a new priority. Then crfuzz waits and picks again.
4. **Attack.** For each seed, a first run without an attack lists the held calls, called **windows**. Each window then gets its own run: at that call the whole program is frozen, your **mutator** changes files as the attacker, and the program continues.
5. **Judge.** Each run has a **canary**, a directory only root can reach. If the attacker can read it or a copy of its files, or if it changed, the run is a **violation**.
6. **Replay.** crfuzz repeats a violation from its recorded schedule, up to three times. If it comes back, it is a **finding**.

## Requirements

- An **aarch64** machine with **Linux 6.12.11 or later**, `CONFIG_SCHED_CLASS_EXT`, and no other `sched_ext` scheduler running
- **Root**, outside any container
- **Rust 1.93 or later**, and these packages:
  - Fedora: `sudo dnf install clang elfutils-libelf-devel zlib-devel gcc glibc-static`
  - Debian, Ubuntu: `sudo apt install clang libclang-dev libelf-dev zlib1g-dev pkg-config make gcc libc6-dev`

**Use a virtual machine or a test machine.** crfuzz loads a scheduler into the kernel and runs your program as root many times.

## Install

```sh
cargo build --release --locked
sudo install -m 755 target/release/scx_crfuzz /usr/local/bin/
sudo scx_crfuzz check    # says what is missing, if anything
```

## Try it

This script has the bug described above. User 65534 (`nobody`) is the attacker.

```sh
mkdir /tmp/race && cd /tmp/race

# The program under test: checks the file, then writes to it.
cat > save.sh <<'END'
#!/bin/sh
f=/tmp/race/theirs/note
[ -f $f ] && [ ! -L $f ] || exit 1
echo saved > $f
END

# The layout: root runs it before every run to reset the files.
cat > layout.sh <<'END'
#!/bin/sh
cd /tmp/race && rm -rf theirs && mkdir theirs && echo old > theirs/note && chown -R 65534:65534 theirs
END

# The mutator: the attacker runs it at each window. $1 is the path of the held call.
cat > swap.sh <<'END'
#!/bin/sh
[ "$1" = /tmp/race/theirs/note ] || exit 0
ln -s "$CRFUZZ_CANARY/file" "$1.new" && mv -f "$1.new" "$1"
END

chmod 755 . *.sh
sudo scx_crfuzz run out --attacker 65534:65534 --seeds 3 --layout ./layout.sh --mutator ./swap.sh -- ./save.sh
```

There are three windows: two checks and the write. Swapping the file before a check makes the script refuse it. Swapping it just before the write is a violation, so crfuzz reports one finding and exits with status 3. To replay it:

```sh
sudo scx_crfuzz replay out/findings/1/schedule
```

## Test your own program

- **The program** must succeed without an attack and end by itself within 30 seconds. To test a daemon, use a script that starts it, uses it and stops it.
- **The layout** must restore everything a run changes. If the program can leave a bind mount behind, unmount it first: `rm -r` would delete what is behind it.
- **The mutator** must exit 0, even when it does nothing. In a container or after a `chroot`, it must exist at the same path in there.
- **An optional `--oracle PROG`** runs as root alongside the built-in canary (`CRFUZZ_PHASE=jail_exit` once per chrooted/pivoted non-root task exit while gated, `final_hold` at root's `exit_group` while gated, and `post_exit` after exit when another task outlived root, when root missed `exit_group`, or at the deadline while live and ungated; each oracle run counts against `--timeout`). `CRFUZZ_MOUNTINFO` points to an inherited pre-gate snapshot (`NS <ino>\n<mountinfo>\nEND\n` for each namespace with live tasks; may be empty at `post_exit`). Exit 0 with each stable finding tag on its own stdout line (no PIDs/random values, so findings confirm and replay), or empty stdout for none; non-zero or stdout over 64 KiB fails the run.

`scx_crfuzz --help` lists all options and exit statuses. To run several seeds at once with `--jobs N`, name each directory the runs write to with `--private DIR`.

There is also a built-in target that runs a container through `containerd` and `runc`, pairing the canary with a container-boundary oracle (checking jailed tasks for leaked host descriptors/`cwd` and writable unmasked `/proc` control paths). It needs both, `ctr` and a static `busybox`:

```sh
sudo scx_crfuzz containerd --seeds 3 --jobs 3
```

## Read a result

| Window | Meaning |
|---|---|
| `Violation` | The attacker reached or changed the canary |
| `RuntimeRefused` | No violation; the program failed, usually because it noticed the attack |
| `Clean` | No violation; the program succeeded |
| `RuntimeError` | No violation, but the program crashed, timed out, or fails without an attack too |
| `invalid` | Not judged; the reason follows |

Treat an `unconfirmed` violation, one that no replay repeated, as real until you know better.

Every violation keeps its canary in `/var/lib/crfuzz` as evidence. Before you delete one, run `findmnt | grep crfuzz`: the program may have left a mount in it.

## Limits

- **No finding is not proof of safety.** crfuzz samples thread orders, attacks once per run, and tries only what your mutator does.
- **Some calls are never held,** including `execve`, `mount`, `pivot_root`, `chroot`, `truncate` and everything done through `io_uring`.
- **Some programs don't fit:** those that use `ptrace`, install their own seccomp listener, or serve a FUSE file system to themselves.
- **Replay can fail** if the program was rebuilt, depends on something outside it, or took a *partial* decision, where its threads did not settle within 200 ms.

## Thesis

The senior thesis is in [`thesis/`](thesis/) ([latest PDF](https://github.com/suhaas-vaddadi/containerracefuzz/releases/download/thesis-pdf/main.pdf)).

## License

GPL-2.0-only. See [LICENSE](LICENSE).
