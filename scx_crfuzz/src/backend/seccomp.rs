//! Seccomp user-notify cBPF filter, ioctl transport and SCM_RIGHTS fd passing.

use anyhow::{bail, Result};
use std::io::Error;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

const AUDIT_ARCH: u32 = 0xC000_00B7;
/// aarch64 syscall numbers not always exposed by older libc bindings.
pub(super) const SYS_FUTEX_WAITV: i64 = 449;
pub(super) const SYS_FUTEX_WAIT: i64 = 455;
const FUTEX_CMD_MASK: u32 = !0x180;

/// Classic BPF: USER_NOTIF for clock/timed-wait syscalls and `watched` path
/// syscalls on our arch; ALLOW otherwise.
pub(super) fn notify_filter(watched: &[i64]) -> Vec<libc::sock_filter> {
    #[derive(Clone, Copy)]
    enum Target {
        Next,
        Rel(u8),
        Allow,
        Notify,
    }
    enum Op {
        Ld(u32),
        And(u32),
        Jmp(u32, u32, Target, Target),
    }
    let mut ops = Vec::new();
    let jeq = |k: u32, jt: Target, jf: Target| Op::Jmp(libc::BPF_JEQ, k, jt, jf);
    let jset = |k: u32, jt: Target, jf: Target| Op::Jmp(libc::BPF_JSET, k, jt, jf);

    // seccomp_data: nr@0, arch@4, args[i] low word @ 16+8*i, high word @ 20+8*i (LE).
    ops.push(Op::Ld(4));
    ops.push(jeq(AUDIT_ARCH, Target::Next, Target::Allow));
    ops.push(Op::Ld(0));

    // Unconditional traps: clock reads, pure sleeps, futex_wait/waitv.
    for &nr in &[
        libc::SYS_clock_gettime,
        libc::SYS_gettimeofday,
        libc::SYS_clock_getres,
        libc::SYS_nanosleep,
        libc::SYS_clock_nanosleep,
        SYS_FUTEX_WAITV,
        SYS_FUTEX_WAIT,
    ] {
        ops.push(jeq(nr as u32, Target::Notify, Target::Next));
    }

    // epoll_pwait: trap iff (i32)args[3] > 0 (nonzero and sign bit clear).
    ops.push(jeq(libc::SYS_epoll_pwait as u32, Target::Next, Target::Rel(3)));
    ops.push(Op::Ld(40));
    ops.push(jeq(0, Target::Allow, Target::Next));
    ops.push(jset(0x8000_0000, Target::Allow, Target::Notify));

    // epoll_pwait2: trap iff args[3] != 0.
    ops.push(jeq(libc::SYS_epoll_pwait2 as u32, Target::Next, Target::Rel(4)));
    ops.push(Op::Ld(40));
    ops.push(jeq(0, Target::Next, Target::Notify));
    ops.push(Op::Ld(44));
    ops.push(jeq(0, Target::Allow, Target::Notify));

    // ppoll: trap iff args[2] != 0.
    ops.push(jeq(libc::SYS_ppoll as u32, Target::Next, Target::Rel(4)));
    ops.push(Op::Ld(32));
    ops.push(jeq(0, Target::Next, Target::Notify));
    ops.push(Op::Ld(36));
    ops.push(jeq(0, Target::Allow, Target::Notify));

    // pselect6: trap iff args[4] != 0.
    ops.push(jeq(libc::SYS_pselect6 as u32, Target::Next, Target::Rel(4)));
    ops.push(Op::Ld(48));
    ops.push(jeq(0, Target::Next, Target::Notify));
    ops.push(Op::Ld(52));
    ops.push(jeq(0, Target::Allow, Target::Notify));

    // futex: trap iff (args[1] & FUTEX_CMD_MASK) in {FUTEX_WAIT=0, FUTEX_WAIT_BITSET=9} and args[3] != 0.
    ops.push(jeq(libc::SYS_futex as u32, Target::Next, Target::Rel(8)));
    ops.push(Op::Ld(24));
    ops.push(Op::And(FUTEX_CMD_MASK));
    ops.push(jeq(0, Target::Rel(1), Target::Next));
    ops.push(jeq(9, Target::Next, Target::Allow));
    ops.push(Op::Ld(40));
    ops.push(jeq(0, Target::Next, Target::Notify));
    ops.push(Op::Ld(44));
    ops.push(jeq(0, Target::Allow, Target::Notify));

    // Watched path syscalls, last: a wait let go above never pays for them.
    for &nr in watched {
        ops.push(jeq(nr as u32, Target::Notify, Target::Next));
    }

    let allow = ops.len();
    let notify = ops.len() + 1;
    assert!(notify < 255, "cBPF jump offsets are u8");
    let resolve = |i: usize, t: Target| -> u8 {
        match t {
            Target::Next => 0,
            Target::Rel(d) => d,
            Target::Allow => u8::try_from(allow - i - 1).expect("allow offset"),
            Target::Notify => u8::try_from(notify - i - 1).expect("notify offset"),
        }
    };
    let mut f: Vec<libc::sock_filter> = ops
        .into_iter()
        .enumerate()
        .map(|(i, op)| match op {
            Op::Ld(off) => libc::sock_filter { code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16, jt: 0, jf: 0, k: off },
            Op::And(mask) => libc::sock_filter { code: (libc::BPF_ALU | libc::BPF_AND | libc::BPF_K) as u16, jt: 0, jf: 0, k: mask },
            Op::Jmp(code, k, jt, jf) => libc::sock_filter {
                code: (libc::BPF_JMP | code | libc::BPF_K) as u16,
                jt: resolve(i, jt),
                jf: resolve(i, jf),
                k,
            },
        })
        .collect();
    f.push(libc::sock_filter { code: (libc::BPF_RET | libc::BPF_K) as u16, jt: 0, jf: 0, k: libc::SECCOMP_RET_ALLOW });
    f.push(libc::sock_filter { code: (libc::BPF_RET | libc::BPF_K) as u16, jt: 0, jf: 0, k: libc::SECCOMP_RET_USER_NOTIF });
    f
}

pub(super) fn notif_recv(fd: RawFd) -> std::io::Result<libc::seccomp_notif> {
    let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_RECV as _, &mut req) } < 0 {
        return Err(Error::last_os_error());
    }
    Ok(req)
}

pub(super) fn notif_continue(fd: RawFd, id: u64) -> std::io::Result<()> {
    notif_send(fd, libc::seccomp_notif_resp { id, val: 0, error: 0, flags: libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32 })
}

/// Complete a trapped syscall in userspace without running it in the kernel.
/// Pass `error = -errno` (with `val = 0`) to fail, or `error = 0` with `val >= 0`.
pub(super) fn notif_reply(fd: RawFd, id: u64, val: i64, error: i32) -> std::io::Result<()> {
    notif_send(fd, libc::seccomp_notif_resp { id, val, error, flags: 0 })
}

fn notif_send(fd: RawFd, resp: libc::seccomp_notif_resp) -> std::io::Result<()> {
    retry(|| unsafe { libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_SEND as _, &resp) })
}

pub(super) fn id_valid(fd: RawFd, id: u64) -> bool {
    retry(|| unsafe { libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_ID_VALID as _, &id) }).is_ok()
}

/// SEND and ID_VALID fail with EINTR if a signal is pending while they wait for
/// the listener's lock: that says nothing about the notification.
fn retry(mut call: impl FnMut() -> i32) -> std::io::Result<()> {
    while call() < 0 {
        let e = Error::last_os_error();
        if e.raw_os_error() != Some(libc::EINTR) {
            return Err(e);
        }
    }
    Ok(())
}

/// Async-signal-safe.
pub(super) fn send_fd(sock: RawFd, fd: RawFd) -> std::io::Result<()> {
    unsafe {
        let mut byte = 0u8;
        let mut iov = libc::iovec { iov_base: (&mut byte as *mut u8).cast(), iov_len: 1 };
        let mut cbuf = [0u64; 4]; // >= CMSG_SPACE(4), aligned
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(4) as _;
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(4) as _;
        (libc::CMSG_DATA(c) as *mut RawFd).write_unaligned(fd);
        if libc::sendmsg(sock, &msg, 0) < 0 {
            return Err(Error::last_os_error());
        }
    }
    Ok(())
}

pub(super) fn recv_fd(sock: RawFd) -> Result<OwnedFd> {
    unsafe {
        let mut byte = 0u8;
        let mut iov = libc::iovec { iov_base: (&mut byte as *mut u8).cast(), iov_len: 1 };
        let mut cbuf = [0u64; 4];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&cbuf) as _;
        if libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) <= 0 {
            bail!("SUT exited before handing over its listener: {}", Error::last_os_error());
        }
        let c = libc::CMSG_FIRSTHDR(&msg);
        if c.is_null() || (*c).cmsg_type != libc::SCM_RIGHTS {
            bail!("no fd in SCM_RIGHTS message");
        }
        Ok(OwnedFd::from_raw_fd((libc::CMSG_DATA(c) as *const RawFd).read_unaligned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval(f: &[libc::sock_filter], arch: u32, nr: i64, args: [u64; 6]) -> u32 {
        let (mut pc, mut a) = (0usize, 0u32);
        loop {
            let ins = f[pc];
            match ins.code as u32 {
                c if c == libc::BPF_LD | libc::BPF_W | libc::BPF_ABS => {
                    a = match ins.k {
                        0 => nr as u32,
                        4 => arch,
                        k if (16..64).contains(&k) && k % 4 == 0 => {
                            let idx = ((k - 16) / 8) as usize;
                            if (k - 16) % 8 == 0 {
                                args[idx] as u32
                            } else {
                                (args[idx] >> 32) as u32
                            }
                        }
                        k => panic!("unexpected load offset {k}"),
                    };
                    pc += 1;
                }
                c if c == libc::BPF_ALU | libc::BPF_AND | libc::BPF_K => {
                    a &= ins.k;
                    pc += 1;
                }
                c if c == libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K => pc += 1 + if a == ins.k { ins.jt } else { ins.jf } as usize,
                c if c == libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K => pc += 1 + if a & ins.k != 0 { ins.jt } else { ins.jf } as usize,
                c if c == libc::BPF_RET | libc::BPF_K => return ins.k,
                c => panic!("unexpected opcode {c:#x}"),
            }
        }
    }

    #[test]
    fn filter_jumps_land_on_ret() {
        let f = notify_filter(&[libc::SYS_openat, libc::SYS_unlinkat]);
        let allow = libc::SECCOMP_RET_ALLOW;
        let notify = libc::SECCOMP_RET_USER_NOTIF;
        let run = |nr, args| eval(&f, AUDIT_ARCH, nr, args);

        assert_eq!(eval(&f, 0, libc::SYS_openat, [0; 6]), allow);
        assert_eq!(run(libc::SYS_openat, [0; 6]), notify);
        assert_eq!(run(libc::SYS_read, [0; 6]), allow);

        // Clock & pure sleep syscalls always trap.
        for nr in [libc::SYS_clock_gettime, libc::SYS_gettimeofday, libc::SYS_clock_getres, libc::SYS_nanosleep, libc::SYS_clock_nanosleep] {
            assert_eq!(run(nr, [0; 6]), notify, "nr={nr}");
        }

        // epoll_pwait: timeout > 0 traps; 0 and -1 allow.
        assert_eq!(run(libc::SYS_epoll_pwait, [3, 1, 8, 100, 0, 0]), notify);
        assert_eq!(run(libc::SYS_epoll_pwait, [3, 1, 8, 1, 0, 0]), notify);
        assert_eq!(run(libc::SYS_epoll_pwait, [3, 1, 8, 0, 0, 0]), allow);
        assert_eq!(run(libc::SYS_epoll_pwait, [3, 1, 8, (-1i32) as u32 as u64, 0, 0]), allow);
        assert_eq!(run(libc::SYS_epoll_pwait, [3, 1, 8, (-1i64) as u64, 0, 0]), allow);

        // epoll_pwait2 / ppoll / pselect6: non-NULL timeout (low or high word) traps; NULL allows.
        assert_eq!(run(libc::SYS_epoll_pwait2, [3, 1, 8, 0, 0, 0]), allow);
        assert_eq!(run(libc::SYS_epoll_pwait2, [3, 1, 8, 0x1000, 0, 0]), notify);
        assert_eq!(run(libc::SYS_epoll_pwait2, [3, 1, 8, 1 << 40, 0, 0]), notify);
        assert_eq!(run(libc::SYS_ppoll, [1, 1, 0, 0, 0, 0]), allow);
        assert_eq!(run(libc::SYS_ppoll, [1, 1, 1 << 40, 0, 0, 0]), notify);
        assert_eq!(run(libc::SYS_pselect6, [1, 0, 0, 0, 0, 0]), allow);
        assert_eq!(run(libc::SYS_pselect6, [1, 0, 0, 0, 0x2000, 0]), notify);

        // futex: WAIT(0) / WAIT_BITSET(9) with timeout != 0 trap; untimed, WAKE, or bogus high bits allow.
        assert_eq!(run(libc::SYS_futex, [1, 128, 0, 0x1000, 0, 0]), notify);
        assert_eq!(run(libc::SYS_futex, [1, 128, 0, 1 << 40, 0, 0]), notify);
        assert_eq!(run(libc::SYS_futex, [1, 128, 0, 0, 0, 0]), allow);
        assert_eq!(run(libc::SYS_futex, [1, 137, 0, 0x1000, 0, 0]), notify);
        assert_eq!(run(libc::SYS_futex, [1, 137 | 256, 0, 0x1000, 0, 0]), notify);
        assert_eq!(run(libc::SYS_futex, [1, 137, 0, 0, 0, 0]), allow);
        assert_eq!(run(libc::SYS_futex, [1, 129, 1, 0x1000, 0, 0]), allow);
        assert_eq!(run(libc::SYS_futex, [1, 0x400 | 128, 0, 0x1000, 0, 0]), allow);
    }

    #[test]
    fn eintr_is_retried_and_enoent_is_not() {
        let run = |errnos: &[i32]| {
            let mut left = errnos.iter();
            let r = retry(|| match left.next() {
                Some(&e) => {
                    unsafe { *libc::__errno_location() = e };
                    -1
                }
                None => 0,
            });
            (r.map_err(|e| e.raw_os_error().unwrap()), left.len())
        };
        assert_eq!(run(&[libc::EINTR, libc::EINTR]), (Ok(()), 0));
        assert_eq!(run(&[libc::EINTR, libc::ENOENT, libc::EINTR]), (Err(libc::ENOENT), 1));
    }
}
