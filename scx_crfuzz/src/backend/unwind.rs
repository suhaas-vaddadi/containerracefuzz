//! arm64 Go frame-pointer stack unwinding.

use super::clock::vm_read;
use crate::name::Maps;

/// `tid`'s user stack, innermost first, from `[pc, sp, fp]` by the frame-pointer
/// chain. Go only (its arm64 frame record sits at sp-8, which no C ABI does);
/// elsewhere x29 may not be a frame pointer, so other code is its pc alone.
pub(super) fn unwind(tid: u32, [pc, sp, mut fp]: [u64; 3], maps: &Maps<'_>) -> Vec<u64> {
    const PAGE: u64 = 4096;
    let mut ips = Vec::with_capacity(32);
    ips.push(pc);
    if fp != sp.wrapping_sub(8) {
        return ips;
    }
    let Some(stack) = maps.find(sp) else { return ips };
    let (bottom, top) = (stack.start, stack.end);
    // The last read: `len` bytes at `at`.
    let mut buf = [0; PAGE as usize + 8];
    let (mut at, mut len) = (fp, 0);
    while ips.len() < 32 && bottom <= fp && fp <= top - 16 && fp % 8 == 0 {
        if fp - at + 16 > len {
            // To the end of the page this record ends on; the next one may be unreadable.
            (at, len) = (fp, PAGE + 8 - (fp + 8) % PAGE);
            if vm_read(tid, at, &mut buf[..len as usize]).is_err() {
                break;
            }
        }
        let rec = &buf[(fp - at) as usize..];
        let (next, ret) = (u64::from_ne_bytes(rec[..8].try_into().unwrap()), u64::from_ne_bytes(rec[8..16].try_into().unwrap()));
        // Strip the PAC bits. ponytail: assumes 48-bit user VAs.
        let ret = ret & ((1 << 48) - 1);
        if !maps.find(ret).is_some_and(|m| m.exec) {
            break;
        }
        ips.push(ret);
        if next <= fp {
            break;
        }
        fp = next;
    }
    ips
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn other_fn() {}

    /// Frame records `[caller's fp, return address]` at a, a+16 and a+32 of a
    /// heap buffer, the last pointing back down to a.
    #[test]
    fn unwind_follows_frame_records() {
        // Allocated first: a heap grown after maps is read would leave it unmapped there.
        let mut s = vec![0u64; 6];
        let raw_maps = fs::read_to_string("/proc/self/maps").unwrap();
        let maps = Maps::parse(&raw_maps);
        let (f, g) = (unwind_follows_frame_records as fn() as u64, other_fn as fn() as u64);
        let a = s.as_ptr() as u64;
        let mut walk = |i: usize, v: u64| {
            s.copy_from_slice(&[a + 16, f, a + 32, g, a, f]);
            s[i] = v;
            // sp = fp + 8: a Go stack.
            unwind(std::process::id(), [1, a + 8, a], &maps)
        };
        assert_eq!(walk(0, a + 16), [1, f, g, f], "followed, stopped where fp descends");
        assert_eq!(walk(2, a + 33), [1, f, g], "misaligned fp");
        assert_eq!(walk(3, a), [1, f], "return address not executable");
        assert_eq!(unwind(std::process::id(), [1, a, a], &maps), [1], "not a Go stack: its pc alone");
    }

    /// Three pages of a two-page file: one mapping, whose last page faults.
    #[test]
    fn unwind_across_pages() {
        let m = unsafe {
            let fd = libc::memfd_create(c"stack".as_ptr(), libc::MFD_CLOEXEC);
            assert_eq!(libc::ftruncate(fd, 8192), 0);
            let m = libc::mmap(std::ptr::null_mut(), 12288, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, fd, 0);
            libc::close(fd);
            m
        };
        let s = unsafe { std::slice::from_raw_parts_mut(m.cast::<u64>(), 1024) };
        let raw_maps = fs::read_to_string("/proc/self/maps").unwrap();
        let [f, g] = [unwind_across_pages as fn(), other_fn].map(|f| f as *const () as u64);
        let at = |byte| m as u64 + byte;
        s[509..511].copy_from_slice(&[at(4088), f]); // one record, then
        s[511..513].copy_from_slice(&[at(8176), g]); // one on both pages
        s[1022..].copy_from_slice(&[at(8192), f]); // the last that can be read
        assert_eq!(unwind(std::process::id(), [1, at(4080), at(4072)], &Maps::parse(&raw_maps)), [1, f, g, f]);
        unsafe { libc::munmap(m, 12288) };
    }
}
