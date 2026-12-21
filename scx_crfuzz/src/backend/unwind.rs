//! arm64 Go frame-pointer stack unwinding through `/proc/<tid>/mem`.

use crate::name::Maps;
use std::fs::File;
use std::os::unix::fs::FileExt;

/// `tid`'s user stack, innermost first, from `[pc, sp, fp]` by the frame-pointer
/// chain. Go only (its arm64 frame record sits at sp-8, which no C ABI does);
/// elsewhere x29 may not be a frame pointer, so other code is its pc alone.
pub(super) fn unwind(tid: u32, [pc, sp, mut fp]: [u64; 3], maps: &Maps<'_>) -> Vec<u64> {
    let mut ips = vec![pc];
    if fp != sp.wrapping_sub(8) {
        return ips;
    }
    let (Ok(mem), Some(stack)) = (File::open(format!("/proc/{tid}/mem")), maps.find(sp)) else { return ips };
    let (bottom, top) = (stack.start, stack.end);
    let mut rec = [0u8; 16];
    while ips.len() < 32 && bottom <= fp && fp <= top - 16 && fp % 8 == 0 && mem.read_exact_at(&mut rec, fp).is_ok() {
        let (next, ret) = (u64::from_ne_bytes(rec[..8].try_into().unwrap()), u64::from_ne_bytes(rec[8..].try_into().unwrap()));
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
}
