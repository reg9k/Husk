//! ELF compatibility classifier for choosing between the Husk and proot
//! backends.
//!
//! A binary can run on Husk when it is dynamically linked (no PT_INTERP means
//! static, which Husk cannot load) and does not issue path-bearing syscalls
//! directly. Everything else falls back to proot. The classifier is
//! deliberately conservative: non-path raw syscalls (for example getpid) are
//! reported in `raw_svc_total` but never force proot on their own.

use crate::{die, is_branch, Elf, PT_LOAD};
use std::process::ExitCode;

const PT_INTERP: u32 = 3;
const SVC_INSN: u32 = 0xD400_0001;
/// Number of instructions we look back from an `svc` for `movz`/`movk` x8.
const BACKWARD_WINDOW: usize = 24;

/// Path-bearing Linux syscalls. Issued as raw `svc` they bypass any
/// userspace path translation, so they force the proot backend.
pub const RAW_PATH_SYSCALLS: &[(u32, &str)] = &[
    (5, "setxattr"),
    (6, "lsetxattr"),
    (7, "fsetxattr"),
    (8, "getxattr"),
    (9, "lgetxattr"),
    (10, "fgetxattr"),
    (11, "listxattr"),
    (12, "llistxattr"),
    (13, "flistxattr"),
    (14, "removexattr"),
    (15, "lremovexattr"),
    (16, "fremovexattr"),
    (17, "getcwd"),
    (27, "inotify_add_watch"),
    (33, "mknodat"),
    (34, "mkdirat"),
    (35, "unlinkat"),
    (36, "symlinkat"),
    (37, "linkat"),
    (38, "renameat"),
    (39, "umount2"),
    (40, "mount"),
    (41, "pivot_root"),
    (43, "statfs"),
    (45, "truncate"),
    (48, "faccessat"),
    (49, "chdir"),
    (51, "chroot"),
    (53, "fchmodat"),
    (54, "fchownat"),
    (56, "openat"),
    (60, "quotactl"),
    (78, "readlinkat"),
    (79, "newfstatat"),
    (88, "utimensat"),
    (89, "acct"),
    (221, "execve"),
    (276, "renameat2"),
    (281, "execveat"),
    (291, "statx"),
    (263, "fanotify_mark"),
    (264, "name_to_handle_at"),
    (265, "open_by_handle_at"),
    (437, "openat2"),
    (439, "faccessat2"),
];

pub fn raw_path_syscall_name(nr: u32) -> Option<&'static str> {
    RAW_PATH_SYSCALLS
        .iter()
        .find(|(n, _)| *n == nr)
        .map(|(_, name)| *name)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    pub path: String,
    pub backend: &'static str,
    pub reasons: Vec<&'static str>,
    pub is_static: bool,
    pub has_interp: bool,
    pub raw_svc_total: usize,
    pub raw_path_svc_count: usize,
    pub raw_path_syscalls: Vec<String>,
}

struct MoveWide {
    is_movz: bool,
    is32: bool,
    rd: u32,
    imm: u32,
    shift: u32,
}

/// Decode `movz`/`movk` (64- and 32-bit). The encoding is
/// sf | opc(2) | 100101 | hw(2) | imm16 | Rd.
fn decode_move_wide(insn: u32) -> Option<MoveWide> {
    // Keep sf | opc | 100101 (bits 31..23); clear hw, imm16 and Rd.
    let top = insn & 0xFF80_0000;
    let (is_movz, is32) = match top {
        0xD280_0000 => (true, false),
        0x5280_0000 => (true, true),
        0xF280_0000 => (false, false),
        0x7280_0000 => (false, true),
        _ => return None,
    };
    let hw = (insn >> 21) & 0x3;
    Some(MoveWide {
        is_movz,
        is32,
        rd: insn & 0x1F,
        imm: (insn >> 5) & 0xFFFF,
        shift: hw * 16,
    })
}

/// Anything that writes x8 other than `movz`/`movk` must discard the syscall
/// number we accumulated. This is intentionally conservative: some stores use
/// Rt in the low five bits and would reset a valid value, but a missed
/// classification is safer than sending a normal program through proot.
fn clobbers_x8(insn: u32) -> bool {
    insn & 0x1F == 8 && decode_move_wide(insn).is_none()
}

/// Recover the syscall number loaded into x8/w8 in the instructions preceding
/// an `svc`. Stops at a branch or another `svc`, and at the segment start.
fn syscall_nr_before(data: &[u8], seg_off: usize, svc_off: usize) -> Option<u32> {
    let mut back: Vec<u32> = Vec::new();
    let mut cur = svc_off;
    for _ in 0..BACKWARD_WINDOW {
        if cur < seg_off + 4 {
            break;
        }
        let prev_off = cur - 4;
        let prev = crate::u32le(data, prev_off);
        if prev == SVC_INSN || is_branch(prev) {
            break;
        }
        back.push(prev);
        cur = prev_off;
    }
    back.reverse();

    let mut value: Option<u64> = None;
    let mut width32 = false;
    for insn in back {
        if clobbers_x8(insn) {
            value = None;
            width32 = false;
            continue;
        }
        let Some(mv) = decode_move_wide(insn) else {
            continue;
        };
        if mv.rd != 8 {
            continue;
        }
        if mv.is_movz {
            let mut v = (mv.imm as u64) << mv.shift;
            if mv.is32 {
                v &= 0xFFFF_FFFF;
            }
            value = Some(v);
            width32 = mv.is32;
        } else if let Some(v) = value.as_mut() {
            let mask = !(0xFFFFu64 << mv.shift);
            *v = (*v & mask) | ((mv.imm as u64) << mv.shift);
            if mv.is32 || width32 {
                *v &= 0xFFFF_FFFF;
            }
        }
    }
    let value = value?;
    u32::try_from(value).ok()
}

pub fn classify(path: &str, elf: &Elf) -> Classification {
    let has_interp = elf.phdrs.iter().any(|p| p.typ == PT_INTERP);
    let is_static = !has_interp;

    let mut raw_svc_total = 0usize;
    let mut raw_path_syscalls = Vec::new();

    for p in &elf.phdrs {
        if p.typ != PT_LOAD || p.flags & 1 == 0 {
            continue;
        }
        let seg_off = p.off as usize;
        if seg_off > elf.data.len() {
            continue;
        }
        let available = (elf.data.len() - seg_off) as u64;
        let seg_len = p.filesz.min(available) as usize;
        let mut off = 0usize;
        while off + 4 <= seg_len {
            let insn = crate::u32le(&elf.data, seg_off + off);
            if insn == SVC_INSN {
                raw_svc_total += 1;
                if let Some(nr) = syscall_nr_before(&elf.data, seg_off, seg_off + off) {
                    if let Some(name) = raw_path_syscall_name(nr) {
                        raw_path_syscalls.push(name.to_string());
                    }
                }
            }
            off += 4;
        }
    }

    let raw_path_svc_count = raw_path_syscalls.len();
    let mut reasons = Vec::new();
    if is_static {
        reasons.push("static-elf");
    }
    if raw_path_svc_count > 0 {
        reasons.push("raw-path-svc");
    }
    let backend = if is_static || raw_path_svc_count > 0 {
        "proot"
    } else {
        "husk"
    };

    Classification {
        path: path.to_string(),
        backend,
        reasons,
        is_static,
        has_interp,
        raw_svc_total,
        raw_path_svc_count,
        raw_path_syscalls,
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn render_json(c: &Classification) -> String {
    let reasons = c
        .reasons
        .iter()
        .map(|r| json_escape(r))
        .collect::<Vec<_>>()
        .join(",");
    let syscalls = c
        .raw_path_syscalls
        .iter()
        .map(|s| json_escape(s))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"path\":{},\"backend\":{},\"reasons\":[{}],\"static\":{},\"has_interp\":{},\"raw_svc_total\":{},\"raw_path_svc_count\":{},\"raw_path_syscalls\":[{}]}}",
        json_escape(&c.path),
        json_escape(c.backend),
        reasons,
        c.is_static,
        c.has_interp,
        c.raw_svc_total,
        c.raw_path_svc_count,
        syscalls,
    )
}

pub fn render_text(c: &Classification) -> String {
    format!(
        "backend={} reasons={} static={} raw_svc_total={} raw_path_svc={}",
        c.backend,
        c.reasons.join(","),
        if c.is_static { 1 } else { 0 },
        c.raw_svc_total,
        c.raw_path_svc_count,
    )
}

pub fn main(args: &[String]) -> ExitCode {
    let usage = "usage: nr-tools compat classify <elf> [--json]";
    let Some(sub) = args.first() else {
        die(usage);
    };
    if sub != "classify" {
        die(format!("unknown compat subcommand {sub}"));
    }
    let mut path: Option<&str> = None;
    let mut json = false;
    for a in &args[1..] {
        match a.as_str() {
            "--json" => json = true,
            s if s.starts_with('-') => die(format!("unknown argument {s}")),
            s => {
                if path.is_some() {
                    die(usage);
                }
                path = Some(s);
            }
        }
    }
    let path = path.unwrap_or_else(|| die(usage));
    let elf = Elf::open(path);
    let c = classify(path, &elf);
    if json {
        println!("{}", render_json(&c));
    } else {
        println!("{}", render_text(&c));
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Elf;

    const EHDR_SIZE: usize = 64;
    const PHDR_SIZE: usize = 56;
    const PAYLOAD_OFF: usize = 0x100;

    fn movz_x8(imm: u16) -> u32 {
        0xD280_0000 | (8) | ((imm as u32) << 5)
    }

    fn movk_x8(imm: u16, shift: u32) -> u32 {
        0xF280_0000 | (8) | ((imm as u32) << 5) | ((shift / 16) << 21)
    }

    fn movz_w8(imm: u16) -> u32 {
        0x5280_0000 | (8) | ((imm as u32) << 5)
    }

    fn phdr(typ: u32, flags: u32, off: u64, filesz: u64) -> [u8; PHDR_SIZE] {
        let mut p = [0u8; PHDR_SIZE];
        p[0..4].copy_from_slice(&typ.to_le_bytes());
        p[4..8].copy_from_slice(&flags.to_le_bytes());
        p[8..16].copy_from_slice(&off.to_le_bytes());
        p[16..24].copy_from_slice(&0x400000u64.to_le_bytes());
        p[24..32].copy_from_slice(&0x400000u64.to_le_bytes());
        p[32..40].copy_from_slice(&filesz.to_le_bytes());
        p[40..48].copy_from_slice(&filesz.to_le_bytes());
        p[48..56].copy_from_slice(&0x1000u64.to_le_bytes());
        p
    }

    fn build_elf(interp: bool, insns: &[u32]) -> Vec<u8> {
        let mut payload = Vec::with_capacity(insns.len() * 4);
        for insn in insns {
            payload.extend_from_slice(&insn.to_le_bytes());
        }
        let mut phdrs = Vec::new();
        if interp {
            phdrs.push(phdr(PT_INTERP, 4, 0, 0));
        }
        phdrs.push(phdr(PT_LOAD, 5, PAYLOAD_OFF as u64, payload.len() as u64));

        let phoff = EHDR_SIZE;
        let total = (PAYLOAD_OFF + payload.len()).max(phoff + phdrs.len() * PHDR_SIZE);
        let mut data = vec![0u8; total];

        data[0..4].copy_from_slice(b"\x7fELF");
        data[4] = 2; // ELFCLASS64
        data[5] = 1; // ELFDATA2LSB
        data[6] = 1; // EV_CURRENT
        data[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        data[18..20].copy_from_slice(&0xB7u16.to_le_bytes()); // EM_AARCH64
        data[20..24].copy_from_slice(&1u32.to_le_bytes());
        data[24..32].copy_from_slice(&0x400000u64.to_le_bytes()); // e_entry
        data[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
        data[52..54].copy_from_slice(&(EHDR_SIZE as u16).to_le_bytes());
        data[54..56].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes());
        data[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());

        for (i, p) in phdrs.iter().enumerate() {
            let o = phoff + i * PHDR_SIZE;
            data[o..o + PHDR_SIZE].copy_from_slice(p);
        }
        data[PAYLOAD_OFF..PAYLOAD_OFF + payload.len()].copy_from_slice(&payload);
        data
    }

    fn classify_bytes(data: Vec<u8>) -> Classification {
        let elf = Elf::parse(data, "test.elf");
        classify("test.elf", &elf)
    }

    #[test]
    fn static_elf_is_proot() {
        let c = classify_bytes(build_elf(false, &[0xD503_201F])); // nop
        assert_eq!(c.backend, "proot");
        assert_eq!(c.reasons, vec!["static-elf"]);
        assert!(c.is_static);
        assert!(!c.has_interp);
        assert_eq!(c.raw_svc_total, 0);
        assert_eq!(c.raw_path_svc_count, 0);
    }

    #[test]
    fn dynamic_without_svc_is_husk() {
        let c = classify_bytes(build_elf(true, &[0xD503_201F])); // nop
        assert_eq!(c.backend, "husk");
        assert!(c.reasons.is_empty());
        assert!(!c.is_static);
        assert!(c.has_interp);
        assert_eq!(c.raw_svc_total, 0);
    }

    #[test]
    fn dynamic_raw_getpid_is_husk() {
        // movz x8, #172 (getpid); svc #0
        let c = classify_bytes(build_elf(true, &[movz_x8(172), SVC_INSN]));
        assert_eq!(c.backend, "husk");
        assert!(c.reasons.is_empty());
        assert_eq!(c.raw_svc_total, 1);
        assert_eq!(c.raw_path_svc_count, 0);
        assert!(c.raw_path_syscalls.is_empty());
    }

    #[test]
    fn dynamic_raw_openat_is_proot() {
        // movz x8, #56 (openat); svc #0
        let c = classify_bytes(build_elf(true, &[movz_x8(56), SVC_INSN]));
        assert_eq!(c.backend, "proot");
        assert_eq!(c.reasons, vec!["raw-path-svc"]);
        assert!(!c.is_static);
        assert_eq!(c.raw_svc_total, 1);
        assert_eq!(c.raw_path_svc_count, 1);
        assert_eq!(c.raw_path_syscalls, vec!["openat"]);
    }

    #[test]
    fn movk_combines_with_movz() {
        // movz x8, #0; movk x8, #56, lsl #0; svc #0
        let c = classify_bytes(build_elf(true, &[movz_x8(0), movk_x8(56, 0), SVC_INSN]));
        assert_eq!(c.backend, "proot");
        assert_eq!(c.raw_path_syscalls, vec!["openat"]);
    }

    #[test]
    fn branch_stops_backward_scan() {
        // movz x8, #56; b .+4; svc #0: the syscall number is not provable.
        let b = 0x1400_0001u32;
        let c = classify_bytes(build_elf(true, &[movz_x8(56), b, SVC_INSN]));
        assert_eq!(c.backend, "husk");
        assert_eq!(c.raw_svc_total, 1);
        assert_eq!(c.raw_path_svc_count, 0);
    }

    #[test]
    fn x8_clobber_between_movz_and_svc_is_not_proven() {
        // movz x8,#56; mov x8,x0 (ORR x8,xzr,x0); svc #0
        let mov_x8_x0 = 0xAA00_03E8u32;
        let c = classify_bytes(build_elf(true, &[movz_x8(56), mov_x8_x0, SVC_INSN]));
        assert_eq!(c.backend, "husk");
        assert_eq!(c.raw_svc_total, 1);
        assert_eq!(c.raw_path_svc_count, 0);
    }

    #[test]
    fn ldr_into_x8_clobbers_number() {
        // movz x8,#56; ldr x8,[sp]; svc #0
        let ldr_x8_sp = 0xF940_03E8u32;
        let c = classify_bytes(build_elf(true, &[movz_x8(56), ldr_x8_sp, SVC_INSN]));
        assert_eq!(c.backend, "husk");
        assert_eq!(c.raw_path_svc_count, 0);
    }

    #[test]
    fn thirty_two_bit_movz_is_recognized() {
        let c = classify_bytes(build_elf(true, &[movz_w8(56), SVC_INSN]));
        assert_eq!(c.backend, "proot");
        assert_eq!(c.raw_path_syscalls, vec!["openat"]);
    }

    #[test]
    fn new_path_syscalls_are_recognized() {
        for (nr, name) in [(17u16, "getcwd"), (40, "mount"), (437, "openat2")] {
            let c = classify_bytes(build_elf(true, &[movz_x8(nr), SVC_INSN]));
            assert_eq!(c.backend, "proot", "nr {nr}");
            assert_eq!(c.raw_path_syscalls, vec![name.to_string()]);
        }
    }

    #[test]
    fn svc_in_non_exec_segment_is_ignored() {
        // The executable segment has only a nop; the raw-svc bytes live in an
        // appended RW segment and must not be counted.
        let mut data = build_elf(true, &[0xD503_201F]);
        // Append an RW (flags=6) PT_LOAD whose bytes contain a raw path svc.
        let phoff = EHDR_SIZE;
        let old_n = u16::from_le_bytes([data[56], data[57]]);
        let new_ph = phoff + old_n as usize * PHDR_SIZE;
        let payload_off = PAYLOAD_OFF + 4;
        let payload_len = 8usize;
        let total = (payload_off + payload_len).max(new_ph + PHDR_SIZE);
        data.resize(total, 0);
        data[payload_off..payload_off + 4].copy_from_slice(&movz_x8(56).to_le_bytes());
        data[payload_off + 4..payload_off + 8].copy_from_slice(&SVC_INSN.to_le_bytes());
        let p = phdr(PT_LOAD, 6, payload_off as u64, payload_len as u64);
        data[new_ph..new_ph + PHDR_SIZE].copy_from_slice(&p);
        data[56..58].copy_from_slice(&(old_n + 1).to_le_bytes());
        let c = classify_bytes(data);
        assert_eq!(c.raw_svc_total, 0);
        assert_eq!(c.backend, "husk");
    }

    #[test]
    fn json_shape() {
        let c = classify_bytes(build_elf(true, &[movz_x8(56), SVC_INSN]));
        let j = render_json(&c);
        for key in [
            "\"path\":",
            "\"backend\":",
            "\"reasons\":",
            "\"static\":",
            "\"has_interp\":",
            "\"raw_svc_total\":",
            "\"raw_path_svc_count\":",
            "\"raw_path_syscalls\":",
        ] {
            assert!(j.contains(key), "missing {key} in {j}");
        }
        assert!(j.contains("\"path\":\"test.elf\""));
        assert!(j.contains("\"backend\":\"proot\""));
        assert!(j.contains("\"reasons\":[\"raw-path-svc\"]"));
        assert!(j.contains("\"raw_path_syscalls\":[\"openat\"]"));
    }

    #[test]
    fn text_shape() {
        let c = classify_bytes(build_elf(true, &[movz_x8(56), SVC_INSN]));
        assert_eq!(
            render_text(&c),
            "backend=proot reasons=raw-path-svc static=0 raw_svc_total=1 raw_path_svc=1"
        );
    }
}
