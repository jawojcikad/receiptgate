use crate::crypto::sha256_bytes;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_GNU_STACK: u32 = 0x6474_e551;

const PF_X: u32 = 1;
const PF_W: u32 = 2;

const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_DYNAMIC: u32 = 6;

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;
const DT_RPATH: u64 = 15;
const DT_RUNPATH: u64 = 29;
const DT_DEPAUDIT: u64 = 0x6fff_fefb;
const DT_AUDIT: u64 = 0x6fff_fefc;
const DT_AUXILIARY: u64 = 0x7fff_fffd;
const DT_FILTER: u64 = 0x7fff_ffff;

const MAX_PHDRS: usize = 4096;
const MAX_SHDRS: usize = 65535;
const MAX_DYN_ENTRIES: usize = 65536;
const MAX_ELF_FILE_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB safety cap

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElfCheckSpec {
    pub path: String,
    #[serde(default)]
    pub expected_arch: Option<String>,
    #[serde(default)]
    pub require_stripped: Option<bool>,
    #[serde(default)]
    pub require_static: Option<bool>,
    #[serde(default)]
    pub deny_rwx_segments: Option<bool>,
    #[serde(default)]
    pub deny_exec_stack: Option<bool>,
    #[serde(default)]
    pub max_load_memsz_bytes: Option<u64>,
    #[serde(default)]
    pub allow_needed_libs: Vec<String>,
    #[serde(default)]
    pub deny_needed_libs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfReport {
    pub path: String,
    pub sha256: String,
    pub file_bytes: u64,
    pub arch: String,
    pub elf_type: String,
    pub is_static: bool,
    pub is_stripped: bool,
    pub interpreter: Option<String>,
    pub needed_libs: Vec<String>,
    #[serde(default)]
    pub rpaths: Vec<String>,
    pub has_rwx_segment: bool,
    pub has_exec_stack: bool,
    pub load_memsz_bytes: u64,
    pub exec_bytes: u64,
    pub section_count: usize,
    pub program_header_count: usize,
}

#[derive(Clone, Copy)]
struct Endian(bool); // true = little-endian

impl Endian {
    fn u16(self, b: &[u8], off: usize) -> Option<u16> {
        let s: [u8; 2] = b.get(off..off.checked_add(2)?)?.try_into().ok()?;
        Some(if self.0 {
            u16::from_le_bytes(s)
        } else {
            u16::from_be_bytes(s)
        })
    }

    fn u32(self, b: &[u8], off: usize) -> Option<u32> {
        let s: [u8; 4] = b.get(off..off.checked_add(4)?)?.try_into().ok()?;
        Some(if self.0 {
            u32::from_le_bytes(s)
        } else {
            u32::from_be_bytes(s)
        })
    }

    fn u64(self, b: &[u8], off: usize) -> Option<u64> {
        let s: [u8; 8] = b.get(off..off.checked_add(8)?)?.try_into().ok()?;
        Some(if self.0 {
            u64::from_le_bytes(s)
        } else {
            u64::from_be_bytes(s)
        })
    }
}

struct LoadSegment {
    vaddr: u64,
    offset: u64,
    filesz: u64,
    memsz: u64,
}

pub fn inspect_elf64_file(display_path: &str, full_path: &Path) -> Result<ElfReport, String> {
    let meta = fs::metadata(full_path)
        .map_err(|e| format!("failed to stat ELF '{}': {}", display_path, e))?;
    if !meta.is_file() {
        return Err(format!("'{}' is not a regular file", display_path));
    }
    if meta.len() > MAX_ELF_FILE_BYTES {
        return Err(format!(
            "ELF '{}' exceeds safety size cap ({} > {} bytes)",
            display_path,
            meta.len(),
            MAX_ELF_FILE_BYTES
        ));
    }
    let data = fs::read(full_path)
        .map_err(|e| format!("failed to read ELF '{}': {}", display_path, e))?;
    inspect_elf64_bytes(display_path, &data)
}

pub fn inspect_elf64_bytes(display_path: &str, data: &[u8]) -> Result<ElfReport, String> {
    if data.len() < 64 {
        return Err(format!(
            "'{}' is too small to be an ELF64 binary",
            display_path
        ));
    }
    if &data[0..4] != b"\x7fELF" {
        return Err(format!("'{}' missing ELF magic header", display_path));
    }
    if data[4] != 2 {
        return Err(format!(
            "'{}' is not ELF64 (EI_CLASS={})",
            display_path, data[4]
        ));
    }
    let end = match data[5] {
        1 => Endian(true),
        2 => Endian(false),
        other => return Err(format!("invalid ELF endianness EI_DATA={}", other)),
    };

    let e_type = end.u16(data, 16).ok_or("truncated e_type")?;
    let e_machine = end.u16(data, 18).ok_or("truncated e_machine")?;
    let e_phoff = end.u64(data, 32).ok_or("truncated e_phoff")?;
    let e_shoff = end.u64(data, 40).ok_or("truncated e_shoff")?;
    let e_phentsize = end.u16(data, 54).ok_or("truncated e_phentsize")? as usize;
    let raw_phnum = end.u16(data, 56).ok_or("truncated e_phnum")? as usize;
    let e_shentsize = end.u16(data, 58).ok_or("truncated e_shentsize")? as usize;
    let raw_shnum = end.u16(data, 60).ok_or("truncated e_shnum")? as usize;
    let raw_shstrndx = end.u16(data, 62).ok_or("truncated e_shstrndx")? as usize;

    // Resolve ELF64 extended numbering (PN_XNUM for e_phnum, Shdr[0] for e_shnum & SHN_XINDEX)
    let mut e_phnum = raw_phnum;
    let mut e_shnum = raw_shnum;
    let mut e_shstrndx = raw_shstrndx;

    if e_shoff > 0 {
        if e_shentsize < 64 {
            return Err(format!("invalid ELF64 shentsize {}", e_shentsize));
        }
        let shoff = usize::try_from(e_shoff).map_err(|_| "e_shoff overflow")?;
        if e_shnum == 0 || e_phnum == 0xffff || e_shstrndx == 0xffff {
            let end0 = shoff.checked_add(e_shentsize).ok_or("shdr0 overflow")?;
            if end0 > data.len() {
                return Err("malformed ELF: truncated Shdr[0] for extended numbering".to_string());
            }
            if e_shnum == 0 {
                let real_num = end.u64(data, shoff + 32).ok_or("truncated shdr0 sh_size")?;
                e_shnum = usize::try_from(real_num).map_err(|_| "extended e_shnum overflow")?;
            }
            if e_shstrndx == 0xffff {
                e_shstrndx =
                    end.u32(data, shoff + 40).ok_or("truncated shdr0 sh_link")? as usize;
            }
            if e_phnum == 0xffff {
                e_phnum =
                    end.u32(data, shoff + 44).ok_or("truncated shdr0 sh_info")? as usize;
            }
        }
    }

    if e_phnum > MAX_PHDRS {
        return Err(format!("excessive program header count {}", e_phnum));
    }
    if e_shnum > MAX_SHDRS {
        return Err(format!("excessive section header count {}", e_shnum));
    }

    let arch = match e_machine {
        62 => "x86_64".to_string(),
        183 => "aarch64".to_string(),
        243 => "riscv64".to_string(),
        3 => "x86".to_string(),
        40 => "arm".to_string(),
        other => format!("unknown({})", other),
    };
    let elf_type = match e_type {
        1 => "REL".to_string(),
        2 => "EXEC".to_string(),
        3 => "DYN".to_string(),
        4 => "CORE".to_string(),
        other => format!("unknown({})", other),
    };

    // Parse program headers (fail closed on malformed / overlapping segments)
    let mut load_segments: Vec<LoadSegment> = Vec::new();
    let mut interpreter: Option<String> = None;
    let mut pt_dynamic: Option<(usize, u64, usize, u64)> = None; // (p_offset, p_vaddr, p_filesz, p_memsz)
    let mut has_rwx_segment = false;
    let mut saw_gnu_stack = false;
    let mut has_exec_stack = false;
    let mut load_memsz_bytes: u64 = 0;
    let mut exec_bytes: u64 = 0;

    if e_phnum > 0 {
        if e_phentsize < 56 {
            return Err(format!("invalid ELF64 phentsize {}", e_phentsize));
        }
        let phoff = usize::try_from(e_phoff).map_err(|_| "e_phoff overflow")?;
        for i in 0..e_phnum {
            let off = phoff
                .checked_add(i.checked_mul(e_phentsize).ok_or("phdr offset overflow")?)
                .ok_or("phdr offset overflow")?;
            let end_off = off.checked_add(e_phentsize).ok_or("phdr end overflow")?;
            if end_off > data.len() {
                return Err("truncated program header table".to_string());
            }
            let p_type = end.u32(data, off).ok_or("truncated phdr p_type")?;
            let p_flags = end.u32(data, off + 4).ok_or("truncated phdr p_flags")?;
            let p_offset = end.u64(data, off + 8).ok_or("truncated phdr p_offset")?;
            let p_vaddr = end.u64(data, off + 16).ok_or("truncated phdr p_vaddr")?;
            let p_filesz = end.u64(data, off + 32).ok_or("truncated phdr p_filesz")?;
            let p_memsz = end.u64(data, off + 40).ok_or("truncated phdr p_memsz")?;

            match p_type {
                PT_LOAD => {
                    if p_filesz > p_memsz {
                        return Err(format!(
                            "malformed ELF: PT_LOAD p_filesz ({}) > p_memsz ({})",
                            p_filesz, p_memsz
                        ));
                    }
                    let v_end = p_vaddr
                        .checked_add(p_memsz)
                        .ok_or("malformed ELF: PT_LOAD vaddr+memsz overflow")?;
                    // Reject overlapping PT_LOAD virtual address ranges (prevents parser differentials!)
                    for prev in &load_segments {
                        let prev_end = prev.vaddr + prev.memsz;
                        if p_vaddr < prev_end && prev.vaddr < v_end {
                            return Err(format!(
                                "malformed ELF: overlapping PT_LOAD segments (0x{:x}..0x{:x} vs 0x{:x}..0x{:x})",
                                prev.vaddr, prev_end, p_vaddr, v_end
                            ));
                        }
                    }
                    if (p_flags & PF_W) != 0 && (p_flags & PF_X) != 0 {
                        has_rwx_segment = true;
                    }
                    load_memsz_bytes = load_memsz_bytes.saturating_add(p_memsz);
                    if (p_flags & PF_X) != 0 {
                        exec_bytes = exec_bytes.saturating_add(p_filesz);
                    }
                    load_segments.push(LoadSegment {
                        vaddr: p_vaddr,
                        offset: p_offset,
                        filesz: p_filesz,
                        memsz: p_memsz,
                    });
                }
                PT_INTERP => {
                    if interpreter.is_some() {
                        return Err("malformed ELF: duplicate PT_INTERP program header".into());
                    }
                    let o = usize::try_from(p_offset).map_err(|_| "PT_INTERP offset overflow")?;
                    let sz = usize::try_from(p_filesz).map_err(|_| "PT_INTERP size overflow")?;
                    let end_i = o.checked_add(sz).ok_or("PT_INTERP range overflow")?;
                    let slice = data
                        .get(o..end_i)
                        .ok_or("malformed ELF: PT_INTERP points outside file")?;
                    let s = read_cstr_checked(slice, 0)?;
                    if s.is_empty() {
                        return Err("malformed ELF: PT_INTERP contains empty interpreter".into());
                    }
                    interpreter = Some(s);
                }
                PT_DYNAMIC => {
                    if pt_dynamic.is_some() {
                        return Err("malformed ELF: duplicate PT_DYNAMIC program header".into());
                    }
                    let o = usize::try_from(p_offset).map_err(|_| "PT_DYNAMIC offset overflow")?;
                    let sz = usize::try_from(p_filesz).map_err(|_| "PT_DYNAMIC size overflow")?;
                    let end_i = o.checked_add(sz).ok_or("PT_DYNAMIC range overflow")?;
                    if end_i > data.len() {
                        return Err("malformed ELF: PT_DYNAMIC points outside file".into());
                    }
                    pt_dynamic = Some((o, p_vaddr, sz, p_memsz));
                }
                PT_GNU_STACK => {
                    saw_gnu_stack = true;
                    if (p_flags & PF_X) != 0 {
                        has_exec_stack = true;
                    }
                }
                _ => {}
            }
        }
    }
    if !saw_gnu_stack && (e_machine == 62 || e_machine == 3) && e_type != 1 {
        has_exec_stack = true;
    }

    // Parse section headers (for stripped check & SHT_DYNAMIC fallback only; PT_DYNAMIC is authoritative)
    let mut has_symtab = false;
    let mut has_debug_section = false;
    let mut sec_dynamic: Option<(usize, usize, usize)> = None;
    let mut sections: Vec<(u32, u32, u64, u64, u32)> = Vec::new();

    if e_shoff > 0 && e_shnum > 0 {
        let shoff = usize::try_from(e_shoff).map_err(|_| "e_shoff overflow")?;
        for i in 0..e_shnum {
            let off = shoff
                .checked_add(i.checked_mul(e_shentsize).ok_or("shdr offset overflow")?)
                .ok_or("shdr offset overflow")?;
            let end_off = off.checked_add(e_shentsize).ok_or("shdr end overflow")?;
            if end_off > data.len() {
                return Err("truncated section header table".to_string());
            }
            let sh_name = end.u32(data, off).ok_or("truncated shdr sh_name")?;
            let sh_type = end.u32(data, off + 4).ok_or("truncated shdr sh_type")?;
            let sh_offset = end.u64(data, off + 24).ok_or("truncated shdr sh_offset")?;
            let sh_size = end.u64(data, off + 32).ok_or("truncated shdr sh_size")?;
            let sh_link = end.u32(data, off + 40).ok_or("truncated shdr sh_link")?;
            if sh_type == SHT_SYMTAB {
                has_symtab = true;
            }
            if sh_type == SHT_DYNAMIC
                && let (Ok(o), Ok(sz)) = (usize::try_from(sh_offset), usize::try_from(sh_size))
            {
                sec_dynamic = Some((o, sz, sh_link as usize));
            }
            sections.push((sh_name, sh_type, sh_offset, sh_size, sh_link));
        }

        // Fail closed on corrupted/missing e_shstrndx when real sections exist (prevents hiding .debug*)
        if e_shnum > 1 {
            let Some(&(_, SHT_STRTAB, shstr_off, shstr_sz, _)) = sections.get(e_shstrndx) else {
                return Err(format!(
                    "malformed ELF: invalid e_shstrndx {} (cannot verify stripped/.debug sections)",
                    e_shstrndx
                ));
            };
            let o = usize::try_from(shstr_off).map_err(|_| "shstrtab offset overflow")?;
            let sz = usize::try_from(shstr_sz).map_err(|_| "shstrtab size overflow")?;
            let shstrtab = o
                .checked_add(sz)
                .and_then(|e| data.get(o..e))
                .ok_or("malformed ELF: shstrtab out of bounds")?;
            for &(sh_name, _, _, _, _) in &sections {
                let name = read_cstr_checked(shstrtab, sh_name as usize)?;
                if name.starts_with(".debug") || name.starts_with(".zdebug") {
                    has_debug_section = true;
                }
            }
        }
    }

    // Authoritatively parse PT_DYNAMIC via PT_LOAD p_vaddr mapping (matching glibc ld.so!)
    // AND fail closed if PT_DYNAMIC.p_offset disagrees with its PT_LOAD-mapped offset.
    let (needed_libs, rpaths) = if let Some((dyn_off, dyn_vaddr, dyn_sz, dyn_memsz)) = pt_dynamic {
        if load_segments.is_empty() {
            return Err("malformed ELF: PT_DYNAMIC present without PT_LOAD segments".into());
        }
        let Some((mapped_off, mapped_avail)) = vaddr_to_file_offset(dyn_vaddr, &load_segments)
        else {
            return Err(format!(
                "malformed ELF: PT_DYNAMIC p_vaddr (0x{:x}) not covered by any PT_LOAD segment",
                dyn_vaddr
            ));
        };
        if mapped_off != dyn_off {
            return Err(format!(
                "malformed ELF: PT_DYNAMIC p_offset (0x{:x}) disagrees with PT_LOAD vaddr mapping (0x{:x})",
                dyn_off, mapped_off
            ));
        }
        let eff_sz = usize::try_from(dyn_memsz)
            .unwrap_or(dyn_sz)
            .max(dyn_sz)
            .min(mapped_avail);
        parse_dynamic_libs(data, end, mapped_off, eff_sz, None, &load_segments)?
    } else if let Some((dyn_off, dyn_sz, link_idx)) = sec_dynamic
        && let Some(&(_, SHT_STRTAB, str_off, str_sz, _)) = sections.get(link_idx)
        && let (Ok(so), Ok(ssz)) = (usize::try_from(str_off), usize::try_from(str_sz))
        && let Some(dynstr) = so.checked_add(ssz).and_then(|e| data.get(so..e))
    {
        parse_dynamic_libs(data, end, dyn_off, dyn_sz, Some(dynstr), &load_segments)?
    } else {
        (Vec::new(), Vec::new())
    };

    let is_static = interpreter.is_none() && needed_libs.is_empty();
    let is_stripped = !has_symtab && !has_debug_section;

    Ok(ElfReport {
        path: display_path.to_string(),
        sha256: sha256_bytes(data),
        file_bytes: data.len() as u64,
        arch,
        elf_type,
        is_static,
        is_stripped,
        interpreter,
        needed_libs,
        rpaths,
        has_rwx_segment,
        has_exec_stack,
        load_memsz_bytes,
        exec_bytes,
        section_count: e_shnum,
        program_header_count: e_phnum,
    })
}

fn parse_dynamic_libs(
    data: &[u8],
    end: Endian,
    dyn_off: usize,
    dyn_sz: usize,
    provided_dynstr: Option<&[u8]>,
    loads: &[LoadSegment],
) -> Result<(Vec<String>, Vec<String>), String> {
    let total_slots = dyn_sz / 16;
    let count = total_slots.min(MAX_DYN_ENTRIES);
    let mut single_lib_offsets: Vec<u64> = Vec::new();
    let mut colon_lib_offsets: Vec<u64> = Vec::new(); // DT_AUDIT / DT_DEPAUDIT are colon-separated lists
    let mut rpath_offsets: Vec<u64> = Vec::new();
    let mut dt_strtab_vaddr: Option<u64> = None;
    let mut dt_strsz: Option<u64> = None;
    let mut saw_dt_null = false;

    for i in 0..count {
        let off = dyn_off
            .checked_add(i * 16)
            .ok_or("dynamic table offset overflow")?;
        let (Some(tag), Some(val)) = (end.u64(data, off), end.u64(data, off + 8)) else {
            return Err("truncated ELF dynamic table".to_string());
        };
        if tag == DT_NULL {
            saw_dt_null = true;
            break;
        }
        match tag {
            DT_NEEDED | DT_AUXILIARY | DT_FILTER => single_lib_offsets.push(val),
            DT_AUDIT | DT_DEPAUDIT => colon_lib_offsets.push(val),
            DT_RPATH | DT_RUNPATH => rpath_offsets.push(val),
            DT_STRTAB => dt_strtab_vaddr = Some(val),
            DT_STRSZ => dt_strsz = Some(val),
            _ => {}
        }
    }

    // Fail closed if dynamic table exceeds MAX_DYN_ENTRIES without DT_NULL (prevents truncation bypass!)
    if total_slots > MAX_DYN_ENTRIES && !saw_dt_null {
        return Err(format!(
            "malformed ELF: dynamic table exceeded {} entries without DT_NULL",
            MAX_DYN_ENTRIES
        ));
    }

    if single_lib_offsets.is_empty() && colon_lib_offsets.is_empty() && rpath_offsets.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    // Match glibc ld.so behavior: map DT_STRTAB across the enclosing PT_LOAD segment without
    // letting a forged/tiny DT_STRSZ truncate dynamic library names, AND fail closed if DT_STRSZ
    // claims a smaller size than any referenced string.
    let dynstr: Option<&[u8]> = if let Some(s) = provided_dynstr {
        Some(s)
    } else if let Some(vaddr) = dt_strtab_vaddr {
        vaddr_to_file_slice(vaddr, None, loads, data)
    } else {
        None
    };

    let Some(strtab) = dynstr else {
        let mut unres: Vec<String> = single_lib_offsets
            .iter()
            .chain(colon_lib_offsets.iter())
            .map(|o| format!("<unresolvable-dt-needed:{}>", o))
            .collect();
        if unres.is_empty() {
            unres.push("<unresolvable-dt-strtab>".to_string());
        }
        return Ok((unres, Vec::new()));
    };

    let check_strsz = |idx: usize, len: usize| -> Result<(), String> {
        if let Some(sz) = dt_strsz {
            let end_pos = (idx as u64).saturating_add(len as u64);
            if end_pos >= sz {
                return Err(format!(
                    "malformed ELF: DT_STRSZ ({}) truncates dynamic string at offset {} (len {})",
                    sz, idx, len
                ));
            }
        }
        Ok(())
    };

    let mut libs = Vec::new();
    for noff in single_lib_offsets {
        if let Ok(idx) = usize::try_from(noff) {
            let name = read_cstr_checked(strtab, idx)?;
            check_strsz(idx, name.len())?;
            if !name.is_empty() {
                libs.push(name);
            } else {
                libs.push(format!("<empty-dt-needed:{}>", noff));
            }
        }
    }
    for noff in colon_lib_offsets {
        if let Ok(idx) = usize::try_from(noff) {
            let raw = read_cstr_checked(strtab, idx)?;
            check_strsz(idx, raw.len())?;
            if raw.is_empty() {
                libs.push(format!("<empty-dt-audit:{}>", noff));
            } else {
                for item in raw.split(':').filter(|s| !s.is_empty()) {
                    libs.push(item.to_string());
                }
            }
        }
    }
    let mut rpaths = Vec::new();
    for roff in rpath_offsets {
        if let Ok(idx) = usize::try_from(roff) {
            let raw = read_cstr_checked(strtab, idx)?;
            check_strsz(idx, raw.len())?;
            if !raw.is_empty() {
                rpaths.push(raw);
            }
        }
    }
    Ok((libs, rpaths))
}

fn vaddr_to_file_offset(vaddr: u64, loads: &[LoadSegment]) -> Option<(usize, usize)> {
    for seg in loads {
        let Some(seg_end) = seg.vaddr.checked_add(seg.filesz) else {
            continue;
        };
        if vaddr >= seg.vaddr && vaddr < seg_end {
            let delta = vaddr - seg.vaddr;
            let file_off = seg.offset.checked_add(delta)?;
            let avail = seg.filesz - delta;
            let o = usize::try_from(file_off).ok()?;
            let a = usize::try_from(avail).ok()?;
            return Some((o, a));
        }
    }
    None
}

fn vaddr_to_file_slice<'a>(
    vaddr: u64,
    opt_len: Option<u64>,
    loads: &[LoadSegment],
    data: &'a [u8],
) -> Option<&'a [u8]> {
    let (o, avail) = vaddr_to_file_offset(vaddr, loads)?;
    let len = opt_len
        .and_then(|l| usize::try_from(l).ok())
        .unwrap_or(avail)
        .min(avail)
        .min(16 * 1024 * 1024);
    o.checked_add(len).and_then(|e| data.get(o..e))
}

/// Reads a NUL-terminated ELF string up to `PATH_MAX` (4096 bytes), failing closed instead of
/// silently truncating oversized or unterminated strings (prevents `deny_needed_libs` bypass!).
fn read_cstr_checked(buf: &[u8], offset: usize) -> Result<String, String> {
    const MAX_ELF_STR: usize = 4096;
    let Some(slice) = buf.get(offset..) else {
        return Ok(String::new());
    };
    let limit = slice.len().min(MAX_ELF_STR);
    let Some(pos) = slice[..limit].iter().position(|&b| b == 0) else {
        return Err(format!(
            "malformed ELF: string at offset {} lacks NUL terminator within {} bytes",
            offset, MAX_ELF_STR
        ));
    };
    Ok(String::from_utf8_lossy(&slice[..pos]).into_owned())
}
