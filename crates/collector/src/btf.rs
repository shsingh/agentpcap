// BTF walker for the in-probe fd-resolution lane (issue #76).
// The collector parses the live `/sys/kernel/btf/vmlinux` blob once,
// walks the type section with per-kind strides, and extracts the
// field offsets the probe needs to read a writer's fd table in-kernel:
// task_struct.files -> files_struct.fdt -> fdtable.max_fds (the
// bound the walk rides, never past the) + fdtable.fd -> file.f_inode
// (the inode rides i_ino, the super-block face rides i_sb -> s_magic).
//
// Kernel-verified strides (the build VM carries kernel 7.2.12; the
// issue #76 receipts name the two faces the classic table misses):
// every `btf_type` = name_off + info + (size|type) = 12 bytes, then a
// per-kind payload: INT 4; ARRAY 12 (`btf_array` = type, index_type,
// nelems); STRUCT/UNION/DATASEC/ENUM64 12 per vlen member; ENUM/
// FUNC_PROTO 8 per vlen; VAR/DECL_TAG 4; TYPE_TAG 0 (this kernel
// emits no component_idx); everything else 0.
//
// Fail-closed faces: a truncated header, a bad magic, an out-of-file
// section, an unknown kind kind, and a non-zero `name_off` that does
// not start a string all abort the walk. The name-alignment guard is
// the falsification face for member-as-type walks: member rows carry
// name_offs that land mid-string, so the first misaligned face names
// the stride bug before it poisons the receipt.

use std::collections::HashSet;

/// The seven offsets the probe reads, in byte units.
#[derive(Debug, Clone, PartialEq)]
pub struct BtfOffsets {
    /// task_struct.files (byte offset; deref = files_struct)
    pub files: u32,
    /// files_struct.fdt (deref = fdtable)
    pub fdt: u32,
    /// fdtable.max_fds (the array bound; the probe rejects fd >= max_fds)
    pub max_fds: u32,
    /// fdtable.fd (`struct file *`)
    pub fd: u32,
    /// file.f_inode (deref = inode)
    pub f_inode: u32,
    /// inode.i_ino (the pipe's channel inode)
    pub i_ino: u32,
    /// inode.i_sb (deref = super_block)
    pub i_sb: u32,
    /// super_block.s_magic (the fs face the probe compares)
    pub s_magic: u32,
}

/// The verified deref names for the #76 receipt face.
pub struct BtfDerefNames {
    pub files: &'static str,
    pub fdt: &'static str,
    pub f_inode: &'static str,
    pub i_sb: &'static str,
}

pub const BTF_EXPECTED_DEREF: BtfDerefNames = BtfDerefNames {
    files: "files_struct",
    fdt: "fdtable",
    f_inode: "inode",
    i_sb: "super_block",
};

#[derive(Debug, Clone, Copy)]
struct TypeBody {
    id: u32,
    off: usize,
    kind: u32,
    vlen: u16,
    name_off: u32,
    wrap: u32,
}

const BTF_MAGIC: u16 = 0xeb9f;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;

fn kind_of(info: u32) -> u32 {
    (info >> 24) & 0x1f
}

fn vlen_of(info: u32) -> u16 {
    (info & 0xffff) as u16
}

fn flag_of(info: u32) -> u32 {
    (info >> 29) & 1
}

/// Per-kind extra payload after the 12-byte base.
fn extra_of(kind: u32, vlen: u16) -> usize {
    match kind {
        1 => 4,
        3 => 12,
        14 | 17 => 4,
        18 => 0,
        4 | 5 | 15 | 19 => vlen as usize * 12,
        6 | 13 => vlen as usize * 8,
        _ => 0,
    }
}

fn kind_name(kind: u32) -> &'static str {
    match kind {
        0 => "VOID",
        1 => "INT",
        2 => "PTR",
        3 => "ARRAY",
        4 => "STRUCT",
        5 => "UNION",
        6 => "ENUM",
        7 => "FWD",
        8 => "TYPEDEF",
        9 => "VOLATILE",
        10 => "CONST",
        11 => "RESTRICT",
        12 => "FUNC",
        13 => "FUNC_PROTO",
        14 => "VAR",
        15 => "DATASEC",
        16 => "FLOAT",
        17 => "DECL_TAG",
        18 => "TYPE_TAG",
        19 => "ENUM64",
        _ => "UNKNOWN",
    }
}

fn read_u32(blob: &[u8], at: usize) -> Result<u32, String> {
    let end = at.checked_add(4).ok_or("offset overflows the blob")?;
    if end > blob.len() {
        return Err(format!("read of 4 bytes at {} leaves the blob", at));
    }
    let b = [blob[at], blob[at + 1], blob[at + 2], blob[at + 3]];
    Ok(u32::from_le_bytes(b))
}

/// Parse the header and answer (types_base, types_len, strings_base,
/// strings_len). Offsets ride relative to the header end.
fn header(blob: &[u8]) -> Result<(usize, usize, usize, usize), String> {
    if blob.len() < 24 {
        return Err(format!(
            "the blob carries {} bytes; the header needs 24",
            blob.len()
        ));
    }
    let magic = u16::from_le_bytes([blob[0], blob[1]]);
    if magic != BTF_MAGIC {
        return Err(format!("magic reads {:#06x}; the face names {:#06x}", magic, BTF_MAGIC));
    }
    let hdr_len = read_u32(blob, 4)? as usize;
    if hdr_len < 24 {
        return Err(format!("hdr_len reads {}", hdr_len));
    }
    if blob.len() < hdr_len {
        return Err("hdr_len leaves the blob".to_string());
    }
    let type_off = read_u32(blob, 8)? as usize;
    let type_len = read_u32(blob, 12)? as usize;
    let str_off = read_u32(blob, 16)? as usize;
    let str_len = read_u32(blob, 20)? as usize;
    let types_base = hdr_len + type_off;
    let types_end = types_base.checked_add(type_len);
    let strings_base = hdr_len + str_off;
    let strings_end = strings_base.checked_add(str_len);
    if let Some(e) = types_end {
        if e > blob.len() {
            return Err("type_len leaves the blob".to_string());
        }
    }
    if let Some(e) = strings_end {
        if e > blob.len() {
            return Err("str_len leaves the blob".to_string());
        }
    }
    match (types_end, strings_end) {
        (Some(a), Some(b)) => Ok((types_base, a, strings_base, b)),
        _ => Err("section end overflows".to_string()),
    }
}

/// The set of offsets inside the strings block that start a string.
pub fn string_starts(blob: &[u8], base: usize, len: usize) -> HashSet<u32> {
    let mut out = HashSet::with_capacity(8192);
    out.insert(0u32);
    let mut p = 0usize;
    while p < len {
        if blob[base + p] == 0 {
            p += 1;
            continue;
        }
        out.insert(p as u32);
        p += blob[base + p..base + len]
            .iter()
            .position(|b| *b == 0)
            .map(|x| x + 1)
            .unwrap_or(len - p);
    }
    out
}

/// Read the kernel's BTF face from `path`. A read error aborts.
pub fn read_blob(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("the blob at {} does not read: {}", path, e))
}

/// Walk the type section of `blob` and answer the #76 offsets.
pub fn walk(blob: &[u8]) -> Result<BtfOffsets, String> {
    let (types_base, types_end, strings_base, strings_end) = header(blob)?;
    let types_len = types_end - types_base;
    let strings_len = strings_end - strings_base;
    let starts = string_starts(blob, strings_base, strings_len);
    let types = blob.get(types_base..types_base + types_len).ok_or("type face")?;

    let mut bodies: Vec<TypeBody> = Vec::new();
    // type id 0 = the void face; the walk starts at id 1.
    bodies.push(TypeBody { id: 0, off: 0, kind: 0, vlen: 0, name_off: 0, wrap: 0 });
    let mut off = 0usize;
    while off + 12 <= types.len() {
        let name_off = read_u32(types, off)?;
        let info = read_u32(types, off + 4)?;
        let wrap = read_u32(types, off + 8)?;
        let kind = kind_of(info);
        let vlen = vlen_of(info);
        if kind_of(info) > 19 || flag_of(info) > 1 {
            return Err(format!(
                "the walk breaks at id {} ({} bytes in): kind {} rides an unknown face",
                bodies.len(),
                off,
                kind
            ));
        }
        if name_off != 0 && !starts.contains(&name_off) {
            return Err(format!(
                "the walk breaks at id {}: name_off {} does not start a string",
                bodies.len(),
                name_off
            ));
        }
        bodies.push(TypeBody {
            id: bodies.len() as u32,
            off: off + types_base,
            kind,
            vlen,
            name_off,
            wrap,
        });
        off += 12 + extra_of(kind, vlen);
    }
    if off != types.len() {
        return Err(format!(
            "the walk ends at {} bytes; the type face carries {}",
            off,
            types_len
        ));
    }

    let named = |id: u32| -> Option<String> {
        let b = bodies.get(id as usize)?;
        if b.name_off == 0 {
            return None;
        }
        let at = strings_base + b.name_off as usize;
        let end = blob[at..]
            .iter()
            .position(|c| *c == 0)
            .map(|x| at + x)
            .unwrap_or(at);
        Some(String::from_utf8_lossy(&blob[at..end]).to_string())
    };
    let mut named_map: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    for b in &bodies {
        if (b.kind == KIND_STRUCT || b.kind == KIND_UNION) && b.name_off != 0 {
            let nm = named(b.id).unwrap_or_default();
            if !nm.is_empty() && !named_map.contains_key(nm.as_str()) {
                named_map.insert(nm, b.id);
            }
        }
    }
    let want = |n: &str| -> Result<u32, String> {
        named_map
            .get(n)
            .copied()
            .ok_or_else(|| format!("{} does not ride this BTF", n))
    };

    let face = |id: u32| -> Result<TypeBody, String> {
        bodies
            .get(id as usize)
            .copied()
            .ok_or_else(|| format!("type id {} leaves the walk", id))
    };
    // Follow pointer/qualifier wrappers to the struct or union face.
    let deref = |start: u32| -> Result<(u32, TypeBody), String> {
        let mut id = start;
        for _ in 0..10 {
            let b = face(id)?;
            match b.kind {
                2 | 8 | 9 | 10 | 11 | 17 | 18 => id = b.wrap,
                4 | 5 => return Ok((id, b)),
                _ => return Err(format!("type id {} answers {}, not a struct", id, kind_name(b.kind))),
            }
        }
        Err("the wrapper chain rides deeper than 10 hops".to_string())
    };
    let members = |sb: &TypeBody| -> Result<std::collections::HashMap<String, (u32, u32)>, String> {
        let mut out = std::collections::HashMap::new();
        for m in 0..sb.vlen {
            let at = sb.off + 12 + m as usize * 12;
            let mn = read_u32(blob, at)?;
            let mt = read_u32(blob, at + 4)?;
            let mo = read_u32(blob, at + 8)?;
            // member names face the same fail-closed guard: a corrupt
            // row's name_off must start a string or the walk aborts
            if mn != 0 && !starts.contains(&mn) {
                return Err(format!(
                    "member row {} rides name_off {} mid-string",
                    m, mn
                ));
            }
            let nm = if mn == 0 {
                String::new()
            } else {
                let at = strings_base + mn as usize;
                let end = blob[at..]
                    .iter()
                    .position(|c| *c == 0)
                    .map(|x| at + x)
                    .unwrap_or(at);
                String::from_utf8_lossy(&blob[at..end]).to_string()
            };
            out.insert(nm, (mt, mo >> 3));
        }
        Ok(out)
    };

    let read_offset = |src: &str, member: &str| -> Result<(u32, u32), String> {
        let id = want(src)?;
        let sb = face(id)?;
        let ms = members(&sb)?;
        match ms.get(member) {
            Some((mt, off)) => Ok((*mt, *off)),
            None => Err(format!("{} rides no {} member", src, member)),
        }
    };

    let (files_mt, files_off) = read_offset("task_struct", "files")?;
    let (_, files_struct) = deref(files_mt)?;
    let files_name = named(files_struct.id)
        .unwrap_or_else(|| "?".to_string());
    if files_name != BTF_EXPECTED_DEREF.files {
        return Err(format!(
            "task_struct.files derefs {}, not {}",
            files_name, BTF_EXPECTED_DEREF.files
        ));
    }

    let (fdt_mt, fdt_off) = members(&files_struct)
        .map_err(|e| e.to_string())?
        .remove("fdt")
        .ok_or("files_struct rides no fdt member")?;
    let (_, fdt_body) = deref(fdt_mt)?;
    let fdt_name = named(fdt_body.id).unwrap_or_else(|| "?".to_string());
    if fdt_name != BTF_EXPECTED_DEREF.fdt {
        return Err(format!(
            "files_struct.fdt derefs {}, not {}",
            fdt_name, BTF_EXPECTED_DEREF.fdt
        ));
    }
    let fdt_members = members(&fdt_body)?;
    let fd_off = fdt_members
        .get("fd")
        .copied()
        .map(|(_, o)| o)
        .ok_or("fdtable rides no fd member")?;
    let max_fds = fdt_members
        .get("max_fds")
        .copied()
        .map(|(_, o)| o)
        .ok_or("fdtable rides no max_fds member")?;

    let (f_inode_mt, f_inode_off) = read_offset("file", "f_inode")?;
    let (_, inode_body) = deref(f_inode_mt)?;
    let inode_name = named(inode_body.id).unwrap_or_else(|| "?".to_string());
    if inode_name != BTF_EXPECTED_DEREF.f_inode {
        return Err(format!(
            "file.f_inode derefs {}, not {}",
            inode_name, BTF_EXPECTED_DEREF.f_inode
        ));
    }
    let inode_members = members(&inode_body)?;
    let i_ino = inode_members
        .get("i_ino")
        .copied()
        .map(|(_, o)| o)
        .ok_or("inode rides no i_ino member")?;
    let (i_sb_mt, i_sb) = inode_members
        .get("i_sb")
        .copied()
        .ok_or("inode rides no i_sb member")?;
    let (_, super_body) = deref(i_sb_mt)?;
    let super_name = named(super_body.id).unwrap_or_else(|| "?".to_string());
    if super_name != BTF_EXPECTED_DEREF.i_sb {
        return Err(format!(
            "inode.i_sb derefs {}, not {}",
            super_name, BTF_EXPECTED_DEREF.i_sb
        ));
    }
    let s_magic = members(&super_body)?
        .get("s_magic")
        .copied()
        .map(|(_, o)| o)
        .ok_or("super_block rides no s_magic member")?;

    Ok(BtfOffsets {
        max_fds,
        files: files_off,
        fdt: fdt_off,
        fd: fd_off,
        f_inode: f_inode_off,
        i_ino,
        i_sb,
        s_magic,
    })
}
