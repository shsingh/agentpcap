//! Collector crate: the C003 pipe collector's userspace half.
//!
//! The eBPF probe (`syscalls:sys_enter_write` plus `sys_enter_writev`)
//! pushes one [`PipeSample`] per system write into the `pipe-events`
//! queue. This crate holds the userspace half of
//! [Spec §5 — Collectors and transport coverage](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#5-collectors-and-transport-coverage):
//! the wire format and the verdict decision for one sample, and
//! [Spec §6 — Classification](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#6-classification).

pub mod btf;

// The live parent read (ADR-0012, issue #55, the review round): the
// stamped rows' cross-check reads the /proc PPid UNCACHED — the TTL
// cache rides the fallback lane; a wire-stamped row's kernel-verified
// tag needs its own proof against the LIVE face, and a cached answer
// keyed by a recycled pid can never serve as that proof.

/// The live `/proc/<pid>/status` PPid read; 0 where /proc does not answer.
pub fn resolve_parent_live(pid: u32) -> u32 {
    let status =
        std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            if let Ok(v) = rest.trim().parse::<u32>() {
                return v;
            }
            return 0;
        }
    }
    0
}


/// The record verdict for one captured pipe sample, per spec section 6.
///
/// The build carries the three first-verdict forms only. The `a2a` verdict
/// waits for the A2A collector slice and does not appear here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    /// The sample carries MCP JSON-RPC framing: verdict `mcp`.
    Mcp,
    /// The sample looks agent-shaped but carries no MCP framing:
    /// verdict `agent-unidentified` (spec section 6).
    AgentUnidentified,
    /// The sample carries no agent shape: verdict `other`.
    Other,
}

/// The wire format of one queued pipe write sample.
///
/// Layout-locked at compile time on both sides: the probe push side and
/// this crate. A change here is a wire-format change and lands with
/// cells, never silently.
#[derive(Debug, Clone, Copy)]
#[repr(C, align(8))]
pub struct PipeSample {
    /// The writing thread's process id.
    pub pid: u32,
    /// Reserved for the lineage ask (P003): the writer's parent pid.
    pub ppid: u32,
    /// Payload bytes carried in `first_bytes`.
    pub len: u32,
    /// The writer's file descriptor (the write syscall's first argument).
    pub fd: u32,
    /// The writer's comm at the syscall (ADR-0009, issue #95): the
    /// kernel-side face, never a /proc read at the pop.
    pub comm: [u8; 16],
    /// The first payload bytes of the write buffer.
    pub first_bytes: [u8; 256],
    /// The in-probe fd face (issue #76, ADR-0011): the fd's pipefs
    /// inode, read in-probe through the BTF offsets the tap publishes.
    /// Zero when the fd names no pipefs inode or the walk faces face zero.
    pub chan_inode: u64,
    /// The fd's super-block s_magic (pipefs rides 0x50495045; ADR-0011).
    pub fs_magic: u32,
    /// The syscall's own size face (the #156 round): the length the
    /// syscall returned or requested, uncapped — the captured bytes in
    /// `len` are a bounded prefix of it. The QUIC relabel checks its
    /// header bounds against this face, never the capture. Rides the
    /// old alignment pad's slot: the wire const-locks 304 on both sides.
    pub orig_len: u32,
}


// SAFETY: the struct is POD (fixed size, no padding-sensitive fields in
// use) and the wire layout is const-locked; aya reads it by value.
unsafe impl aya::Pod for PipeSample {}

pub const PAYLOAD_BYTES_CAP: usize = 256;

/// The parent-pid cache: a pid resolved recently, cached with the time
/// of the resolution. The caller drops stale entries.
pub type ParentCache = std::collections::HashMap<u32, (u32, std::time::Instant)>;

/// The comm-face cache: a writer's /proc/<pid>/comm read rides once per
/// pid (the per-sample faces read it again on every sample otherwise,
/// issue #88). The value carries an `Option<String>`: a `None` entry
/// caches a failed read (the writer exited) so the retry never burns a
/// syscall per sample.
pub type CommCache = std::collections::HashMap<u32, (Option<String>, std::time::Instant)>;

/// The channel-face cache: the writer's fd face (the pipe inode or a
/// failed lookup) rides once per (pid, fd) pair — the per-sample
/// readlink retries burn the tap's CPU otherwise. The empty string
/// marks a failed lookup and keeps the unresolved face honest.
pub type ChannelCache = std::collections::HashMap<(u32, u32), (String, std::time::Instant)>;

/// The cached comm face with the TTL face: `None` = a failed read rides
/// the unknown writer.
/// The writer's comm face from the wire sample: trim at the first NUL,
/// lossy on the tail. The drain prefers this face over the /proc read
/// (the pop-window race never races the syscall itself).
pub fn wire_comm(comm: &[u8; 16]) -> String {
    let end = comm.iter().position(|b| *b == 0).unwrap_or(16);
    if end == 0 {
        return String::new();
    }
    String::from_utf8_lossy(&comm[..end]).into_owned()
}

pub fn cached_comm(
    pid: u32,
    cache: &mut CommCache,
    ttl: Duration,
) -> Option<String> {
    if let Some((cached, at)) = cache.get(&pid) {
        if at.elapsed() <= ttl {
            return cached.clone();
        }
    }
    let face = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|c| c.trim().to_string());
    cache.insert(pid, (face.clone(), std::time::Instant::now()));
    face
}

/// The failed-lookup cache: a (pid, fd) pair whose fd read just failed
/// rides once per pair, so a dead writer's samples never re-burn the
/// retry sleeps per sample (issue #88). SUCCESSES never cache: the fd
/// face readlinks per sample (a ~2 us syscall), so a long-lived writer
/// that replaces its pipe, or a descriptor that a new writer reuses,
/// always answers its own face.
pub type ChannelRetryCache =
    std::collections::HashMap<(u32, u32), (ChanKind, std::time::Instant)>;

/// The channel face: `Some(format!("pipe:{inode}"))` names the channel
/// the reassembler matches, `None` = the fd named a non-pipe file (the
/// skipped face — the record rides the fd-unresolved evidence) or the
/// writer's /proc entry is gone (the fd-unresolved face). The failed
/// lookups cache per (pid, fd) for `failed_ttl`.
#[allow(clippy::result_unit_err)]
/// The cached channel-resolve kind: the skipped and the failed faces
/// ride their own value in the retry cache (a cached skip never answers
/// Failed — that made every non-pipe writer's second sample ride a row).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChanKind {
    Skipped,
    Failed,
}

/// The channel resolve faces for a class-pipe sample (the C116 family
/// and the ADR-0004 race): the three outcomes ride distinctly so the
/// tap can drop a resolvable non-pipe fd BEFORE the parse face and
/// still key a died writer's record as unresolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChanResolve {
    /// The fd names a pipe; the channel face rides.
    Pipe(String),
    /// The fd resolves but names no pipe (a file, a terminal): the
    /// no-record face — the sample never keys a row (spec section 5).
    Skipped,
    /// The lookup failed (the writer's /proc entry is gone): the
    /// record lands with the fd-unresolved-at-pop evidence (ADR-0004).
    Failed,
}

/// The channel face resolver: `ChanResolve::Pipe("pipe:N")` names the
/// channel the reassembler matches. A FAILED lookup caches per (pid, fd)
/// for `failed_ttl` — a dead writer's samples never re-burn the resolve
/// (issue #88). Every other face re-reads: a Skipped sample's descriptor
/// may ride a pipe for a later writer, and a pipe's inode changes when
/// a writer replaces its pipe.
pub fn resolved_pipe_channel(
    pid: u32,
    fd: u32,
    failed: &mut ChannelRetryCache,
    failed_ttl: Duration,
) -> ChanResolve {
    // the cache face carries ONLY the failed lookups (a dead writer's
    // face): a cached Skipped face would hide a genuine write whenever
    // the same process replaces its descriptor with a pipe inside the
    // ttl — every successful face re-reads its own kind
    if let Some((kind, at)) = failed.get(&(pid, fd)) {
        if at.elapsed() <= failed_ttl && *kind == ChanKind::Failed {
            return ChanResolve::Failed;
        }
    }
    // THE PIDFD FACE (issue #85): some /proc translators answer rc 1,
    // silently, for regular-FILE fds, which misreads the kind as 'the
    // writer died'. The wire-true face: duplicate the fd into this
    // process with pidfd_getfd and fstat it — `st_ino` carries the
    // pipe's real inode and the S_IFIFO kind carries the face, so
    // `pipe:{inode}` rides the actual face.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::c_long, 0) };
    if pidfd < 0 {
        // the writer's /proc entry is gone: the ADR-0004 unresolved face
        failed.insert((pid, fd), (ChanKind::Failed, std::time::Instant::now()));
        return ChanResolve::Failed;
    }
    let dup = unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd, fd as libc::c_long, 0) };
    if dup < 0 {
        // the fd closed between the pop and the resolve: the same race
        failed.insert((pid, fd), (ChanKind::Failed, std::time::Instant::now()));
        unsafe { libc::close(pidfd as i32) };
        return ChanResolve::Failed;
    }
    unsafe { libc::close(pidfd as i32) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let st_rc = unsafe { libc::fstat(dup as i32, &mut st) };
    unsafe { libc::close(dup as i32) };
    if st_rc != 0 {
        failed.insert((pid, fd), (ChanKind::Failed, std::time::Instant::now()));
        return ChanResolve::Failed;
    }
    if (st.st_mode & libc::S_IFMT) == libc::S_IFIFO {
        // S_IFIFO matches NAMED FIFOs too: a filesystem inode is not
        // unique across filesystems and collides with pipe inodes —
        // unrelated channels would share a key. `fd/{fd}` readlink
        // answers `pipe:[N]` for anonymous pipes and a PATH for named
        // FIFOs; only the anonymous face becomes a channel. A readlink
        // failure here is the writer-exit race between the fstat and
        // the readlink — the ADR-0004 face, never a silent drop.
        match std::fs::read_link(format!("/proc/{pid}/fd/{fd}")) {
            Ok(link) if link.to_string_lossy().starts_with("pipe:[") => {
                return ChanResolve::Pipe(format!("pipe:{}", st.st_ino));
            }
            Ok(_) => {}
            Err(_) => {
                failed.insert((pid, fd), (ChanKind::Failed, std::time::Instant::now()));
                return ChanResolve::Failed;
            }
        }
    }
    // a resolvable fd naming no pipe (a file, a terminal): the
    // no-record face — never cached: the same descriptor may ride a
    // pipe for a later writer (the descriptor-reuse face)
    ChanResolve::Skipped
}

/// The bound faces (spec section 11's constant-memory face): when a
/// cache carries more than `cap` entries, the stale two seconds and the
/// burst history drop together — the next sample re-fills the working
/// set in its first turns. Both per-sample caches ride the same cap.
pub const CACHE_CAP: usize = 65536;

pub fn shrink_if_over<K, V, F>(
    cache: &mut std::collections::HashMap<K, V>,
    cap: usize,
    stale_after: Duration,
    stale_of: F,
) where
    K: Copy + std::hash::Hash + Eq + 'static,
    F: Fn(&V) -> std::time::Instant,
{
    if cache.len() < cap {
        return;
    }
    let stale: Vec<K> = cache
        .iter()
        .filter(|(_, v)| stale_of(v).elapsed() > stale_after)
        .map(|(k, _)| *k)
        .collect();
    for k in stale {
        cache.remove(&k);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentCacheEntry {
    pub pid: u32,
    pub ppid: u32,
    pub resolved_at: std::time::Instant,
}

impl ParentCacheEntry {
    pub fn fresh(&self, ttl: Duration) -> bool {
        self.resolved_at.elapsed() <= ttl
    }
}

use std::time::Duration;

/// Resolve a socket fd's canonical five-tuple face (ADR-0005): the
/// writer's `/proc/<pid>/fd/<fd>` names `socket:[<inode>]`; the inode
/// looks its endpoints up in `/proc/net/tcp` (and `tcp6`, `udp`),
/// where one connection lists once per process, each with its own
/// socket inode; the peer is the canonical sorted endpoint pair,
/// identical for both directions of one connection.
/// One resolved connection face: the canonical five-tuple and the
/// transport the observation rides (the resolver names the table, not
/// the tap's guess — a UDP connection is never tcp).
#[derive(Clone)]
pub struct SocketPeer {
    pub transport: &'static str,
    /// The connection key: the network namespace rides it — two
    /// containers with identical loopback faces never share a key.
    pub peer: String,
    /// The process's own endpoint (the row's local face) — the
    /// direction face the response matching needs.
    pub local: String,
    /// The row's remote face (the peer side of the process).
    pub remote: String,
}

/// The observed process's connection face: the fd's `socket:[<inode>]`
/// reads through the OBSERVED process's `/proc/<pid>/net/{table}` — a
/// containerised writer's tables live in its own network namespace,
/// and the tap's own tables never list its sockets. Tables the kernel
/// does not provide skip (an ip4-only box carries no `tcp6` truth),
/// never stop the scan.
pub fn resolve_socket_peer(pid: u32, fd: u32) -> Option<SocketPeer> {
    let link = std::fs::read_link(format!("/proc/{pid}/fd/{fd}")).ok()?;
    let text = link.to_string_lossy().to_string();
    let inode = text
        .strip_suffix(']')
        .and_then(|rest| rest.strip_prefix("socket:["))?;
    let inode: u64 = inode.parse().ok()?;
    five_tuple_by_inode(pid, inode)
}

/// The `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` face: one line per
/// socket, the columns `sl local rem st ... uid timeout inode`. The
/// addresses ride hex: `AABBCCDD:port` little-endian ip; parse to
/// dotted form.
/// The process's table rows parse once: (inode, connection face) per
/// row, wildcard-remote rows skip (a listener names no connection).
fn five_tuple_rows(pid: u32) -> Vec<(u64, SocketPeer)> {
    let tables = ["tcp", "tcp6", "udp", "udp6"];
    let mut rows = Vec::new();
    // the namespace reads ONCE per scan, never once per row
    let ns = net_namespace(pid);
    for table in tables {
        let data = match std::fs::read_to_string(format!("/proc/{pid}/net/{table}")) {
            Ok(data) => data,
            Err(_) => continue,
        };
        for line in data.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            // the netstat face: sl local rem st tx-rx tr tm retr uid
            // timeout inode ... - the inode rides column 9, the pointer
            // columns continue past it
            if cols.len() < 10 {
                continue;
            }
            let inode = match cols[9].parse::<u64>() {
                Ok(i) => i,
                Err(_) => continue,
            };
            let (Some(local), Some(remote)) = (endpoint(cols[1]), endpoint(cols[2])) else {
                continue;
            };
            // a wildcard remote names no connection face: every remote
            // client of one unconnected UDP socket would share the row
            // — the direction face rides the syscall capture instead
            // (the post-gate lane)
            if remote == "0.0.0.0:0" || remote == "[::]:0" {
                continue;
            }
            let Some(ns) = ns.clone() else {
                continue;
            };
            let mut pair = [local.clone(), remote.clone()];
            pair.sort();
            let transport: &'static str = if table.starts_with("tcp") {
                TRANSPORT_TCP
            } else {
                TRANSPORT_UDP
            };
            // the dual-stack face: the key names the TRANSPORT (tcp/udp)
            // not the table, and the endpoint normalizes the v4-mapped
            // v6 rows — an ip4 client on a v6 listener shares its peer
            // face with both ends
            rows.push((
                inode,
                SocketPeer {
                    transport,
                    peer: format!("{ns}{transport}:{}={transport}:{}", pair[0], pair[1]),
                    local,
                    remote,
                },
            ));
        }
    }
    rows
}

fn five_tuple_by_inode(pid: u32, inode: u64) -> Option<SocketPeer> {
    // the SHARED-QUEUE face: a fd-resolve samples one fd at a time, so
    // this lookup stays cheap — scan the raw lines, decode only the
    // match, return at first hit; unrelated rows never decode
    let tables = ["tcp", "tcp6", "udp", "udp6"];
    let ns = net_namespace(pid)?;
    for table in tables {
        let data = match std::fs::read_to_string(format!("/proc/{pid}/net/{table}")) {
            Ok(data) => data,
            Err(_) => continue,
        };
        for line in data.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            if cols[9].parse::<u64>().ok() != Some(inode) {
                continue;
            }
            let local = endpoint(cols[1])?;
            let remote = endpoint(cols[2])?;
            if remote == "0.0.0.0:0" || remote == "[::]:0" {
                // the listener face (ADR-0005): a wildcard remote names
                // no connection, so the PEER face skips. The QUIC flow
                // row (the spec section 5 SHOULD face) rides through
                // this path at the drain keyed on the payload's own
                // long-header face — treating an unconnected socket as
                // a resolved peer broke UDP request/reply pairing (the
                // #156 round): the request's and the reply's endpoint
                // faces cannot match, and the reply orphaned
                continue;
            }
            let mut pair = [local.clone(), remote.clone()];
            pair.sort();
            let transport: &'static str = if table.starts_with("tcp") {
                TRANSPORT_TCP
            } else {
                TRANSPORT_UDP
            };
            return Some(SocketPeer {
                transport,
                peer: format!("{ns}{transport}:{}={transport}:{}", pair[0], pair[1]),
                local,
                remote,
            });
        }
    }
    None
}

/// The process's network-namespace identity: `/proc/<pid>/ns/net`
/// links `net:[<inode>]` — the inode carries the connection key. The
/// key rider is `net-<inode>.` (the format composes it directly).
fn net_namespace(pid: u32) -> Option<String> {
    let link = std::fs::read_link(format!("/proc/{pid}/ns/net")).ok()?;
    let text = link.to_string_lossy().to_string();
    text.strip_suffix(']')
        .and_then(|rest| rest.strip_prefix("net:["))
        .map(|ns| format!("net-{ns}."))
}

/// One `/proc/net/` endpoint: `AABBCCDD:PORT` hex (little-endian ip4,
/// net byte order ip6) to a stable dotted face. The address decodes
/// from the address half only — the port never appears twice.
fn endpoint(hex: &str) -> Option<String> {
    let (addr, port) = hex.rsplit_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let bytes: Vec<u8> = (0..addr.len() / 2)
        .map(|i| u8::from_str_radix(&addr[i * 2..i * 2 + 2], 16).ok())
        .collect::<Option<Vec<_>>>()?;
    let ip = match bytes.len() {
        4 => {
            let mut b = bytes.clone();
            b.reverse();
            b.iter().map(|x| format!("{x}")).collect::<Vec<_>>().join(".")
        }
        16 => {
            // the v4-mapped face (::ffff:A.B.C.D): the last four bytes
            // decode the dotted endpoint, so an ip4 client on a v6
            // listener names the same endpoint both ways
            if bytes[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] {
                bytes[12..]
                    .iter()
                    .map(|x| format!("{x}"))
                    .collect::<Vec<_>>()
                    .join(".")
            } else {
                addr.to_lowercase()
            }
        }
        _ => addr.to_lowercase(),
    };
    Some(format!("{ip}:{port}"))
}

/// The sample class face (ADR-0005): the transport comes from the map
/// the tap drains and the table the resolver reads.
pub const TRANSPORT_PIPE: &str = "stdio-pipe";
pub const TRANSPORT_TCP: &str = "tcp";
pub const TRANSPORT_UDP: &str = "udp";

/// The versioned QUIC face for rows whose socket family the resolver
/// could not prove: version negotiation rides no fixed bit and no dcid
/// length face, so on an unknown-family face (AF_UNIX and raw sockets
/// resolve nothing; the #156 round) the version-zero arm alone can
/// never relabel a row — only the versioned long headers (v1, v2,
/// drafts, with the fixed bit and the dcid bound) may. The resolved
/// `udp` face keeps `classify_udp_quic` with its RFC 8999 vneg arm.
pub fn classify_udp_quic_versioned(
    payload: &[u8],
    orig_len: usize,
) -> Option<&'static str> {
    if payload.len() < 9 || (payload[0] & 0x80) == 0 {
        return None;
    }
    let ver = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    // the harden face (the #156 round): the versioned arms carry the
    // fixed bit and the dcid bound themselves — the kernel candidate()
    // gate keeps these paths closed today, but the classifiers are the
    // tap's last line and must not depend on an earlier filter's face
    let fixed = (payload[0] & 0x40) != 0;
    let dcid_ok = (payload[5] & 0x3f) <= 20;
    match ver {
        0x0000_0001
            if fixed
                && dcid_ok
                && long_header_self_consistent(payload, ver, orig_len) =>
        {
            Some("quic-v1")
        }
        0x0000_0002
            if fixed
                && dcid_ok
                && long_header_self_consistent(payload, ver, orig_len) =>
        {
            Some("quic-v2")
        }
        v if (v & 0xff00_0000) == 0xff00_0000
            && fixed
            && dcid_ok
            && long_header_self_consistent(payload, ver, orig_len) =>
        {
            Some("quic-draft")
        }
        _ => None,
    }
}

/// The RFC 9000 section 4 walk: the long header's own bounds — the dcid
/// and scid length bytes, the Initial's token varint, and the length
/// varint must cover the captured bytes exactly, or the face is not the
/// header it claims. A tapped writer controls every prefix byte, so a
/// five-byte shape check only stops accidental faces; the walk makes a
/// forged prefix cost a fully self-consistent header — which is a
/// process speaking QUIC, the spec section 5 opaque face.
fn long_header_self_consistent(p: &[u8], version: u32, orig_len: usize) -> bool {
    let _ = version;
    let mut i = 5usize; // the header form byte plus the version word
    if i >= p.len() || orig_len < p.len() {
        return false;
    }
    // the retry family rides no length field and no flow relabel
    if (p[0] & 0x30) == 0x30 {
        return false;
    }
    let dcid_len = (p[i] & 0x3f) as usize;
    i += 1 + dcid_len;
    if i >= p.len() {
        return false;
    }
    let scid_len = (p[i] & 0x3f) as usize;
    i += 1 + scid_len;
    if i >= p.len() {
        return false;
    }
    // the token face rides the Initial family alone (0x30 bits clear)
    if (p[0] & 0x30) == 0x00 {
        let (tok_len, used) = match varint_at(p, i) {
            Some(v) => v,
            None => return false,
        };
        i += used;
        if i.saturating_add(tok_len) >= p.len() {
            return false;
        }
        i += tok_len;
    }
    let (len, used2) = match varint_at(p, i) {
        Some(v) => v,
        None => return false,
    };
    i += used2;
    // the length covers the packet number and the protected payload;
    // the bounds face rides the ORIGINAL datagram length — the capture
    // is a bounded prefix of it, and coalescing can ride more packets
    // behind this one (the #156 round). When the capture equals the
    // datagram's own size there is no behind: the walk pins the end
    // EXACTLY, so a forged five-byte prefix plus a plaintext body never
    // rides the relabel — the writer would have to build a fully
    // self-consistent header, which is speaking QUIC
    match i.checked_add(len) {
        Some(end) if orig_len == p.len() => end == p.len(),
        Some(end) => end <= orig_len,
        None => false,
    }
}

fn varint_at(p: &[u8], i: usize) -> Option<(usize, usize)> {
    if i >= p.len() {
        return None;
    }
    let b = p[i];
    match b >> 6 {
        0 => Some(((b & 0x3f) as usize, 1)),
        1 => {
            if i + 2 <= p.len() {
                Some(((((b & 0x3f) as usize) << 8) + (p[i + 1] as usize), 2))
            } else {
                None
            }
        }
        2 => {
            if i + 4 <= p.len() {
                let v = (((b & 0x3f) as u64) << 24)
                    + ((p[i + 1] as u64) << 16)
                    + ((p[i + 2] as u64) << 8)
                    + (p[i + 3] as u64);
                Some((v as usize, 4))
            } else {
                None
            }
        }
        _ => {
            if i + 8 <= p.len() {
                let mut v: u64 = (b & 0x3f) as u64;
                for k in 1..8 {
                    v = (v << 8) + (p[i + k] as u64);
                }
                Some((v as usize, 8))
            } else {
                None
            }
        }
    }
}

/// The QUIC face (spec section 5's SHOULD): a UDP payload carrying a
/// QUIC long header is a QUIC datagram — the version face names the
/// family, and the tap rebuilds the row opaque. The face is symmetric
/// with the kernel admission: the form bit AND the fixed bit both set,
/// and for the versioned long headers (v1, v2, drafts) the connection
/// id's own length byte at offset 5 must stay inside the QUIC bound
/// (twenty bytes, RFC 8999) — a plaintext face shaped like a version
/// word then answers None, and MCP content riding `0xc0 00 00 01 {` can
/// never hide behind a five-byte prefix. Version negotiation carries no
/// dcid length byte and rides the version-zero face. The short header
/// rides no version word and stays un-admitted.
pub fn classify_udp_quic(payload: &[u8], orig_len: usize) -> Option<&'static str> {
    if payload.len() < 9 || (payload[0] & 0x80) == 0 {
        return None;
    }
    let ver = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    // the dcid-length byte: the low six bits, twenty max
    let dcid_ok = (payload[5] & 0x3f) <= 20;
    // the fixed-bit face: the versioned long headers (v1, v2, drafts)
    // carry the fixed bit; version negotiation may clear it (RFC 8999:
    // the VN response hides the negotiated family) — the kernel
    // admission keeps the form-bit face for cleared-bit VN datagrams,
    // but the RELABEL of a row stays on the fixed bit: the writer
    // controls every prefix byte, and `\x80 00 00 00 00 + json` on a
    // resolved udp socket would otherwise drop its content into an
    // opaque row (the #156 round)
    let fixed = (payload[0] & 0x40) != 0;
    match ver {
        0x0000_0001 => {
            if fixed && dcid_ok && long_header_self_consistent(payload, ver, orig_len) {
                Some("quic-v1")
            } else {
                None
            }
        }
        0x0000_0002 => {
            if fixed && dcid_ok && long_header_self_consistent(payload, ver, orig_len) {
                Some("quic-v2")
            } else {
                None
            }
        }
        // version negotiation rides no relabel at all: a VN datagram is
        // a connection-negotiation control face, not a flow — the flow
        // row lands from the Initial and Handshake faces. Relabeling
        // it carried the one arm a tapped writer could pass with five
        // bytes plus its plaintext body (the #156 round)
        v if (v & 0xff00_0000) == 0xff00_0000 && fixed => {
            if dcid_ok && long_header_self_consistent(payload, ver, orig_len) {
                Some("quic-draft")
            } else {
                None
            }
        }
        _ => None,
    }
}



/// The TLS face (ADR-0006): an fd-less sample's peer resolves through
/// the writer's /proc fd scan - the first connected socket the writer
/// holds, never the ssl struct. A writer with several connected
/// sockets is ambiguous and keys honestly with its evidence; the
/// ambiguity face rides the caller.
pub fn scan_connected_socket(pid: u32) -> Option<SocketPeer> {
    // the rows parse once per scan and never per descriptor
    let rows = five_tuple_rows(pid);
    let dir = format!("/proc/{pid}/fd");
    let entries = std::fs::read_dir(&dir).ok()?;
    for e in entries.flatten() {
        if let Ok(link) = std::fs::read_link(e.path()) {
            let text = link.to_string_lossy().to_string();
            if !text.starts_with("socket:[") || !text.ends_with(']') {
                continue;
            }
            if let Ok(in_) = text[8..text.len() - 1].parse::<u64>() {
                if let Some(face) = rows.iter().find(|(i, _)| *i == in_) {
                    // a listener's remote face rides 0.0.0.0:0; the
                    // connected socket carries a real remote (the rows
                    // already skip the wildcards; the check keeps the
                    // honest face for tables that name them)
                    if !face.1.remote.ends_with(":0") {
                        return Some(face.1.clone());
                    }
                }
            }
        }
    }
    None
}

/// Resolve the parent pid of `pid` through `/proc/<pid>/status` (the
/// `PPid` line) and cache the answer for `ttl`. A process that has
/// exited resolves to `0`; the cache entry drops. The cache answers
/// without consulting `/proc` until the entry expires, so an exited
/// child's parent persists until then — exit-sensitive callers ask
/// after the expiry, not before.
pub fn resolve_parent(pid: u32, cache: &mut ParentCache, ttl: Duration) -> u32 {
    if let Some(cached) = cache.get(&pid) {
        if cached.1.elapsed() <= ttl {
            return cached.0;
        }
    }
    let ppid = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|l| l.strip_prefix("PPid:").map(|v| v.trim().to_string()))
                .and_then(|v| v.parse::<u32>().ok())
        })
        .unwrap_or(0);
    if ppid == 0 {
        cache.remove(&pid);
    } else {
        cache.insert(pid, (ppid, std::time::Instant::now()));
    }
    ppid
}

/// Resolve the pipe's far-end identity face (issue #92, ADR-0009): the
/// SERVER process's `exe` + `argv` at the pipe's far end. PIDs change
/// between captures; `exe` + `argv` does not — the per-instance drift
/// pairing keys through this face when both sides resolve it. The face
/// rides the existing `/proc` machinery; the in-probe face stays parked
/// (issue #76). A process that has exited answers None (the identity
/// face is best-effort; sessions without it keep the C121/C122 keys).
pub fn resolve_pipe_identity(pid: u32) -> Option<String> {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()?
        .to_string_lossy()
        .to_string();
    let argv = std::fs::read_to_string(format!("/proc/{pid}/cmdline")).ok()?;
    let argv0 = argv
        .split('\0')
        .find(|a| !a.is_empty())
        .map(|a| a.to_string())?;
    if argv0.is_empty() {
        return None;
    }
    // The review face: a full argv prints credentials into a report face.
    // The identity rides the command basename + argv0 only — both stay
    // stable across captures (flags, not flag arguments) and carry no
    // secret-bearing material.
    let base = exe.rsplit('/').next().unwrap_or(&exe);
    Some(format!("{base} {argv0}"))
}

const _: () = assert!(core::mem::size_of::<PipeSample>() == 304);

/// The ring-pop face: one sample rides out COPIED, so the ring borrow
/// ends at the call (issue #88's ringbuf leaf). An empty ring, or a
/// short item the drain can't trust, answers None.
pub fn ring_sample(ring: &mut aya::maps::RingBuf<aya::maps::MapData>) -> Option<PipeSample> {
    let item = ring.next()?;
    let bytes: &[u8] = &item;
    if bytes.len() < std::mem::size_of::<PipeSample>() {
        return None;
    }
    // SAFETY: the item face carries a whole PipeSample; both sides
    // const-lock the 272-byte wire layout; the read copies the bytes.
    Some(unsafe { std::ptr::read(bytes.as_ptr() as *const PipeSample) })
}

const SAMPLE_BYTES_CAP: usize = 256;

/// Classify one captured pipe write sample.
///
/// Inputs are one probe event: the writer pid, the writer's parent pid (the
/// lineage ask: the client holds the spawned MCP server as a child), the
/// writer's `comm`, and the first bytes of the write buffer. The sample
/// carries at most `SAMPLE_BYTES_CAP` bytes (sample-first-N-bytes policy).
///
/// Contract: a complete line with `"jsonrpc": "2.0"` plus an MCP method name
/// (`initialize`, `tools/list`, `tools/call`, or one of the
/// `notifications/*` shapes) classifies [`Decision::Mcp`]; non-ASCII binary
/// bytes with no JSON object classify [`Decision::Other`]; everything else,
/// including a sample with no complete line, classifies
/// [`Decision::AgentUnidentified`] (the safe form).
pub fn classify_pipe_sample(pid: u32, ppid: u32, comm: &str, first_bytes: &[u8]) -> Decision {
    let _ = (pid, ppid, comm, SAMPLE_BYTES_CAP);

    let sample = String::from_utf8_lossy(first_bytes);

    // The first JSON object in the sample; a parse failure at one start
    // position is not a verdict, the sample may hold the object later.
    let start = match sample.find('{') {
        Some(i) => i,
        None => {
            // No JSON shape at all. Non-ASCII bytes are binary traffic.
            return if sample.bytes().any(|b| !b.is_ascii()) {
                Decision::Other
            } else {
                Decision::AgentUnidentified
            };
        }
    };
    let candidate = &sample[start..];
    let object = match serde_json::from_str::<serde_json::Value>(candidate) {
        Ok(v) => v,
        // A truncated sample (sample-first-N-bytes) must not guess.
        // A truncated sample never guesses: agent-shaped stays the
        // verdict face either way
        Err(_) => return Decision::AgentUnidentified,
    };
    let Some(obj) = object.as_object() else {
        return Decision::AgentUnidentified;
    };
    if obj.get("jsonrpc").and_then(|j| j.as_str()) != Some("2.0") {
        return Decision::AgentUnidentified;
    }
    match obj.get("method").and_then(|m| m.as_str()) {
        Some("initialize") | Some("tools/list") | Some("tools/call") => Decision::Mcp,
        Some(m) if m.starts_with("notifications/") => Decision::Mcp,
        _ => Decision::AgentUnidentified,
    }
}

#[cfg(test)]
mod quic_tests {
    use super::{classify_udp_quic, classify_udp_quic_versioned};

    /// A fully self-consistent long header: the dcid, the scid, the
    /// Initial's token varint, and the length varint all cover the
    /// bytes exactly — the shape the relabel walk demands of a real
    /// datagram.
    fn shaped_long_header(
        b0: u8,
        version: u32,
        dcid: usize,
        scid: usize,
        token: usize,
        protected: usize,
    ) -> Vec<u8> {
        assert!(dcid <= 20 && scid <= 20 && token <= 63 && protected <= 63);
        let mut p = vec![b0];
        p.extend_from_slice(&version.to_be_bytes());
        p.push(dcid as u8);
        p.extend(std::iter::repeat_n(0xaau8, dcid));
        p.push(scid as u8);
        p.extend(std::iter::repeat_n(0xbbu8, scid));
        if b0 & 0x30 == 0x00 {
            // the Initial family carries the token face
            p.push(token as u8);
            p.extend(std::iter::repeat_n(0xccu8, token));
        }
        p.push(protected as u8); // the length varint: covers exactly the tail
        p.extend(std::iter::repeat_n(0x00u8, protected));
        p
    }

    #[test]
    fn quic_v1_long_header_answers() {
        let p = shaped_long_header(0b1100_0000, 1, 8, 0, 0, 2);
        assert_eq!(classify_udp_quic(&p, p.len()), Some("quic-v1"));
        assert_eq!(classify_udp_quic_versioned(&p, p.len()), Some("quic-v1"));
    }

    #[test]
    fn quic_version_negotiation_rides_no_relabel() {
        // the final round: a VN datagram is a connection-negotiation
        // control face, not a flow — the version-zero arm is gone from
        // the relabel faces, and the VN rides the plain-udp content
        // faces. The flow row lands from the Initial and Handshake
        // faces.
        let mut p = vec![0b1110_0001];
        p.extend_from_slice(&[0; 4]);
        p.extend_from_slice(&[0x22; 9]);
        assert_eq!(classify_udp_quic(&p, p.len()), None);
        let mut cleared = vec![0b1000_0001];
        cleared.extend_from_slice(&[0; 4]);
        cleared.extend_from_slice(&[0x22; 9]);
        assert_eq!(classify_udp_quic(&cleared, cleared.len()), None);
    }

    #[test]
    fn quic_draft_answers() {
        let p = shaped_long_header(0b1101_0000, 0xff00_001d, 8, 0, 0, 2);
        assert_eq!(classify_udp_quic(&p, p.len()), Some("quic-draft"));
    }

    #[test]
    fn forged_json_prefix_refuses_the_length_face() {
        // the reviewer's face: a real-shaped v1 prefix (dcid_len 8,
        // inside every static bound) followed by a plaintext MCP body —
        // the scid walk lands on the json's own opening bytes and the
        // length face never covers the datagram's end
        let mut p = vec![0xc0, 0x00, 0x00, 0x01, 0x08];
        p.extend_from_slice(b"\"jsonrpc\":\"2.0\",\"method\":\"tools/call\"}");
        assert_eq!(classify_udp_quic_versioned(&p, p.len()), None);
        let mut p2 = vec![0b1100_0000, 0x00, 0x00, 0x00, 0x01, 0x08];
        p2.extend_from_slice(b"{\"jsonrpc\":\"2.0\"}");
        assert_eq!(classify_udp_quic(&p2, p2.len()), None);
    }

    #[test]
    fn real_shaped_initial_rides_the_walk() {
        // a fully self-consistent Initial-shaped header: b0=0xc3, v1,
        // dcid_len 8 with 8 dcid bytes, scid_len 0, token_len 0, then a
        // length varint covering the remainder exactly
        let mut p = vec![0xc3, 0x00, 0x00, 0x00, 0x01, 0x08];
        p.extend_from_slice(&[0xaa; 8]); // dcid
        p.push(0x00); // scid_len
        p.push(0x00); // token length = 0
        // the length varint covers the packet number and the protected
        // payload exactly: two bytes ride after it, and 2 is what it
        // carries
        p.push(0x02); // the length varint: 2
        p.extend_from_slice(&[0x00, 0x00]); // the packet number and the protected face
        assert_eq!(classify_udp_quic(&p, p.len()), Some("quic-v1"));
        assert_eq!(classify_udp_quic_versioned(&p, p.len()), Some("quic-v1"));
    }

    #[test]
    fn versioned_face_refuses_the_unknown_family_vneg_arm() {
        // the #156 round: an unresolved row's family is unknown — the
        // version-zero arm alone never relabels it; the versioned
        // long-header faces still ride
        let mut vneg = vec![0b1000_0001];
        vneg.extend_from_slice(&[0; 4]);
        vneg.extend_from_slice(&[0x22; 9]);
        assert_eq!(classify_udp_quic_versioned(&vneg, vneg.len()), None);

        let v1 = shaped_long_header(0b1100_0000, 1, 8, 0, 0, 2);
        assert_eq!(classify_udp_quic_versioned(&v1, v1.len()), Some("quic-v1"));
    }

    #[test]
    fn quic_vneg_rides_no_relabel_on_either_fixed_face() {
        // the supersession chain: the kernel admission face admits a
        // VN datagram (the form bit, or the form+fixed face), but the
        // relabel is GONE for version zero — a VN datagram is a
        // negotiation control, not a flow, and it carried the one arm
        // a tapped writer could pass with five bytes plus its
        // plaintext body (the #156 round)
        let mut set = vec![0b1110_0001];
        set.extend_from_slice(&[0; 4]);
        set.extend_from_slice(&[0x22; 9]);
        assert_eq!(classify_udp_quic(&set, set.len()), None);
        let mut cleared = vec![0b1000_0001];
        cleared.extend_from_slice(&[0; 4]);
        cleared.extend_from_slice(&[0x22; 9]);
        assert_eq!(classify_udp_quic(&cleared, cleared.len()), None);
    }


    #[test]
    fn quic_v2_answers() {
        let p = shaped_long_header(0b1110_0000, 2, 8, 0, 0, 2);
        assert_eq!(classify_udp_quic(&p, p.len()), Some("quic-v2"));
    }

    #[test]
    fn plaintext_prefix_refuses_on_the_fixed_bit() {
        // the MCP-hiding face: `0x80 00 00 01` carries the form bit
        // alone — the fixed bit is missing, the face answers None, and
        // the JSON body keeps its MCP classification
        let mut p = vec![0x80, 0x00, 0x00, 0x01];
        p.extend_from_slice(b"{\"jsonrpc\":\"2.0\"}");
        assert_eq!(classify_udp_quic(&p, p.len()), None);
    }

    #[test]
    fn plaintext_prefix_refuses_on_the_dcid_face() {
        // `0xc0 00 00 01` rides the form+fixed bits, but the dcid
        // length byte the JSON face supplies answers too long
        let mut p = vec![0xc0, 0x00, 0x00, 0x01, 0x7b];
        p.extend_from_slice(b"\"jsonrpc\":\"2.0\"}");
        assert_eq!(classify_udp_quic(&p, p.len()), None);
    }

    #[test]
    fn short_header_stays_udp() {
        let mut p = vec![0b0100_0000];
        p.extend_from_slice(&0x0000_0001u32.to_be_bytes());
        p.extend_from_slice(&[0x44; 9]);
        assert_eq!(classify_udp_quic(&p, p.len()), None);
    }

    #[test]
    fn non_quic_payload_stays_udp() {
        let p = b"c121-plain-datagram".to_vec();
        assert_eq!(classify_udp_quic(&p, p.len()), None);
    }

    #[test]
    fn truncated_payload_stays_udp() {
        let mut p = vec![0b1100_0000];
        p.extend_from_slice(&0x0000_0001u32.to_be_bytes());
        assert_eq!(classify_udp_quic(&p, p.len()), None);
    }
}
