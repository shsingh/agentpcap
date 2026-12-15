//! The agentpcap ledger: JSON Lines, append-only, `prev`-hash chained.
//!
//! Normative source: [Spec §7 — The flow ledger](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#7-the-flow-ledger).
//!
//! Hash rule: `prev` is the first 16 hex digits of the SHA-256 of the
//! previous record body, without the trailing newline. The first record
//! in a segment carries an empty `prev`; a rotated segment continues
//! the chain with the last record of the closed segment.

use serde_json::json;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub mod conformance;

pub const SCHEMA_VERSION: &str = "1.0";


/// The known record faces (ADR-0007): the frame face 1.0 and the
/// session-event face 2.0 chain into one ledger; anything else
/// refuses.
pub const SCHEMA_VERSIONS: [&str; 3] = ["1.0", "2.0", "2.1"];

/// The dedupe window bound: the writer keeps at most this many dedupe
/// keys in memory (the newest). `AGENTPCAP_DEDUP_BUDGET` overrides it.
/// The bound is the memory face of the coexistence dedupe: a service
/// that runs for weeks never grows without limit. Keys outside the
/// window no longer refuse: the retained window is the stated
/// trade-off (ADR-0007, schema 2.1).
pub const DEFAULT_DEDUP_BUDGET: usize = 65_536;

pub fn dedup_budget() -> usize {
    std::env::var("AGENTPCAP_DEDUP_BUDGET")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&b| b > 0)
        .unwrap_or(DEFAULT_DEDUP_BUDGET)
}

/// Failure classes for the ordered-check semantics of the ledger.
#[derive(Debug)]
pub enum LedgerError {
    /// The file does not end with a newline: a crash mid-append.
    TornTail,
    /// Record at index does not chain from its predecessor.
    ChainBreak(usize),
    /// Record at index is not a valid JSON object.
    Format(usize),
    /// The record carries a foreign `schema_version`.
    SchemaMismatch(usize),
    /// The record's `dedup` key already rides the ledger: the event
    /// exists, the append refuses (spec section 11: no doubled events
    /// for covered flows).
    Duplicate(usize),
    Io(std::io::Error),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LedgerError::TornTail => write!(f, "torn tail: file does not end with a newline"),
            LedgerError::ChainBreak(i) => write!(f, "chain break at record {i}"),
            LedgerError::Format(i) => write!(f, "record {i} is not a valid JSON object"),
            LedgerError::SchemaMismatch(i) => write!(f, "record {i} carries a foreign schema_version"),
            LedgerError::Duplicate(i) => write!(f, "record {i} carries a dedup key that already rides the ledger"),
            LedgerError::Io(e) => write!(f, "io: {e}"),
        }
    }
}

impl std::error::Error for LedgerError {}

impl From<std::io::Error> for LedgerError {
    fn from(e: std::io::Error) -> Self {
        LedgerError::Io(e)
    }
}

pub(crate) fn trunc(body: &str) -> String {
    let d = Sha256::digest(body.as_bytes());
    hex::encode(d)[..16].to_string()
}

/// The record ceiling: one ledger line never rides more than this.
/// The writer refuses an oversized record at append (the face stays
/// honest at the write, never only at the read-back), and the
/// streaming chain check answers the same face on a file carried past
/// it. The two faces share the constant so the write and the check
/// never disagree (the Greptile round-3 receipt).
pub const MAX_RECORD_BYTES: usize = 16 * 1024 * 1024;

/// The chain envelope's headroom: the writer inserts the `prev` hash
/// and the schema face when it appends, so a record the ingest face
/// accepts must leave that much room for the stored line to stay
/// inside [`MAX_RECORD_BYTES`]. Every face measures the stored line —
/// the input face just reserves this headroom, and a record the ingest
/// accepts re-exports and re-imports without re-measurement.
pub const RESERVED_CHAIN_BYTES: usize = 256;


#[cfg(unix)]
fn tighten_opened_log(f: &File) -> Result<(), LedgerError> {
    // the mode rides the checked fd: no path resolution ever runs
    // after the identity check, so a swapped pathname cannot steer a
    // root chmod at a foreign file (the round-7 receipt: the path
    // chmod face was a setuid-stripping DoS at root)
    use std::os::unix::io::AsRawFd;
    let rc = unsafe { libc::fchmod(f.as_raw_fd(), 0o600) };
    if rc != 0 {
        return Err(LedgerError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(unix)]
fn open_access_log(log_path: &Path, ledger_path: &Path) -> Result<File, LedgerError> {
    // the race face: the check-then-open gap lets a writer swap the
    // log for a symlink or a ledger hard link. The open itself refuses
    // the symlink (O_NOFOLLOW), and the post-open identity check ties
    // the fd to a file the ledger does not hard-link - the write only
    // ever lands on the file the open actually answered
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut opts = OpenOptions::new();
    // the read access rides the flags: the content face reads the
    // opened head before the append lands
    opts.read(true).create(true).append(true).mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let file = opts.open(log_path)?;
    let mut f = BufReader::new(file);
    let fmd = f.get_ref().metadata()?;
    let lmd = fs::metadata(ledger_path)?;
    if fmd.dev() == lmd.dev() && fmd.ino() == lmd.ino() {
        return Err(LedgerError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the access log hard-links the ledger itself",
        )));
    }
    // the ownership face: a planted hard link to a file the caller does
    // not own passes the link and identity faces (protected_hardlinks
    // allows a user to hard-link a file they own or can write), and the
    // running user's own log files always carry the running uid - so a
    // foreign owner answers the refusal before the mode change or the
    // append could touch it
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid carries no memory invariants
        let euid = unsafe { libc::geteuid() };
        if fmd.uid() != euid {
            return Err(LedgerError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the access log rides a foreign file",
            )));
        }
    }
    // the content face, riding the same checked fd: a planted file
    // that is neither empty nor an agentpcap entry log (a copied
    // shadow, an arbitrary text or binary - a planted shadow is
    // neither a symlink the open can reject nor the ledger the
    // identity check names) refuses the run instead of receiving the
    // append or the mode change. The write rides past this face only
    // onto a file that is empty or already ours
    if fmd.len() > 0 {
        use std::io::BufRead;
        // the complete first-entry face: an entry can carry a long
        // canonical scope, so the head reads the WHOLE first line
        // within an explicit 64 KiB window - a truncated entry would
        // block every later read
        const MAX_ENTRY_BYTES: usize = 64 * 1024;
        let mut head: Vec<u8> = Vec::with_capacity(1024);
        let mut line_complete = false;
        while !line_complete {
            let chunk = f.fill_buf()?;
            if chunk.is_empty() {
                break;
            }
            match chunk.iter().position(|&b| b == b'\n') {
                Some(pos) => {
                    head.extend_from_slice(&chunk[..pos]);
                    let consumed = pos + 1;
                    f.consume(consumed);
                    line_complete = true;
                }
                None => {
                    head.extend_from_slice(chunk);
                    let taken = chunk.len();
                    f.consume(taken);
                    if head.len() > MAX_ENTRY_BYTES {
                        return Err(LedgerError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "the access log's first entry rides past the entry window",
                        )));
                    }
                }
            }
        }
        if head.is_empty() || !line_complete {
            return Err(LedgerError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the access log's first entry never completes",
            )));
        }
        let first = head.to_vec();
        let parsed = serde_json::from_slice::<Value>(&first).ok();
        let ok = parsed
            .as_ref()
            .map(|v: &Value| {
                matches!(
                    (v.get("actor"), v.get("ts"), v.get("scope")),
                    (Some(Value::String(_)), Some(Value::String(_)), Some(Value::String(_)))
                )
            })
            .unwrap_or(false);
        if !ok {
            return Err(LedgerError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the access log does not carry the agentpcap entry face",
            )));
        }
        // the scope binding: the log belongs to THIS ledger - a foreign
        // copy of a real entry log (hard-linked in from another host's
        // run) parses cleanly but names another ledger's path in its
        // first entry, so the append and the mode change refuse there
        // too. The bind compares CANONICAL paths: a ledger the operator
        // spells differently between runs (a relative path, a symlink
        // spelling) stays healthy, and only a genuinely different
        // ledger's log refuses
        let stored_scope = parsed
            .as_ref()
            .and_then(|v| v.get("scope"))
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let bound = match stored_scope {
            Some(s) => {
                // the upgrade path for existing logs: the stored scope
                // rides whatever spelling the older build saw — an
                // absolute path stays absolute, a relative scope
                // resolves beside the ledger, and a relative scope with
                // a directory component binds through its file name.
                // Every candidate must tie the ledger's own canonical
                // path before the append rides
                let here = fs::canonicalize(ledger_path);
                // every candidate path: the stored spelling as written,
                // then the stored spelling anchored at EVERY ancestor of
                // the ledger's directory — an older build's relative
                // scope rode that build's cwd, and a cwd change can put
                // any ancestor above the same ledger. Every candidate
                // must tie the ledger's own canonical path; a foreign
                // absolute scope never does
                // the spelling face: fold the `.` components FIRST —
                // a lexical parent() call counts `./ledger.jsonl`
                // (parent `.`) as a component scope, and the
                // canonicalized ancestor candidates then tie the ledger
                // beside it (the round-#163 receipt: the two-character
                // spelling restored the bare-name bind). A `.` never
                // crosses a symlink, so folding one stays honest; a
                // `..` DOES — the kernel resolves `a/..` through a
                // symlink into another directory's face — so ANY `..`
                // component (or an absolute or prefixed spelling) takes
                // the as-written-only face: the scope binds where the
                // spelling resolves, never through a lexical fold (the
                // #165 receipt: `link/../out/ledger.jsonl` folded to
                // `out/ledger.jsonl` and tied a ledger the spelling
                // never resolves to)
                let mut comps: Vec<std::ffi::OsString> = Vec::new();
                let mut anchored = true;
                for comp in Path::new(&s).components() {
                    match comp {
                        std::path::Component::CurDir => {}
                        std::path::Component::Normal(n) => {
                            comps.push(n.to_os_string())
                        }
                        std::path::Component::Prefix(_)
                        | std::path::Component::RootDir
                        | std::path::Component::ParentDir => {
                            anchored = false;
                            break;
                        }
                    }
                }
                let mut candidates: Vec<PathBuf> = vec![PathBuf::from(&s)];
                if anchored && comps.len() > 1 {
                    let norm: PathBuf = comps.iter().collect();
                    for anc in ledger_path
                        .to_path_buf()
                        .into_boxed_path()
                        .ancestors()
                    {
                        candidates.push(anc.join(&norm));
                    }
                }
                match here {
                    Ok(b) => candidates.iter().any(|cand| {
                        fs::canonicalize(cand)
                            .map(|a| a == b)
                            .unwrap_or(false)
                    }),
                    Err(_) => false,
                }
            }
            None => false,
        };
        if !bound {
            return Err(LedgerError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the access log carries another ledger's scope",
            )));
        }
    }
    Ok(f.into_inner())
}
#[cfg(not(unix))]
fn open_access_log(log_path: &Path, _ledger_path: &Path) -> Result<File, LedgerError> {
    OpenOptions::new().create(true).append(true).open(log_path).map_err(LedgerError::Io)
}

/// The scope face the entries carry: the ledger's canonical path, so a
/// stored entry keeps meaning the same file across working-directory
/// changes and spelling differences (the round-17 receipt). The
/// display spelling rides only when canonicalization cannot answer.
fn canonical_scope(path: &Path) -> String {
    fs::canonicalize(path)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| path.display().to_string())
}


/// Verify a single ledger file. Returns the record count and the hash
/// of the last record body.
fn check(path: &Path) -> Result<(usize, String), LedgerError> {
    // the streaming walk: a ledger handed to the operator can ride any
    // size, and the check reads line by line — the memory face stays
    // O(record), never O(file) (the Greptile round-2 receipt)
    const MAX_LINE_BYTES: usize = MAX_RECORD_BYTES;
    let f = fs::File::open(path)?;
    let mut r = BufReader::new(f);
    let mut expected = String::new();
    let mut count: usize = 0;
    let mut last_body = String::new();
    loop {
        // the bounded face: one line at a time, cap-checked bite by
        // bite — a path like /dev/zero answers the parse face instead
        // of owning the machine's memory, and the memory face stays
        // O(record), never O(file)
        let mut chunk: Vec<u8> = Vec::with_capacity(8192);
        let mut hit_newline = false;
        while !hit_newline {
            let buf = r.fill_buf()?;
            if buf.is_empty() {
                break;
            }
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                chunk.extend_from_slice(&buf[..pos]);
                let consumed = pos + 1;
                r.consume(consumed);
                hit_newline = true;
            } else {
                chunk.extend_from_slice(buf);
                let taken = buf.len();
                r.consume(taken);
                if chunk.len() > MAX_LINE_BYTES {
                    // the record ceiling landed without a newline: the
                    // file carries something that is not a record
                    return Err(LedgerError::Format(count));
                }
            }
        }
        if !hit_newline {
            if chunk.is_empty() {
                break;
            }
            // the file's final line never terminated: crash mid-append
            return Err(LedgerError::TornTail);
        }
        // the record ceiling answers BOTH branches: the newline branch
        // rides the same check as the no-newline one, so the check face
        // and the append face can never disagree (the round-5 receipt)
        if chunk.len() > MAX_LINE_BYTES {
            return Err(LedgerError::Format(count));
        }
        let line = String::from_utf8_lossy(&chunk).into_owned();
        if line.is_empty() {
            // same face the in-memory walk carried: a blank line is
            // not a JSON object
            return Err(LedgerError::Format(count));
        }
        let v: Value = serde_json::from_str(&line).map_err(|_| LedgerError::Format(count))?;
        let got = v["prev"].as_str().unwrap_or_default().to_string();
        if count == 0 {
            let valid_carry = got.len() == 16 && got.chars().all(|c| c.is_ascii_hexdigit());
            if !got.is_empty() && !valid_carry {
                return Err(LedgerError::ChainBreak(0));
            }
        } else if got != expected {
            return Err(LedgerError::ChainBreak(count));
        }
        expected = trunc(&line);
        count += 1;
        last_body = line;
    }
    Ok((count, if last_body.is_empty() { String::new() } else { trunc(&last_body) }))
}

/// Log one ledger access in the adjacent append-only access log
/// (spec section 7: actor, time, scope). The entry lands before any
/// verification parse, so a tampered or torn ledger's read still
/// names its actor — the runs that matter for the audit trail. The
/// ledger file itself is touched only by the adjacent log.
pub fn log_access(path: &Path, actor: &str) -> Result<(), LedgerError> {
    if !path.exists() {
        // no ledger bytes were read: the absent path answers without
        // an entry (the same face every other read face answers)
        return Ok(());
    }
    let mut log = path.to_path_buf().into_os_string();
    log.push(".access.log");
    let entry = json!({
        "actor": actor,
        "ts": now_rfc3339(),
        "scope": canonical_scope(path),
    });
    let log_path = PathBuf::from(log);
    // the evidence face: the access entry never lands through a link
    // or into the ledger it names (the open carries O_NOFOLLOW and the
    // fd rides the ledger's own identity check - the round-6 receipt)
    let mut f = open_access_log(&log_path, path)?;
    // the re-tighten face rides the fd: a legacy world-readable log
    // re-tightens on the next access, and no pathname resolution runs
    // after the identity check (the round-7 receipt)
    tighten_opened_log(&f)?;
    // the single-write face: the entry and its newline ride ONE
    // write_all, so two concurrent logs never interleave a body and a
    // newline into a joined line the reader would refuse
    let mut line = serde_json::to_string(&entry).unwrap();
    line.push('\n');
    f.write_all(line.as_bytes())?;
    Ok(())
}

/// Verify a ledger file. Returns its record count.
pub fn verify_chain(path: &Path) -> Result<usize, LedgerError> {
    check(path).map(|(n, _)| n)
}

/// Append-only JSONL writer with the `prev`-hash chain.
pub struct LedgerWriter {
    path: PathBuf,
    /// The buffered write surface (C129/ADR-0002): the records coalesce
    /// at whole-line boundaries and land when the caller flushes at the
    /// batch boundary; ADR-0002's sync face (sync at least every five
    /// seconds, and always at process exit) rides `sync_if_due` and the
    /// writer's drop.
    file: BufWriter<File>,
    /// The ADR-0002 five-second sync window: the first append or any
    /// `sync_if_due` syncs when the window is due.
    last_sync: Option<std::time::Instant>,
    prev: String,
    count: usize,
    /// The dedupe keys the ledger already carries: the existing
    /// segments at open time, then every appended record (spec
    /// section 11: no doubled events for covered flows).
    seen_dedup: DedupWindow,
}

/// The bounded dedupe window: insertion-ordered keys with a hard cap.
/// The order rides a `VecDeque`: the eviction pops the front in O(1),
/// never a full shift of 65k entries per append.
struct DedupWindow {
    keys: std::collections::VecDeque<String>,
    set: std::collections::HashSet<String>,
    budget: usize,
}

impl DedupWindow {
    fn new(budget: usize) -> Self {
        DedupWindow {
            keys: std::collections::VecDeque::new(),
            set: std::collections::HashSet::new(),
            budget: budget.max(1),
        }
    }

    fn contains(&self, k: &str) -> bool {
        self.set.contains(k)
    }

    fn insert(&mut self, k: String) {
        if self.set.insert(k.clone()) {
            self.keys.push_back(k);
            while self.keys.len() > self.budget {
                if let Some(evicted) = self.keys.pop_front() {
                    self.set.remove(&evicted);
                }
            }
        }
    }

    fn retain_last(&mut self, keys: Vec<String>) {
        let start = keys.len().saturating_sub(self.budget);
        for k in keys[start..].iter().cloned() {
            self.insert(k);
        }
    }
}

fn dedup_keys(path: &Path) -> Vec<String> {
    /// Collect the dedupe keys one segment carries. The read streams
    /// line by line: a handed-over segment can ride any size, and the
    /// keys set stays bounded by the caller's window - the read face
    /// never costs the file's own size (the round-8 receipt)
    fn keys_of<R: std::io::BufRead>(mut r: R, out: &mut Vec<String>) {
        // the streaming key walk carries the same record ceiling the
        // check, the writer and the reader carry: a segment line past
        // the ceiling is skipped byte-bounded (the buffer never holds
        // more than the ceiling), the keys before it ride, and the
        // lines after it key normally
        let mut buf: Vec<u8> = Vec::with_capacity(8192);
        let mut discarding = false;
        loop {
            buf.clear();
            let mut line_done = false;
            let mut oversized = discarding;
            while !line_done {
                let chunk = match r.fill_buf() {
                    Ok(c) => c,
                    Err(_) => return,
                };
                if chunk.is_empty() {
                    break;
                }
                if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                    if !oversized {
                        buf.extend_from_slice(&chunk[..pos]);
                    }
                    r.consume(pos + 1);
                    line_done = true;
                    // the ceiling rides the newline branch too: a line
                    // whose completed buffer rides past it keys nothing
                    if buf.len() > MAX_RECORD_BYTES && !oversized {
                        oversized = true;
                        buf.clear();
                    }
                } else {
                    if !oversized {
                        buf.extend_from_slice(chunk);
                    }
                    let taken = chunk.len();
                    r.consume(taken);
                    if buf.len() > MAX_RECORD_BYTES {
                        oversized = true;
                        buf.clear();
                    }
                }
            }
            if !line_done {
                // EOF: the tail (keyed or discarded) answered - done
                return;
            }
            discarding = false;
            if !oversized && !buf.is_empty() {
                if let Ok(v) = serde_json::from_slice::<Value>(&buf) {
                    if let Some(k) = v["dedup"].as_str() {
                        out.push(k.to_string());
                    }
                }
            }
        }
    }
    let mut keys = Vec::new();
    // the rotated segments ride the same dedupe promise: a reopening
    // writer refuses a replay of any event an earlier segment holds
    // (`<name>.1`, `<name>.2`, ...). The closed segments load in
    // NUMERIC order first, the active file LAST: the newest keys land
    // at the window's tail, so the trim keeps what the live capture
    // wrote most recently.
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        let prefix = format!("{}.", name.to_string_lossy());
        let mut numbers: Vec<u32> = Vec::new();
        if let Ok(rd) = fs::read_dir(parent) {
            for entry in rd.flatten() {
                let rest = entry
                    .file_name()
                    .to_string_lossy()
                    .strip_prefix(&prefix)
                    .map(str::to_string)
                    .unwrap_or_default();
                if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                    numbers.push(rest.parse::<u32>().unwrap_or(0));
                }
            }
        }
        numbers.sort();
        for n in numbers {
            let seg = path.with_file_name(format!("{}{}", prefix, n));
            if let Ok(f) = fs::File::open(&seg) {
                keys_of(std::io::BufReader::new(f), &mut keys);
            }
        }
    }
    if let Ok(f) = fs::File::open(path) {
        keys_of(std::io::BufReader::new(f), &mut keys);
    }
    keys
}

impl LedgerWriter {
    /// Open for append. An existing file re-verifies first; a torn or
    /// broken chain refuses the write. The dedupe set loads from the
    /// existing segments.
    pub fn create(path: &Path) -> Result<LedgerWriter, LedgerError> {
        let budget = dedup_budget();
        Self::create_with_budget(path, budget)
    }

    /// The budget face: the same open with an explicit dedupe window.
    pub fn create_with_budget(path: &Path, budget: usize) -> Result<LedgerWriter, LedgerError> {
        let (count, prev) = if path.exists() {
            check(path)?
        } else {
            (0, String::new())
        };
        let seen_dedup_keys = dedup_keys(path);
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)?;
        let file = BufWriter::with_capacity(64 * 1024, file);
        // the privacy face: the ledger carries captured arguments and
        // results - the file rides owner-only, create or append alike
        // (spec section 4: the ledger is the operator's read surface,
        // never a shared one)
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        let mut seen_dedup = DedupWindow::new(budget);
        seen_dedup.retain_last(seen_dedup_keys);
        Ok(LedgerWriter {
            path: path.to_path_buf(),
            file,
            last_sync: None,
            prev,
            count,
            seen_dedup,
        })
    }

    /// Append one record. Injects the chain field `prev`; injects
    /// `schema_version` when the record does not carry it. A record
    /// whose `dedup` key already rides the ledger refuses: the
    /// coexistence dedupe (spec section 11), and the ledger's own
    /// count does not move.
    pub fn append(&mut self, record: &Value) -> Result<usize, LedgerError> {
        let mut line = record.clone();
        let obj = line
            .as_object_mut()
            .ok_or(LedgerError::Format(self.count))?;
        if let Some(v) = obj.get("schema_version") {
            let known = v
                .as_str()
                .map(|s| SCHEMA_VERSIONS.contains(&s))
                .unwrap_or(false);
            if !known {
                return Err(LedgerError::SchemaMismatch(self.count));
            }
        }
        if let Some(k) = obj.get("dedup").and_then(|v| v.as_str()).map(str::to_string) {
            if self.seen_dedup.contains(&k) {
                return Err(LedgerError::Duplicate(self.count));
            }
        }
        // the key ride for the seen-set insert at the append's tail
        let dedup_key = obj.get("dedup").and_then(|v| v.as_str()).map(str::to_string);
        obj.insert("prev".into(), Value::String(self.prev.clone()));
        obj.entry("schema_version")
            .or_insert_with(|| Value::String(SCHEMA_VERSION.into()));
        let body = serde_json::to_string(&line).map_err(|_| LedgerError::Format(self.count))?;
        // the write-side record ceiling: the same constant the chain
        // check carries — an oversized record never lands, so the
        // reopen face never finds a record the check refuses
        if body.len() > MAX_RECORD_BYTES {
            return Err(LedgerError::Format(self.count));
        }
        let prev_face = trunc(&body);
        // one write call: a concurrent reader (the export follow) never
        // sees a half-written record between the body and the newline
        let mut line_bytes = body.into_bytes();
        line_bytes.push(b'\n');
        self.file.write_all(&line_bytes)?;
        // C129: the flush rides the caller's batch boundary, never the
        // record — the buffer keeps whole lines, so a landing reader
        // never sees a torn record (the same face the per-record write
        // carried) and the per-record flush syscall leaves the hot path.
        self.prev = prev_face;
        self.count += 1;
        if let Some(k) = dedup_key {
            self.seen_dedup.insert(k);
        }
        Ok(self.count)
    }

    fn segment_path(&self, n: usize) -> PathBuf {
        let mut s = self.path.to_path_buf().into_os_string();
        s.push(format!(".{n}"));
        PathBuf::from(s)
    }

    /// Close the current segment to `<name>.<n>` and open a fresh
    /// segment. The fresh segment continues the chain: its first record
    /// carries the hash of the last record of the closed segment.
    /// The batch-boundary landing face (C129): the caller (the tap's
    /// drain) flushes after each batch so the export follow and the
    /// gate-side poller keep landing within a batch, never inside a
    /// torn line.
    pub fn flush_pending(&mut self) -> Result<(), LedgerError> {
        self.file.flush()?;
        Ok(())
    }

    /// The ADR-0002 sync window: syncs when five seconds have passed
    /// since the window opened, otherwise no-op. The first call opens
    /// the window without syncing (a fresh ledger holds nothing worth
    /// syncing back until at least one more window).
    pub fn sync_if_due(&mut self) -> Result<(), LedgerError> {
        self.file.flush()?;
        let now = std::time::Instant::now();
        match self.last_sync {
            None => {
                self.last_sync = Some(now);
            }
            Some(at) if now.duration_since(at) >= std::time::Duration::from_secs(5) => {
                self.file.flush()?;
                self.file
                    .get_ref()
                    .sync_all()
                    .map_err(LedgerError::Io)?;
                self.last_sync = Some(now);
            }
            Some(_) => {}
        }
        Ok(())
    }

    /// The ADR-0002 exit face: the process MUST sync at exit — the
    /// writer's drop flushes and syncs whatever the buffer holds.
    pub fn close(&mut self) -> Result<(), LedgerError> {
        self.file.flush()?;
        self.file
            .get_ref()
            .sync_all()
            .map_err(LedgerError::Io)
    }

    pub fn rotate(&mut self) -> Result<(), LedgerError> {
        self.file.flush()?;
        self.file
            .get_ref()
            .sync_all()
            .map_err(LedgerError::Io)?;
        let mut n = 1;
        let mut seg = self.segment_path(n);
        while seg.exists() {
            n += 1;
            seg = self.segment_path(n);
        }
        fs::rename(&self.path, &seg)?;
        // the privacy face rides the fresh segment too: the file holds
        // captured arguments and results (spec section 4) — a umask
        // default would land the recreated active segment world-readable
        let fresh = File::create(&self.path)?;
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(self.path.as_path(), std::fs::Permissions::from_mode(0o600))?;
        }
        self.file = BufWriter::with_capacity(64 * 1024, fresh);
        self.last_sync = None;
        Ok(())
    }
}

impl Drop for LedgerWriter {
    fn drop(&mut self) {
        // ADR-0002: sync at process exit. A sync failure in a drop
        // face cannot surface; the callers flush at the boundaries and
        // close() syncs deliberately.
        let _ = self.file.flush();
        let _ = self.file.get_ref().sync_all();
    }
}

/// Point-in-time reader with an adjacent, append-only access log.
pub struct LedgerReader {
    records: Vec<Value>,
}

impl LedgerReader {
    /// Read the ledger; log actor, time and scope to `<path>.access.log`.
    pub fn open(path: &Path, actor: &str) -> Result<LedgerReader, LedgerError> {
        // the entry lands before the read and parse: a failed read (a
        // torn, malformed, or absent ledger) still names its actor in
        // the audit trail - the same face the verify face carries
        log_access(path, actor)?;
        // the read streams line by line with the same record ceiling
        // the chain check carries: a handed-over ledger's oversized
        // line answers the parse face instead of owning the memory,
        // and the two read faces can never disagree (the round-11
        // receipt)
        let f = fs::File::open(path)?;
        let mut r = BufReader::new(f);
        let mut records: Vec<Value> = Vec::new();
        loop {
            let mut buf: Vec<u8> = Vec::with_capacity(8192);
            let mut hit_newline = false;
            while !hit_newline {
                let buf_chunk = r.fill_buf()?;
                if buf_chunk.is_empty() {
                    break;
                }
                if let Some(pos) = buf_chunk.iter().position(|&b| b == b'\n') {
                    buf.extend_from_slice(&buf_chunk[..pos]);
                    r.consume(pos + 1);
                    hit_newline = true;
                } else {
                    buf.extend_from_slice(buf_chunk);
                    let taken = buf_chunk.len();
                    r.consume(taken);
                    let idx = records.len();
                    if buf.len() > MAX_RECORD_BYTES {
                        return Err(LedgerError::Format(idx));
                    }
                }
            }
            if !hit_newline {
                if buf.is_empty() {
                    break;
                }
                return Err(LedgerError::TornTail);
            }
            if buf.len() > MAX_RECORD_BYTES {
                let idx = records.len();
                return Err(LedgerError::Format(idx));
            }
            let line = String::from_utf8_lossy(&buf).into_owned();
            if line.is_empty() {
                continue;
            }
            let v: Value =
                serde_json::from_str(&line).map_err(|_| LedgerError::Format(records.len()))?;
            records.push(v);
        }
        Ok(LedgerReader { records })
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn records(&self) -> &[Value] {
        &self.records
    }
}

/// Current UTC time as an RFC 3339 string, std-only.
pub fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days as i64);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Days-since-epoch to civil date. Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}
