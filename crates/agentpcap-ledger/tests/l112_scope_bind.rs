use std::io::Write as _;
// L112 — the scope-bind regression cells (`tests/matrix/LEDGER.md`,
// the C020 lane).
// The access log's entries carry the ledger's canonical path, so the
// bind face survives working-directory changes for directory-component
// and absolute spellings: a stored entry written under one of those
// spellings stays healthy through a run from another cwd, and a log
// bound to another ledger's path refuses with the planted file
// byte-identical. A bare-name spelling binds only through the spelling
// as written — the narrowed face rides the two bare-name cells below.
// Spec: [Spec §7 — The flow ledger](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#7-the-flow-ledger).
// Cell ledger: tests/matrix/LEDGER.md.

use agentpcap_ledger::{log_access, LedgerWriter};
use serde_json::json;

struct CwdGuard(std::path::PathBuf);
impl CwdGuard {
    fn set(p: &std::path::Path) -> Self {
        let back = std::env::current_dir().unwrap();
        std::env::set_current_dir(p).unwrap();
        CwdGuard(back)
    }
}
impl Drop for CwdGuard {
    fn drop(&mut self) {
        std::env::set_current_dir(&self.0).unwrap();
    }
}

#[test]
fn l112_scope_bind_survives_a_cwd_change() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init"})).unwrap();
    drop(w);

    // the first run stores its entry from the ledger's own directory
    // (the stored scope = the canonical path)
    log_access(&ledger, "agentpcap.first").unwrap();
    let log = dir.path().join("ledger.jsonl.access.log");
    let first = std::fs::read_to_string(&log).unwrap();
    assert!(
        first.contains("\"agentpcap.first\""),
        "the first entry lands: {first}"
    );

    // a later run chdirs elsewhere and spells the ledger through its
    // parent: the canonical bind ties both sides and the read rides
    let guard = CwdGuard::set(std::path::Path::new("/"));
    log_access(&ledger, "agentpcap.verify")
        .expect("the cwd-changed run appends through the canonical bind");
    drop(guard);

    let text = std::fs::read_to_string(&log).unwrap();
    assert!(
        text.contains("\"agentpcap.verify\""),
        "the cwd-changed run's entry rides the same log: {text}"
    );

    // the ledger still chains
    assert!(matches!(agentpcap_ledger::verify_chain(&ledger), Ok(1)));
}

#[test]
fn l112_foreign_scope_stays_refused() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init"})).unwrap();
    drop(w);

    // a foreign log binds another ledger's canonical path: refuse
    // with the planted file byte-identical
    let log = dir.path().join("ledger.jsonl.access.log");
    std::fs::write(
        &log,
        "{\"actor\":\"agentpcap.report\",\"scope\":\"/elsewhere/ledger.jsonl\",\"ts\":\"2026-12-01T00:00:00Z\"}\n",
    )
    .unwrap();
    let before = std::fs::read(&log).unwrap();
    match log_access(&ledger, "agentpcap.verify") {
        Err(agentpcap_ledger::LedgerError::Io(e)) => {
            assert!(
                format!("{e}").contains("another ledger's scope"),
                "the foreign-scope face names itself: {e}"
            );
        }
        other => panic!("a foreign-scope log refuses the append: {other:?}"),
    }
    assert_eq!(before, std::fs::read(&log).unwrap());
}

#[test]
fn l112_bare_name_scope_binds_as_written_only() {
    use agentpcap_ledger::{log_access, LedgerReader, LedgerWriter, verify_chain};

    // the narrowed face: a bare stored scope ("ledger.jsonl") carries
    // no ledger identity, so it binds only when the spelling as
    // written resolves to this ledger. From the ledger's own
    // directory the older log binds; from any other cwd the bind
    // refuses — a parent/ancestor tie on a bare name would accept a
    // foreign log planted beside every same-named ledger on the host.
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init"})).unwrap();
    drop(w);

    let log = dir.path().join("ledger.jsonl.access.log");
    std::fs::write(
        &log,
        "{\"actor\":\"agentpcap.report\",\"scope\":\"ledger.jsonl\",\"ts\":\"2026-12-01T00:00:00Z\"}\n",
    )
    .unwrap();

    // face 1: the run's cwd IS the ledger's directory — the spelling
    // as written resolves to the ledger, the older log binds, and the
    // access entry appends
    {
        let guard = CwdGuard::set(dir.path());
        log_access(&ledger, "agentpcap.verify")
            .expect("the bare scope binds beside its ledger");
        drop(guard);
    }
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(text.contains("\"agentpcap.verify\""), "the entry rides: {text}");

    // face 2: the run rides in from another cwd — the bare spelling
    // refuses there (fail-closed: the stored scope carries no
    // identity), and the log stays byte-identical
    let before = std::fs::read(&log).unwrap();
    {
        let guard = CwdGuard::set(std::path::Path::new("/"));
        match log_access(&ledger, "agentpcap.verify") {
            Err(agentpcap_ledger::LedgerError::Io(e)) => {
                assert!(
                    format!("{e}").contains("another ledger's scope"),
                    "the narrowed face names itself: {e}"
                );
            }
            other => panic!("a bare scope refuses from another cwd: {other:?}"),
        }
        drop(guard);
    }
    assert_eq!(
        before,
        std::fs::read(&log).unwrap(),
        "the log stays byte-identical across the refusal"
    );
    assert!(matches!(verify_chain(&ledger), Ok(1)));
    // the reader face rides beside the ledger too: the bare-name log
    // binds through the spelling as written from the ledger's own cwd
    {
        let guard = CwdGuard::set(dir.path());
        let reader = LedgerReader::open(&ledger, "l112.reader").unwrap();
        assert_eq!(reader.len(), 1);
        drop(guard);
    }
}

#[test]
fn l112_spliced_giant_line_refuses_at_every_gate() {
    use agentpcap_ledger::LedgerError;

    // the spliced segment's reachable face: a hand-spliced giant line
    // routes through the chain check at every gated face - verify, the
    // writer's check-gated reopen, and the reader - and each answers
    // the same parse face. The dedupe key walk carries the ceiling
    // behind those gates as defense in depth
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init", "dedup": "one", "blob": "k"})).unwrap();
    w.append(&json!({"event": "init", "dedup": "two", "blob": "k"})).unwrap();
    drop(w);

    let text = std::fs::read_to_string(&ledger).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let giant = "x".repeat(agentpcap_ledger::MAX_RECORD_BYTES + 10);
    let spliced = format!(
        "{}\n{{\"event\":\"giant\",\"dedup\":\"giant-dedupe\",\"blob\":\"{}\"}}\n{}\n",
        lines[0], giant, lines[1]
    );
    std::fs::write(&ledger, &spliced).unwrap();

    assert!(
        matches!(
            agentpcap_ledger::verify_chain(&ledger),
            Err(LedgerError::Format(1))
        ),
        "verify answers the parse face on the giant line"
    );
    assert!(
        matches!(
            LedgerWriter::create(&ledger),
            Err(LedgerError::Format(1))
        ),
        "the reopen refuses the giant line at the check gate"
    );
    assert!(
        matches!(
            agentpcap_ledger::LedgerReader::open(&ledger, "l112.reader"),
            Err(LedgerError::Format(1))
        ),
        "the reader refuses the giant line at the parse gate"
    );
}

#[test]
fn l112_long_scope_entry_stays_readable() {
    use agentpcap_ledger::{log_access, LedgerWriter};

    // the entry-window face: an entry whose scope name rides past the
    // old 4 KiB head still parses on later reads - the head reads the
    // WHOLE first line within the 64 KiB window
    // the deep tree outlives the test's own tempdir: the tempdir drops
    // with the test, the deep tree rides the OS temp root and clears on
    // the VM's next cleanup
    let base = tempfile::tempdir().unwrap().keep();
    let mut deep = base.clone();
    // the path rides just under the kernel's PATH_MAX: the scope
    // entry's own line crosses the old 4 KiB head, so the window face
    // answers where the truncation face used to block
    let segment = "d".repeat(209);
    for _ in 0..19 {
        deep = deep.join(segment.clone());
    }
    std::fs::create_dir_all(&deep).unwrap();
    let ledger = deep.join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init"})).unwrap();
    drop(w);

    // the first access writes the entry with the long canonical scope
    log_access(&ledger, "agentpcap.first").unwrap();
    let log = deep.join("ledger.jsonl.access.log");
    let first_text = std::fs::read_to_string(&log).unwrap();
    assert!(
        first_text.contains("agentpcap.first"),
        "the long-scope entry lands"
    );

    // the later faces parse the long entry and append past it
    log_access(&ledger, "agentpcap.verify").unwrap();
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(
        text.contains("agentpcap.verify"),
        "the later entry rides past the long scope: {text}"
    );
    assert!(matches!(agentpcap_ledger::verify_chain(&ledger), Ok(1)));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn l112_rotated_giant_line_skips_bounded() {
    use agentpcap_ledger::LedgerWriter;

    // the rotated-segment face: a rotated segment never passes the
    // chain check, so the dedupe key walk is its own gate - a giant
    // line past the ceiling in a rotated segment keys nothing, and the
    // real keys before and after it ride (the reviewer's round-19
    // receipt: a rotated line of MAX+1 bytes previously keyed through
    // the newline branch)
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let seg = dir.path().join("ledger.jsonl.1");

    // the active ledger: one record, healthy, chains through the gate
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "active", "dedup": "active-key"})).unwrap();
    drop(w);

    // the rotated segment: a real key, then the giant past-the-ceiling
    // line, then another real key
    std::fs::write(
        &seg,
        format!(
            "{{\"event\":\"rotated-a\",\"dedup\":\"rotated-a\",\"prev\":\"\"}}\n{{\"event\":\"giant\",\"dedup\":\"giant-key\",\"blob\":\"{}\"}}\n{{\"event\":\"rotated-b\",\"dedup\":\"rotated-b\",\"prev\":\"\"}}\n",
            "x".repeat(agentpcap_ledger::MAX_RECORD_BYTES + 1)
        ),
    )
    .unwrap();

    // the reopen rides the healthy active ledger; the dedupe walk
    // skips the giant line and carries the real rotated keys
    let mut w2 = LedgerWriter::create(&ledger).unwrap();
    assert!(
        w2.append(&json!({"event": "third", "dedup": "third-key"})).is_ok(),
        "the third record lands after the walked segments"
    );
    drop(w2);

    // the reader face: the active ledger still answers its rows
    let reader = agentpcap_ledger::LedgerReader::open(&ledger, "l112.reader").unwrap();
    assert_eq!(reader.len(), 2, "the active ledger keeps its rows");
}

#[test]
fn l112_stored_directory_scope_survives_a_cwd_change() {
    use agentpcap_ledger::{log_access, LedgerWriter};

    // the upgrade face: an older build stored the scope WITH its
    // directory component ("out/ledger.jsonl", relative to that run's
    // cwd) — a later run from another cwd using the absolute path
    // binds through the stored scope's file name, and the read rides
    // instead of blocking the healthy ledger
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("out");
    std::fs::create_dir_all(&sub).unwrap();
    let ledger = sub.join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init"})).unwrap();
    drop(w);

    // the older build's entry: the relative directory scope
    let log = sub.join("ledger.jsonl.access.log");
    let mut f = std::fs::File::create(&log).unwrap();
    writeln!(f, "{{\"actor\":\"agentpcap.report\",\"scope\":\"out/ledger.jsonl\",\"ts\":\"2026-12-01T00:00:00Z\"}}").unwrap();
    drop(f);

    // the later run rides from the root with the absolute path
    let guard = CwdGuard::set(std::path::Path::new("/"));
    log_access(&ledger, "agentpcap.verify").expect("the directory scope binds");
    drop(guard);

    let text = std::fs::read_to_string(&log).unwrap();
    assert!(text.contains("agentpcap.verify"), "the read rides: {text}");
    assert!(matches!(agentpcap_ledger::verify_chain(&ledger), Ok(1)));
}

#[test]
fn l112_bare_name_foreign_log_stays_refused() {
    use agentpcap_ledger::{log_access, LedgerWriter};

    // the bind-safety face: a stored bare scope ("ledger.jsonl")
    // carries no ledger identity — a foreign log written for a
    // DIFFERENT ledger, planted beside a same-named ledger, would tie
    // under a parent/ancestor bind and silently accept the append.
    // Fail-closed refuses it, and the plant stays byte-identical.
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init"})).unwrap();
    drop(w);

    // the planted foreign log: a REAL entry shape whose stored scope
    // is a bare name, as an older build wrote from the ledger's own
    // directory on another host
    let log = dir.path().join("ledger.jsonl.access.log");
    std::fs::write(
        &log,
        "{\"actor\":\"agentpcap.report\",\"scope\":\"ledger.jsonl\",\"ts\":\"2026-12-01T00:00:00Z\"}\n",
    )
    .unwrap();
    let before = std::fs::read(&log).unwrap();

    // the cell cwd is the crate directory, where no ledger.jsonl
    // exists — the bare spelling resolves nowhere, and the bind
    // refuses instead of tying the ledger beside it
    match log_access(&ledger, "agentpcap.verify") {
        Err(agentpcap_ledger::LedgerError::Io(e)) => {
            assert!(
                format!("{e}").contains("another ledger's scope"),
                "the bare-name face names itself: {e}"
            );
        }
        other => panic!("a foreign same-named log refuses the append: {other:?}"),
    }
    assert_eq!(before, std::fs::read(&log).unwrap(), "byte-identical");
}

#[test]
fn l112_dot_prefix_foreign_log_stays_refused() {
    use agentpcap_ledger::{log_access, LedgerWriter};

    // the spelling face: a lexical parent() call counts
    // ./ledger.jsonl (parent `.`) as a directory-component scope, and
    // the canonicalized ancestor candidates then tie the ledger
    // beside it — the two-character spelling restores the bare-name
    // bind the component gate closed. Fold the dot components FIRST:
    // a scope that normalizes to a bare name carries no ledger
    // identity and binds only through its spelling as written.
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init"})).unwrap();
    drop(w);

    let log = dir.path().join("ledger.jsonl.access.log");
    std::fs::write(
        &log,
        "{\"actor\":\"agentpcap.report\",\"scope\":\"./ledger.jsonl\",\"ts\":\"2026-12-01T00:00:00Z\"}\n",
    )
    .unwrap();
    let before = std::fs::read(&log).unwrap();
    match log_access(&ledger, "agentpcap.verify") {
        Err(agentpcap_ledger::LedgerError::Io(e)) => {
            assert!(
                format!("{e}").contains("another ledger's scope"),
                "the dot-prefix face names itself: {e}"
            );
        }
        other => panic!("a dot-prefix foreign log refuses the append: {other:?}"),
    }
    assert_eq!(before, std::fs::read(&log).unwrap(), "byte-identical");
}

#[test]
fn l112_dot_component_upgrade_still_binds() {
    use agentpcap_ledger::{log_access, LedgerWriter};

    // the surviving upgrade face under the normalized spelling: an
    // older build ran from the ledger's parent directory and stored
    // ./out/ledger.jsonl — folding the leading dot gives out/ledger.jsonl,
    // a two-component scope, and the ancestor walk ties the ledger at
    // the directory above out/ from ANY cwd.
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("out").join("ledger.jsonl");
    std::fs::create_dir_all(ledger.parent().unwrap()).unwrap();
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init"})).unwrap();
    drop(w);

    let log = ledger.parent().unwrap().join("ledger.jsonl.access.log");
    std::fs::write(
        &log,
        "{\"actor\":\"agentpcap.report\",\"scope\":\"./out/ledger.jsonl\",\"ts\":\"2026-12-01T00:00:00Z\"}\n",
    )
    .unwrap();

    let guard = CwdGuard::set(std::path::Path::new("/"));
    log_access(&ledger, "agentpcap.verify")
        .expect("the dot-component upgrade face binds from any cwd");
    drop(guard);
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(text.contains("\"agentpcap.verify\""), "the entry rides: {text}");
}

#[test]
fn l112_parent_dir_scope_binds_as_written_only() {
    // the symlink face: a fold is purely lexical — `a/../out/ledger.jsonl`
    // folds to `out/ledger.jsonl` and ties THIS ledger, while the file
    // system resolves `a/..` through the symlink into the foreign
    // directory's face (the log was written for THAT ledger). Any scope
    // carrying a `..` component takes the as-written-only face: it
    // binds where the spelling resolves, never through a fold.
    let dir = tempfile::tempdir().unwrap();

    // the foreign estate: a SEPARATE directory tree with its own real
    // ledger at foreign/child/out — a wrong bind would accept the
    // append for THAT ledger, never this one
    let foreign_root = dir.path().join("foreign");
    let child = foreign_root.join("child");
    std::fs::create_dir_all(child.join("out")).unwrap();
    let foreign_ledger = child.join("out").join("ledger.jsonl");
    let mut w = LedgerWriter::create(&foreign_ledger).unwrap();
    w.append(&json!({"event": "foreign-init"})).unwrap();
    drop(w);

    // THIS ledger: <dir>/out/ledger.jsonl
    let ledger = dir.path().join("out").join("ledger.jsonl");
    std::fs::create_dir_all(ledger.parent().unwrap()).unwrap();
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init"})).unwrap();
    drop(w);

    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&child, &link).expect("the symlink rides");

    // the planted log beside THIS ledger: a real entry shape whose
    // stored scope rides the symlinked `..` — the fold would tie THIS
    // ledger
    let log = ledger.parent().unwrap().join("ledger.jsonl.access.log");
    std::fs::write(
        &log,
        "{\"actor\":\"agentpcap.report\",\"scope\":\"link/../out/ledger.jsonl\",\"ts\":\"2026-12-01T00:00:00Z\"}\n",
    )
    .unwrap();
    let before = std::fs::read(&log).unwrap();

    // the run rides FROM <dir>: the spelling as written resolves
    // kernel-side through the symlink — <dir>/link/.. = <dir>/foreign,
    // and <dir>/foreign/out/ledger.jsonl = the REAL foreign ledger. It
    // never ties <dir>/out, so the bind refuses and the plant stays
    // byte-identical — while the lexical fold would have named
    // <dir>/out/ledger.jsonl and accepted the append
    {
        let guard = CwdGuard::set(dir.path());
        match agentpcap_ledger::log_access(&ledger, "agentpcap.verify") {
            Err(agentpcap_ledger::LedgerError::Io(e)) => {
                assert!(
                    format!("{e}").contains("another ledger's scope"),
                    "the symlink face names itself: {e}"
                );
            }
            other => panic!(
                "a symlinked parent-dir scope binds through the fold: {other:?}"
            ),
        }
        drop(guard);
    }
    assert_eq!(before, std::fs::read(&log).unwrap(), "byte-identical");
}
