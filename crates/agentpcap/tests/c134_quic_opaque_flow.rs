// C134 — the QUIC opaque-flow CLI cell ([Spec §5 — Collectors and transport coverage](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#5-collectors-and-transport-coverage).
// The linked section carries "QUIC and HTTP/3 (SHOULD): opaque-mode flow
// records with transport features only." The cell drives a REAL QUIC
// exchange (an aioquic server and client over UDP, RFC 9000 stack) and
// asserts the ledger rows answer `transport: quic` with the long-header
// version face and no encrypted body: the opaque rebuild, transport
// features only.
// Cell ledger: tests/matrix/LEDGER.md.
// Fixture: eval/fixtures/mcp-quic.py.

use std::process::{Command, Stdio};
use std::time::Duration;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_agentpcap"))
}

#[test]
#[ignore = "BPF probe cell: rides the root battery on the build VM"]
fn c134_quic_flow_answers_transparent_transport() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let fx = dir.path().join("fx");
    std::fs::create_dir_all(&fx).unwrap();
    let cert = fx.join("quic-cert.pem");
    let key = fx.join("quic-key.pem");
    let gen = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            cert.to_str().unwrap(),
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=lab",
        ])
        .stderr(Stdio::null())
        .status()
        .expect("openssl spawns");
    assert!(gen.success(), "the cert chain generates");

    // the fixture rides a private per-run dir
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../eval/fixtures/mcp-quic.py");
    let tmp_fixture = fx.join("agentpcap-c134-quic.py");
    std::fs::copy(fixture.canonicalize().expect("the fixture ships"), &tmp_fixture)
        .expect("the fixture copies");

    let mut tap = bin()
        .args(["tap", "--ledger"])
        .arg(&ledger)
        .arg("--duration")
        .arg("9")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("agentpcap binary");

    std::thread::sleep(Duration::from_millis(1200));

    // the aioquic wheel rides the invoking user's home when the cell
    // runs as root — probe once, and build BOTH roles from the same
    // selected interpreter: a fallback face that leaves the client on
    // the bare interpreter fails the same import that triggered it
    // the fallback user face: the invoker rides $SUDO_USER when the
    // cell runs under sudo, and no personal account is assumed — no
    // nameable user means the bare-interpreter probe is the only face
    let user = std::env::var("SUDO_USER").unwrap_or_default();
    let mut py = Command::new("python3");
    let probe = Command::new("python3")
        .arg("-c")
        .arg("import aioquic")
        .stderr(Stdio::null())
        .status();
    let probe_ok = probe.map(|s| s.success()).unwrap_or(false);
    if !probe_ok {
        let probe2 = if user.is_empty() {
            probe_ok
        } else {
            Command::new("sudo")
                .args(["-u", &user, "python3"])
                .arg("-c")
                .arg("import aioquic")
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        };
        if !probe2 {
            eprintln!(
                "aioquic unavailable for the fixture face — the QUIC cell skips"
            );
            // the spawned tap rides no exchange: end it cleanly on
            // the skip path so the child never outlives the cell
            tap.kill().ok();
            tap.wait().ok();
            return;
        }
        py = Command::new("sudo");
        py.args(["-u", &user, "python3"]);
    }
    // the fallback face's file access: the per-run directory rides
    // root-owned (the tempfile face) — grant the selected user read
    // access to the fixture, the cert chain, and the run directory so
    // the exchange can start; the ledger's own 0600 face never widens
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fx, std::fs::Permissions::from_mode(0o755)).ok();
        let file_perm = std::fs::Permissions::from_mode(0o644);
        std::fs::set_permissions(&tmp_fixture, file_perm.clone()).ok();
        std::fs::set_permissions(&cert, file_perm.clone()).ok();
        std::fs::set_permissions(&key, file_perm).ok();
    }
    let mut server_py = Command::new(py.get_program());
    server_py.args(py.get_args());
    let mut client_py = Command::new(py.get_program());
    client_py.args(py.get_args());

    let mut server = server_py
        .args([
            "-u",
            tmp_fixture.to_str().unwrap(),
            "server",
            "48751",
            cert.to_str().unwrap(),
            key.to_str().unwrap(),
        ])
        .stderr(Stdio::null())
        .spawn()
        .expect("the aioquic server spawns");
    // the server's cert load rides slower than one heartbeat
    std::thread::sleep(Duration::from_millis(2000));

    let client_status = client_py
        .args(["-u", tmp_fixture.to_str().unwrap(), "client", "48751", "c134-run"])
        .stderr(Stdio::null())
        .status()
        .expect("the aioquic client spawns");
    assert!(client_status.success(), "the QUIC exchange completes");

    server.kill().ok();
    server.wait().ok();
    let ts = tap.wait().expect("tap exits at its deadline");
    assert!(ts.success(), "the tap ends clean");

    // the ledger face: at least one row answers `transport: quic` for
    // THIS run's exchange (the endpoint faces carry 127.0.0.1:48751),
    // the row carries the version face with the opaque mode and NO
    // payload key — transport features only
    let reader = agentpcap_ledger::LedgerReader::open(&ledger, "c134.reader")
        .expect("the ledger reads");
    let quic_rows: Vec<&serde_json::Value> = reader
        .records()
        .iter()
        .filter(|r| r["transport"].as_str() == Some("quic"))
        .filter(|r| {
            r["evidence"]
                .as_array()
                .map(|ev| {
                    ev.iter().any(|x| {
                        x.as_str().unwrap_or_default().contains("48751")
                    })
                })
                .unwrap_or(false)
        })
        .collect();
    assert!(
        !quic_rows.is_empty(),
        "this run's QUIC face rides the ledger as transport quic"
    );
    for r in &quic_rows {
        let ev = r["evidence"].as_array().expect("evidence rides");
        assert!(
            ev.iter()
                .any(|x| x.as_str().unwrap_or_default().starts_with("quic-face:")),
            "the version face rides: {r}"
        );
        assert!(
            ev.iter().any(|x| x.as_str() == Some("opaque-flow")),
            "the opaque-flow face rides: {r}"
        );
        assert_eq!(
            r["mode"].as_str(),
            Some("opaque"),
            "the flow row rides opaque regardless of the run's capture mode"
        );
        assert!(
            r.get("payload").is_none(),
            "transport features only — the encrypted body never rides: {r}"
        );
    }
}
