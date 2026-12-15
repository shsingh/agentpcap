// P115 — the in-probe fd face (issue #76, ADR-0011): the probe reads
// the writer's fd table in-kernel and stamps the wire with the pipe
// channel inode + pipefs magic, so a writer that dies inside the pop
// window still names its channel. The cell rides ONE real pipe write
// after the calibration face: the test owns the pipe and holds BOTH
// ends open through the window, then closes them (the writer-exit
// face the /proc walk could never survive).
// Spec: [Spec §5 — Collectors and transport coverage](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#5-collectors-and-transport-coverage).
//
// Cell ledger: tests/matrix/LEDGER.md.

#[test]
fn p115_the_probe_stamps_the_pipe_channel_on_the_wire() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("p115.jsonl");

    let mut tap = std::process::Command::new(env!("CARGO_BIN_EXE_agentpcap"))
        .args(["tap", "--ledger", ledger.to_str().unwrap(), "--duration", "6"])
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::OpenOptions::new().create_new(true).write(true).open(dir.path().join("tap.log")).unwrap())
        .spawn()
        .expect("the tap spawns");

    // the calibration face rides out before the first frame
    std::thread::sleep(std::time::Duration::from_millis(1500));

    // the test owns the pipe: one real anonymous pipe, both ends held
    // through the tap's window, the frame written once
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "the pipe opens");
    let (r_fd, w_fd) = (fds[0], fds[1]);
    let frame = br#"{"jsonrpc":"2.0","id":77,"method":"tools/list","params":{"seed":"wire-A"}}"#;
    let mut buf = frame.to_vec();
    buf.push(b'\n');
    let written = unsafe { libc::write(w_fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
    assert_eq!(written, buf.len() as isize, "the frame writes");

    // hold BOTH ends through the drain window, then close: the
    // writer-death face the /proc walk could never survive
    std::thread::sleep(std::time::Duration::from_millis(2200));
    unsafe { libc::close(w_fd) };
    unsafe { libc::close(r_fd) };

    let status = tap.wait().expect("the tap waits");
    assert!(status.success(), "the tap exits clean");

    let raw = std::fs::read(&ledger).unwrap_or_default();
    let text = String::from_utf8_lossy(&raw);
    eprintln!("p115 receipt rows: {}", text.lines().count());
    let mut found = false;
    for line in text.lines() {
        if !line.contains("wire-A") {
            continue;
        }
        found = true;
        eprintln!("p115 receipt: {}", &line[..line.len().min(300)]);
        let obj: serde_json::Value = serde_json::from_str(line).expect("the record is JSON");
        let evidence = obj["evidence"].as_array().cloned().unwrap_or_default();
        let unresolved = evidence.iter().any(|e| {
            e.as_str().unwrap_or_default().contains("fd-unresolved-at-pop")
        });
        assert!(
            !unresolved,
            "the wire face carries no unresolved evidence: {line}"
        );
        let channel = obj["peer"]
            .as_str()
            .unwrap_or_default()
            .starts_with("pipe:");
        assert!(channel, "the row keys the wire's channel face: {line}");
        // the stamp face (greptile PR#124): the row carries the wire-fd-stamp
        // evidence so the cell separates the in-probe stamp from the /proc
        // fallback — a missing stamp cannot pass this assert
        let stamped = evidence
            .iter()
            .any(|e| e.as_str().unwrap_or_default() == "wire-fd-stamp");
        assert!(stamped, "the row carries the wire-fd-stamp face: {line}");
    }
    assert!(found, "the marker frame rides the ledger: {text}");
}
