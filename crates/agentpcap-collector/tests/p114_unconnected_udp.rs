// P114 — the unconnected-UDP face ([#156](https://github.com/shsingh/
// agentpcap/issues/156) review round): a QUIC server rides sendto and
// recvfrom on a socket with no connected peer, so the wildcard remote
// (`0.0.0.0:0`) must not skip the row — the socket's UDP type rides
// separately from the peer lookup, the transport stays `udp`, and the
// QUIC detection runs without a connected peer. The TCP listener face
// keeps its skip (a listener names no connection).
// Spec: [Spec §5 — Collectors and transport coverage](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#5-collectors-and-transport-coverage).

use agentpcap_collector::resolve_socket_peer;
use std::net::UdpSocket;

#[test]
fn p114_the_unconnected_udp_socket_keeps_the_listener_skip() {
    // the ADR-0005 face the #156 round confirmed: a wildcard-remote row
    // names no connection, so the PEER resolution skips — treating it
    // as a resolved peer broke UDP request/reply pairing (the request
    // resolved to the server's local end, the reply resolved remote
    // 0.0.0.0:0, and the faces cannot match). The QUIC flow row rides
    // through this skip at the drain, keyed on the payload's own
    // long-header face (the spec section 5 SHOULD), never on a resolved
    // peer.
    let sock = UdpSocket::bind("127.0.0.1:0").expect("the socket binds");
    let local = sock.local_addr().expect("the local face");
    let pid = std::process::id();

    // the socket's inode: /proc/<pid>/net/udp carries the row whose
    // local port matches and whose remote rides the wildcard face
    let net = std::fs::read_to_string(format!("/proc/{pid}/net/udp"))
        .expect("the udp table reads");
    let mut inode = None;
    for line in net.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let port = u16::from_str_radix(cols[1].split(':').nth(1).unwrap_or(""), 16).unwrap_or(0);
        if port == local.port() && cols[2].ends_with(":0000") {
            inode = cols[9].parse::<u64>().ok();
            break;
        }
    }
    let inode = inode.expect("the unconnected socket's row rides the table");
    let fd = (3..64).find(|fd| {
        std::fs::read_link(format!("/proc/{pid}/fd/{fd}"))
            .map(|l| {
                l.to_string_lossy()
                    .contains(&format!("socket:[{inode}]"))
            })
            .unwrap_or(false)
    });
    let fd = match fd {
        Some(fd) => fd,
        None => panic!(
            "the cell's own fd carries the matched inode {inode} — the walk face broke"
        ),
    };

    // the PEER face skips the wildcard-remote row: the resolver answers
    // None, and the QUIC flow rides the drain's payload key — the row
    // never claims a connection it cannot name
    assert!(
        resolve_socket_peer(pid, fd).is_none(),
        "the wildcard-remote row skips the peer face (ADR-0005)"
    );
}

#[test]
fn p114_the_connected_udp_face_still_resolves() {
    let a = UdpSocket::bind("127.0.0.1:0").expect("the socket binds");
    let b = UdpSocket::bind("127.0.0.1:0").expect("the socket binds");
    a.connect(b.local_addr().unwrap()).expect("the connect face");
    let local = a.local_addr().expect("the local face");
    let pid = std::process::id();

    let net = std::fs::read_to_string(format!("/proc/{pid}/net/udp"))
        .expect("the udp table reads");
    let mut inode = None;
    for line in net.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let port = u16::from_str_radix(cols[1].split(':').nth(1).unwrap_or(""), 16).unwrap_or(0);
        if port == local.port() {
            inode = cols[9].parse::<u64>().ok();
            break;
        }
    }
    let inode = inode.expect("the connected socket's row rides the table");
    let fd = (3..64).find(|fd| {
        std::fs::read_link(format!("/proc/{pid}/fd/{fd}"))
            .map(|l| {
                l.to_string_lossy()
                    .contains(&format!("socket:[{inode}]"))
            })
            .unwrap_or(false)
    });
    let fd = match fd {
        Some(fd) => fd,
        None => panic!("the connected socket's fd rides"),
    };
    let peer = resolve_socket_peer(pid, fd)
        .expect("the connected UDP face still resolves");
    assert_eq!(peer.transport, "udp");
    assert!(
        !peer.peer.contains("unconnected"),
        "the connected face keeps its pair"
    );
}
