// The BTF walk cell (issue #76): the collector's walker reads the LIVE
// kernel blob and answers the seven fd-table offsets the probe needs.
// The offsets face re-verifies per run against the live BTF (issue
// #76 step 3): the checked-in receipt rides kernel 7.2.12 on the
// build VM — files 1848, fdt 32, fd 8, f_inode 32,
// i_ino 64, i_sb 40, s_magic 96. The deref faces must name the
// structs the receipt carries; a moved kernel face rides a new
// receipt and the cell's face updates in the same PR that re-verify.
// Spec: [Spec §5 — Collectors and transport coverage](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#5-collectors-and-transport-coverage).

use agentpcap_collector::btf;

#[test]
fn btf_walk_answers_the_fd_chain_offsets() {
    // the blob face fails closed: a missing blob is a cell RED, not a skip
    let blob = btf::read_blob("/sys/kernel/btf/vmlinux")
        .expect("the live kernel BTF blob reads");
    let offs = btf::walk(&blob).expect("the walk answers the fd-chain offsets");
    eprintln!(
        "btf walk receipt: files={} max_fds={} fdt={} fd={} f_inode={} i_ino={} i_sb={} s_magic={}",
        offs.files, offs.max_fds, offs.fdt, offs.fd, offs.f_inode, offs.i_ino, offs.i_sb, offs.s_magic
    );
    assert_eq!(offs.files, 1848, "task_struct.files rides 1848 on this BTF");
    assert_eq!(offs.max_fds, 0, "fdtable.max_fds rides 0 on this BTF");
    assert_eq!(offs.fdt, 32, "files_struct.fdt rides 32");
    assert_eq!(offs.fd, 8, "fdtable.fd rides 8");
    assert_eq!(offs.f_inode, 32, "file.f_inode rides 32");
    assert_eq!(offs.i_ino, 64, "inode.i_ino rides 64");
    assert_eq!(offs.i_sb, 40, "inode.i_sb rides 40");
    assert_eq!(offs.s_magic, 96, "super_block.s_magic rides 96");
}

#[test]
fn btf_walk_fails_closed_on_a_broken_face() {
    // the falsification face: a blob that truncates the header, and a
    // blob that corrupts a kind, both abort the walk
    let blob = btf::read_blob("/sys/kernel/btf/vmlinux")
        .expect("the live kernel BTF blob reads");
    assert!(btf::walk(&blob[0..16]).is_err(), "a truncated header aborts");
    assert!(btf::walk(&blob[0..64]).is_err(), "a truncated type face aborts");
    // magic face: flip the magic bytes and the walk aborts
    let mut bad = blob.clone();
    bad[0] = 0x00;
    assert!(btf::walk(&bad).is_err(), "a bad magic aborts");
    // kind face: an unknown-kind entry aborts before the offsets.
    // Byte 31 rides the first type's kind bits: 0xff there = kind 31.
    let mut bad2 = blob.clone();
    bad2[31] = 0xff;
    assert!(btf::walk(&bad2).is_err(), "an unknown kind aborts");
    // name face: a type name_off landing mid-string aborts. Byte 27
    // rides the first type's name_off low byte: 0x01 there = one byte
    // past the block start, never a string start.
    let mut bad3 = blob.clone();
    bad3[27] = 0x01;
    assert!(btf::walk(&bad3).is_err(), "a mid-string name aborts");
}
