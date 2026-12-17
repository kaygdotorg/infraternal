//! Measure the heap bytes of one roster state copy at a given roster size
//! (#951).
//!
//! Run in release: `cargo run --release -p infraternal-roster --example roster_state_bytes -- 10 200`.
//! The arguments are machine counts (default `10 200`).
//!
//! A verifier hands readers a shared view of its state. When it applies a
//! change while a reader still holds one, it copies the whole state first.
//! This program measures exactly that copy: it builds a real signed roster
//! with `N` machines (an empty genesis, then one signed `AddMachine` change
//! per machine, #1134), verifies it, and makes `Arc::new(state.clone())`
//! copies. The machine records are shared between copies, so the number is
//! the maps and indexes a copy repeats, plus the state struct itself.
//!
//! The crate forbids unsafe code, so there is no counting allocator. The
//! program reads `Private_Clean + Private_Dirty` from
//! `/proc/self/smaps_rollup` (Linux only) instead. It holds 1,000 copies
//! first, which uses up memory the allocator could reuse from building the
//! roster. It then keeps adding copies until its private memory has grown by
//! at least 256 MiB, and reports that growth divided by the copies added.
//! The allocator grows its heap in steps of a few MiB, so a small batch reads
//! as a whole number of steps; past 256 MiB one step is under 2% of the
//! reading. That includes the allocator's own overhead per copy, which is
//! what a held copy really costs.
//!
//! Each size is measured twice: every machine with a mesh IPv4 address only,
//! and every machine with both an IPv4 and an IPv6 address, since the mesh
//! address indexes hold one entry per address. Each case runs in a fresh
//! child process, so no case reuses memory another one freed. The output is
//! one CSV row per case, with the copies held and the growth measured so the
//! resolution shows. It builds the roster with the `test_support` chain
//! helper (#1134), so a before-and-after comparison against a revision older
//! than that helper needs this file's earlier version there.

#![allow(clippy::unwrap_used)]

use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use infraternal_roster::test_support::genesis_then_machines;
use infraternal_roster::{
    AccountId, CompositeKey, DeploymentId, InstallMode, InstallationId, LocalAdminKey, MachineKind,
    MachineRecord, RoleKey, RosterState,
};

/// Copies held before measuring, so memory left free by building the
/// roster is used up first.
const WARM_UP: usize = 1_000;

/// Copies added between two readings of private memory.
const STEP: usize = 1_000;

/// The growth to reach before dividing, in KiB (256 MiB): large enough that
/// one heap step of the allocator is a small part of the reading.
const GROWTH_KIB: u64 = 256 * 1024;

/// The most copies one case holds. The list of them is reserved up front so
/// its own growth is not counted; only the 8-byte pointer each held copy adds
/// to it is. Reaching this cap means the growth target was never met.
const MAX_COPIES: usize = 2_000_000;

/// Default machine counts: a small deployment and a large one.
const SIZES: [usize; 2] = [10, 200];

/// Print one CSV row per machine count and address case. Called as
/// `--case <machines> <v4|v4+v6>`, it measures that one case and prints its
/// row; otherwise it runs every case in its own child process.
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--case") {
        let machines: usize = args[2].parse().unwrap();
        let with_v6 = args[3] == "v4+v6";
        let (copy, copies, grown) = copy_bytes(machines, with_v6);
        println!(
            "state_bytes,{machines},{},{copy},{},{copies},{grown}",
            args[3],
            size_of::<RosterState>()
        );
        return;
    }
    let sizes: Vec<usize> = args.iter().skip(1).filter_map(|a| a.parse().ok()).collect();
    let sizes = if sizes.is_empty() {
        SIZES.to_vec()
    } else {
        sizes
    };
    println!("state_bytes,machines,addresses,copy_bytes,struct_bytes,copies,grown_kib");
    for size in sizes {
        for addresses in ["v4", "v4+v6"] {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--case", &size.to_string(), addresses])
                .output()
                .unwrap();
            assert!(out.status.success(), "case {size} {addresses} failed");
            print!("{}", String::from_utf8(out.stdout).unwrap());
        }
    }
    println!("BENCH_EXIT=0");
}

/// The bytes one held copy costs of a verified state with `machines` machines,
/// each with a mesh IPv4 address and, when `with_v6`, an IPv6 one too. Also
/// returns the copies measured and the growth in KiB they caused.
fn copy_bytes(machines: usize, with_v6: bool) -> (usize, usize, u64) {
    let deployment = DeploymentId::random().unwrap();
    let admin = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
    let keeper = RoleKey::generate().unwrap();
    let records: Vec<_> = (0..machines).map(|_| machine(with_v6)).collect();
    let chain = genesis_then_machines(
        deployment,
        &admin,
        &keeper,
        records
            .iter()
            .map(|(record, secret)| (record.clone(), secret)),
    )
    .unwrap();
    let view = chain.state();

    let mut copies: Vec<Arc<RosterState>> = Vec::new();
    for _ in 0..WARM_UP {
        copies.push(Arc::new(RosterState::clone(&view)));
    }
    copies.reserve(MAX_COPIES);
    let before = private_kib();
    assert!(before > 0, "needs /proc/self/smaps_rollup (Linux)");
    let mut added = 0;
    let grown = loop {
        for _ in 0..STEP {
            copies.push(Arc::new(RosterState::clone(&view)));
        }
        added += STEP;
        let grown = private_kib().saturating_sub(before);
        if grown >= GROWTH_KIB {
            break grown;
        }
        assert!(added < MAX_COPIES, "{added} copies grew only {grown} KiB");
    };
    black_box(&copies);
    let bytes = usize::try_from(grown).unwrap() * 1024 / added;
    (bytes, added, grown)
}

/// Private memory of this process in KiB, from `smaps_rollup` (0 elsewhere).
fn private_kib() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/self/smaps_rollup") else {
        return 0;
    };
    text.lines()
        .filter(|l| l.starts_with("Private_Clean:") || l.starts_with("Private_Dirty:"))
        .filter_map(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
        .sum()
}

/// A fresh host record with its own mesh addresses, and its identity secret.
fn machine(with_v6: bool) -> (MachineRecord, infraternal_sig::SecretKey) {
    /// The next unused address number: a live address is held by one
    /// machine only.
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let [_, b, c, d] = n.to_be_bytes();
    let secret = infraternal_sig::SecretKey::generate().unwrap();
    let mut wg = [0u8; 32];
    getrandom::fill(&mut wg).unwrap();
    let mut v6 = [0u8; 16];
    v6[..2].copy_from_slice(&[0xfd, 0x7a]);
    v6[12..].copy_from_slice(&n.to_be_bytes());
    let record = MachineRecord {
        installation_id: InstallationId::random().unwrap(),
        owner: AccountId::random().unwrap(),
        identity_key: CompositeKey::from_public(secret.public_key()),
        wireguard_key: Some(wg),
        kind: MachineKind::Host,
        mode: InstallMode::System,
        execution_uid: None,
        mesh_v4: Some([100, 64 | (b & 0x3f), c, d]),
        mesh_v6: with_v6.then_some(v6),
        tags: Vec::new(),
    };
    (record, secret)
}
