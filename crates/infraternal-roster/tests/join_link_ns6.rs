//! NS6 measurement for the join link (contract `join-link.md` §12, #801):
//! what serving a checkpoint costs per join, in bytes and server CPU, at
//! 10, 100 and 1,000 hosts, and how long a host takes to admit one.
//!
//! It asserts no timing: it prints numbers for the record. Run it in
//! release on a compute lane:
//!
//! ```text
//! cargo test --release -p infraternal-roster --test join_link_ns6 -- --ignored --nocapture
//! ```

#![allow(clippy::unwrap_used)]

/// Shared fixtures: a one-admin genesis, machine keys and keeper signing.
mod common;

use std::time::{Duration, Instant};

use common::machine;
use infraternal_roster::test_support::genesis_then_machines;
use infraternal_roster::{Checkpoint, DeploymentId, LocalAdminKey, PinStore, RoleKey, TagId};

/// Runs per measurement; the median is reported.
const RUNS: usize = 31;

/// The median of `RUNS` timings of `work`.
fn median(mut work: impl FnMut()) -> Duration {
    let mut times: Vec<Duration> = (0..RUNS)
        .map(|_| {
            let start = Instant::now();
            work();
            start.elapsed()
        })
        .collect();
    times.sort_unstable();
    times[RUNS / 2]
}

/// Print the NS6 table: hosts, checkpoint bytes, server encode time (a
/// server that does not cache the checkpoint per head pays this per join),
/// host verify time, and host admission into a pin store (verify plus the
/// durable writes).
#[test]
#[ignore = "measurement; run in release on a compute lane"]
fn ns6_checkpoint_cost() {
    println!("NS6 hosts bytes encode_us verify_us admit_us");
    for hosts in [10, 100, 1_000] {
        let admin = LocalAdminKey::generate(common::FIXTURE_OWNER).unwrap();
        let keeper = RoleKey::generate().unwrap();
        // Two role tags per host, a realistic upper middle. Each host enters by its own signed
        // change after an empty genesis, as every host does (#1134 S0-a).
        let machines: Vec<_> = (0..hosts)
            .map(|_| machine(vec![TagId([1; 16]), TagId([2; 16])]))
            .collect();
        let chain = genesis_then_machines(
            DeploymentId::random().unwrap(),
            &admin,
            &keeper,
            machines
                .iter()
                .map(|(record, secret)| (record.clone(), secret)),
        )
        .unwrap();
        let state = chain.state();
        let (bytes, checkpoint_pin) = Checkpoint::encode(&state);

        let encode = median(|| {
            std::hint::black_box(Checkpoint::encode(&state));
        });
        let verify = median(|| {
            std::hint::black_box(Checkpoint::verify(&bytes, &checkpoint_pin).unwrap());
        });
        let dir = tempfile::tempdir().unwrap();
        let mut store = PinStore::open(dir.path()).unwrap();
        let admission = median(|| {
            std::hint::black_box(store.admit_checkpoint(&bytes, &checkpoint_pin).unwrap());
        });
        println!(
            "NS6 {hosts} {} {} {} {}",
            bytes.len(),
            encode.as_micros(),
            verify.as_micros(),
            admission.as_micros()
        );
    }
}
