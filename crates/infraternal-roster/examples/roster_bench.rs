//! Measure roster checks at 10 to 10,000 machines (#763 design numbers).
//!
//! Run in release: `cargo run --release -p infraternal-roster --example roster_bench`.
//! Optional arguments: machine counts, e.g. `10 100 1000 10000`.
//!
//! For each size it builds a real signed genesis (real composite keys for
//! every machine) and reports p50 / p99 of:
//!
//! - **genesis verify**: decode, invariants, index build, digest pin and
//!   every admin and keeper signature;
//! - **checkpoint load**: digest check plus decode, the restart path;
//! - **checkpoint encode**: encoding plus the state digest, paid once per
//!   compaction;
//! - **add**: verify and apply one ordered add (admin, keeper and
//!   possession signatures) on the pinned head;
//! - **lookup**: the per-connection check `authorizes(expected, key)` over
//!   random live machines, against comparing the same key with a record
//!   already in hand. Zero signature verifications per lookup.
//!
//! Memory is the growth of `Private_Clean + Private_Dirty` in
//! `/proc/self/smaps_rollup` while one verified state is held, measured in a
//! child process that only reads the genesis file and verifies it, so no
//! freed allocation can be reused and hide the growth (Linux only; the
//! input bytes are excluded). Timings are in-process: no network, no disk
//! sync.

#![allow(clippy::unwrap_used, clippy::cast_precision_loss)]

use std::hint::black_box;
use std::time::Instant;

use infraternal_roster::object::contexts;
use infraternal_roster::{
    AccountId, Checkpoint, CompositeKey, DeploymentId, GenesisBuilder, InstallMode, InstallationId,
    LocalAdminKey, MachineKind, MachineRecord, Operation, Role, RoleKey, Verifier, propose,
    prove_possession,
};

/// Default machine counts, matching the J1789 table.
const SIZES: [usize; 4] = [10, 100, 1_000, 10_000];

/// Run the benchmark (or the memory child) and print one CSV row per size.
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--memory") {
        memory_child(&args[2]);
        return;
    }
    let sizes: Vec<usize> = std::env::args()
        .skip(1)
        .filter_map(|a| a.parse().ok())
        .collect();
    let sizes = if sizes.is_empty() {
        SIZES.to_vec()
    } else {
        sizes
    };
    println!(
        "machines,snapshot_bytes,genesis_verify_ms_p50,genesis_verify_ms_p99,checkpoint_load_ms_p50,checkpoint_load_ms_p99,checkpoint_encode_ms_p50,add_bytes,add_us_p50,add_us_p99,lookup_ns,baseline_ns,added_lookup_ns,private_kib"
    );
    for size in sizes {
        run(size);
    }
    println!("BENCH_EXIT=0");
}

/// A fresh machine record and its secret.
fn machine() -> (MachineRecord, infraternal_sig::SecretKey) {
    let secret = infraternal_sig::SecretKey::generate().unwrap();
    let mut wg = [0u8; 32];
    getrandom::fill(&mut wg).unwrap();
    let record = MachineRecord {
        installation_id: InstallationId::random().unwrap(),
        owner: AccountId::random().unwrap(),
        identity_key: CompositeKey::from_public(secret.public_key()),
        wireguard_key: Some(wg),
        kind: MachineKind::Host,
        mode: InstallMode::System,
        execution_uid: None,
        mesh_v4: Some([100, 64, 0, 1]),
        mesh_v6: None,
        tags: Vec::new(),
    };
    (record, secret)
}

/// Measure one roster size and print a CSV row.
fn run(size: usize) {
    let deployment = DeploymentId::random().unwrap();
    let admin = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
    let keeper = RoleKey::generate().unwrap();
    let mut builder = GenesisBuilder::new(deployment)
        .admin(admin.record())
        .delegation(keeper.delegation(Role::Keeper, 1));
    let mut ids = Vec::with_capacity(size);
    for _ in 0..size {
        let (record, _) = machine();
        ids.push((record.installation_id, record.identity_key.clone()));
        builder = builder.machine(record);
    }
    let pin = builder.pin().unwrap();
    let genesis = builder.sign(&[&admin], &keeper).unwrap().to_bytes();

    let held = memory_of(&genesis, &pin);
    let verifier = Verifier::from_genesis(&genesis, &pin).unwrap();

    let reps = if size >= 10_000 { 51 } else { 501 };
    let verify = time_ms(reps, || {
        black_box(Verifier::from_genesis(&genesis, &pin).unwrap());
    });

    let (checkpoint, cpin) = verifier.checkpoint();
    let load = time_ms(reps, || {
        black_box(Verifier::from_checkpoint(&checkpoint, &cpin).unwrap());
    });
    let view = verifier.view();
    let encode = time_ms(reps.min(101), || {
        black_box(Checkpoint::encode(&view));
    });

    // Prepare a chain of ordered adds on one verifier, then time applying
    // them on a fresh verifier from the same genesis.
    let adds = 1_001;
    let mut builder_side = Verifier::from_genesis(&genesis, &pin).unwrap();
    let mut chain = Vec::with_capacity(adds);
    for _ in 0..adds {
        let (record, secret) = machine();
        let op = Operation::AddMachine(record);
        let proof = prove_possession(&deployment, &op, &secret).unwrap();
        let mut delta = propose(&builder_side.view(), op, &admin, Some(proof)).unwrap();
        let digest = delta.digest();
        delta.keeper_sig = Some(keeper.sign(contexts::ORDER, &digest.0).unwrap());
        let bytes = delta.to_bytes();
        builder_side.offer(&bytes).unwrap();
        chain.push(bytes);
    }
    let add_bytes = chain[0].len();
    let mut applying = Verifier::from_genesis(&genesis, &pin).unwrap();
    // Readers hold no view, so apply never copies the state.
    let mut add_samples = Vec::with_capacity(adds);
    for change in &chain {
        let start = Instant::now();
        applying.offer(change).unwrap();
        add_samples.push(start.elapsed().as_secs_f64() * 1e6);
    }
    let add = percentiles(&mut add_samples);

    // Cached lookup by expected peer ID against a preselected comparison.
    let lookups: usize = 2_000_000;
    let mut order = Vec::with_capacity(4096);
    let mut seed = [0u8; 8];
    getrandom::fill(&mut seed).unwrap();
    let mut x = u64::from_le_bytes(seed) | 1;
    for _ in 0..4096 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        order.push(usize::try_from(x % u64::try_from(size).unwrap()).unwrap());
    }
    let state = applying.view();
    let start = Instant::now();
    let mut hits = 0usize;
    for i in 0..lookups {
        let (id, key) = &ids[order[i % order.len()]];
        hits += usize::from(state.authorizes(black_box(id), black_box(key)));
    }
    let lookup_ns = start.elapsed().as_secs_f64() * 1e9 / lookups as f64;
    assert_eq!(hits, lookups);
    let records: Vec<_> = order
        .iter()
        .map(|&i| state.machine(&ids[i].0).unwrap())
        .collect();
    let start = Instant::now();
    let mut same = 0usize;
    for i in 0..lookups {
        let record = records[i % records.len()];
        let (_, key) = &ids[order[i % order.len()]];
        same += usize::from(black_box(&record.identity_key) == black_box(key));
    }
    let baseline_ns = start.elapsed().as_secs_f64() * 1e9 / lookups as f64;
    assert_eq!(same, lookups);

    println!(
        "{size},{},{:.3},{:.3},{:.3},{:.3},{:.3},{add_bytes},{:.1},{:.1},{lookup_ns:.1},{baseline_ns:.1},{:.1},{held}",
        genesis.len(),
        verify.0,
        verify.1,
        load.0,
        load.1,
        encode.0,
        add.0,
        add.1,
        lookup_ns - baseline_ns,
    );
}

/// Run `f` `reps` times and return p50 and p99 in milliseconds.
fn time_ms(reps: usize, mut f: impl FnMut()) -> (f64, f64) {
    let mut samples = Vec::with_capacity(reps);
    for _ in 0..reps {
        let start = Instant::now();
        f();
        samples.push(start.elapsed().as_secs_f64() * 1e3);
    }
    percentiles(&mut samples)
}

/// p50 and p99 of the samples.
fn percentiles(samples: &mut [f64]) -> (f64, f64) {
    samples.sort_by(f64::total_cmp);
    // Nearest-rank on the sorted samples, in whole percent.
    let at = |percent: usize| samples[(samples.len() - 1) * percent / 100];
    (at(50), at(99))
}

/// Run this binary as a child that verifies `genesis` and reports the
/// private memory growth in KiB.
fn memory_of(genesis: &[u8], pin: &infraternal_roster::GenesisPin) -> u64 {
    let dir = tempfile_dir();
    let path = dir.join("genesis.bin");
    let mut bytes = Vec::with_capacity(96 + genesis.len());
    bytes.extend_from_slice(&pin.deployment.0);
    bytes.extend_from_slice(&pin.digest.0);
    bytes.extend_from_slice(genesis);
    std::fs::write(&path, bytes).unwrap();
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--memory")
        .arg(&path)
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .unwrap_or(0)
}

/// A private scratch directory under the system temp directory.
fn tempfile_dir() -> std::path::PathBuf {
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).unwrap();
    let dir = std::env::temp_dir().join(format!("roster-bench-{}", u64::from_le_bytes(suffix)));
    std::fs::create_dir(&dir).unwrap();
    dir
}

/// Child side of [`memory_of`]: read the file, sample, verify, sample.
fn memory_child(path: &str) {
    let bytes = std::fs::read(path).unwrap();
    let pin = infraternal_roster::GenesisPin {
        deployment: DeploymentId(bytes[..32].try_into().unwrap()),
        digest: infraternal_roster::Digest(bytes[32..96].try_into().unwrap()),
    };
    let before = private_kib();
    let verifier = Verifier::from_genesis(&bytes[96..], &pin).unwrap();
    let after = private_kib();
    black_box(&verifier);
    println!("{}", after.saturating_sub(before));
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
