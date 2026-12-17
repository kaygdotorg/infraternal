//! Measure roster checks at 10 to 10,000 machines (#763 design numbers).
//!
//! Run in release: `cargo run --release -p infraternal-roster --example roster_bench`.
//! Optional arguments: machine counts, e.g. `10 100 1000 10000`.
//!
//! For each size it builds a real signed roster the way every roster grows
//! (#1134): a genesis with only the admin and the keeper, then one ordered
//! `AddMachine` change per machine, each with real composite keys and its own
//! possession proof. It reports p50 / p99 of:
//!
//! - **genesis verify** (the `genesis_verify` columns): the whole signed path
//!   to the large state, as a host admitted with the full suffix takes it:
//!   verify the genesis against its pin, then verify and apply every one of
//!   the `N` changes (admin, keeper and possession signatures, invariants,
//!   index updates). Fewer repetitions than the other rows, since one run
//!   costs `3 * N` signature checks. Before #1134 this row timed a genesis
//!   that held all `N` machines; a generation zero no longer holds any;
//! - **checkpoint load**: digest check plus decode of the `N`-machine
//!   checkpoint, the restart and checkpoint-admission path;
//! - **checkpoint encode**: encoding plus the state digest, paid once per
//!   compaction;
//! - **add**: verify and apply one ordered add (admin, keeper and
//!   possession signatures) on the pinned head, a verifier loaded from that
//!   checkpoint;
//! - **replace / tags / rotate**: verify and apply one ordered change of
//!   operation 14 (admin recovery of a host's keys), 15 (admin sets a
//!   host's tags, a role tag with its report every other time) and 16 (the
//!   host rotates its own keys: host, keeper and possession signatures),
//!   each in a chain on one host, U5 #801;
//! - **lookup**: the per-connection check `authorizes(expected, key)` over
//!   random live machines, against comparing the same key with a record
//!   already in hand. Zero signature verifications per lookup.
//!
//! With `--replay N` it instead replays a chain of `N` ordered adds, each
//! with its own mesh address, on a fresh verifier from a genesis without
//! machines, and prints one `replay` CSV row: the total replay time and the
//! mean time per add over the first and the last 1,000 adds. A per-add check
//! that grows with the roster shows up as a last mean well above the first
//! (#951). `--replay 16384` fills the roster to
//! `MAX_MACHINES`.
//!
//! `snapshot_bytes` is the size of the `N`-machine checkpoint. Memory is the
//! growth of `Private_Clean + Private_Dirty` in `/proc/self/smaps_rollup`
//! while one verified state is held, measured in a child process that only
//! reads the checkpoint file and loads it against its pin, so no freed
//! allocation can be reused and hide the growth (Linux only; the input bytes
//! are excluded). Timings are in-process: no network, no disk sync.

#![allow(clippy::unwrap_used, clippy::cast_precision_loss)]

use std::hint::black_box;
use std::time::Instant;

use infraternal_roster::object::contexts;
use infraternal_roster::test_support::genesis_then_machines;
use infraternal_roster::{
    AccountId, Checkpoint, CompositeKey, DeploymentId, GenesisBuilder, HostKeyRotation, HostRole,
    InstallMode, InstallationId, LocalAdminKey, MachineKeyReplacement, MachineKind, MachineRecord,
    Operation, Pin, Role, RoleKey, SetHostTags, TagId, Verifier, propose, propose_rotation,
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
    if args.get(1).map(String::as_str) == Some("--replay") {
        replay(args.get(2).and_then(|n| n.parse().ok()).unwrap_or(16_384));
        println!("BENCH_EXIT=0");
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
        "machines,snapshot_bytes,genesis_verify_ms_p50,genesis_verify_ms_p99,checkpoint_load_ms_p50,checkpoint_load_ms_p99,checkpoint_encode_ms_p50,add_bytes,add_us_p50,add_us_p99,replace_bytes,replace_us_p50,replace_us_p99,tags_bytes,tags_us_p50,tags_us_p99,rotate_bytes,rotate_us_p50,rotate_us_p99,lookup_ns,baseline_ns,added_lookup_ns,private_kib"
    );
    for size in sizes {
        run(size);
    }
    println!("BENCH_EXIT=0");
}

/// The next unused mesh IPv4 address: a live address is held by one machine
/// only, so each benchmark machine gets its own, counting through 100.64.0.0/10.
fn next_mesh_v4() -> [u8; 4] {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let [_, b, c, d] = n.to_be_bytes();
    [100, 64 | (b & 0x3f), c, d]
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
        mesh_v4: Some(next_mesh_v4()),
        mesh_v6: None,
        tags: Vec::new(),
    };
    (record, secret)
}

/// Replay `adds` ordered, addressed adds on a fresh verifier and print one
/// `replay` CSV row (see the module docs). The chain is built and signed
/// first, so only verify and apply are timed.
fn replay(adds: usize) {
    let deployment = DeploymentId::random().unwrap();
    let admin = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
    let keeper = RoleKey::generate().unwrap();
    let builder = GenesisBuilder::new(deployment)
        .admin(admin.record())
        .delegation(keeper.delegation(Role::Keeper, 1));
    let pin = builder.pin().unwrap();
    let genesis = builder.sign(&[&admin], &keeper).unwrap().to_bytes();

    let built = Instant::now();
    let mut builder_side = Verifier::from_genesis(&genesis, &pin).unwrap();
    let mut chain = Vec::with_capacity(adds);
    for _ in 0..adds {
        let (record, secret) = machine();
        let op = Operation::AddMachine(record);
        let proof = prove_possession(&deployment, &op, &secret).unwrap();
        let bytes = ordered(
            propose(&builder_side.view(), op, &admin, Some(proof)).unwrap(),
            &keeper,
        );
        builder_side.offer(&bytes).unwrap();
        chain.push(bytes);
    }
    let build_s = built.elapsed().as_secs_f64();

    // Readers hold no view, so apply never copies the state.
    let mut applying = Verifier::from_genesis(&genesis, &pin).unwrap();
    let mut samples = Vec::with_capacity(adds);
    let started = Instant::now();
    for change in &chain {
        let start = Instant::now();
        applying.offer(change).unwrap();
        samples.push(start.elapsed().as_secs_f64() * 1e6);
    }
    let total_ms = started.elapsed().as_secs_f64() * 1e3;
    let window = samples.len().min(1_000);
    let mean = |part: &[f64]| part.iter().sum::<f64>() / part.len().max(1) as f64;
    println!("replay,adds,build_s,replay_ms,first_1000_add_us_mean,last_1000_add_us_mean");
    println!(
        "replay,{adds},{build_s:.1},{total_ms:.1},{:.1},{:.1}",
        mean(&samples[..window]),
        mean(&samples[samples.len().saturating_sub(window)..]),
    );
}

/// Measure one roster size and print a CSV row.
fn run(roster_size: usize) {
    let deployment = DeploymentId::random().unwrap();
    let admin = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
    let keeper = RoleKey::generate().unwrap();
    let machines: Vec<_> = (0..roster_size).map(|_| machine()).collect();
    let ids: Vec<_> = machines
        .iter()
        .map(|(record, _)| (record.installation_id, record.identity_key.clone()))
        .collect();
    let chain = genesis_then_machines(
        deployment,
        &admin,
        &keeper,
        machines
            .iter()
            .map(|(record, secret)| (record.clone(), secret)),
    )
    .unwrap();
    drop(machines);
    let suffix = chain.change_slices();

    let (checkpoint, cpin) = chain.verifier.checkpoint();
    let held = memory_of(&checkpoint, &cpin);

    let reps = if roster_size >= 10_000 { 51 } else { 501 };
    // One run checks 3 signatures per machine, so this row repeats far less.
    let replays = if roster_size >= 1_000 { 11 } else { 101 };
    let verify = time_ms(replays, || {
        let mut verifier = Verifier::from_genesis(&chain.genesis, &chain.pin).unwrap();
        for change in &suffix {
            verifier.offer(change).unwrap();
        }
        black_box(verifier);
    });

    let load = time_ms(reps, || {
        black_box(Verifier::from_checkpoint(&checkpoint, &cpin).unwrap());
    });
    let view = chain.state();
    let encode = time_ms(reps.min(101), || {
        black_box(Checkpoint::encode(&view));
    });
    drop(view);

    // Prepare a chain of ordered adds on one verifier, then time applying
    // them on a fresh verifier loaded from the same checkpoint.
    let adds = 1_001;
    let mut builder_side = Verifier::from_checkpoint(&checkpoint, &cpin).unwrap();
    let mut add_chain = Vec::with_capacity(adds);
    for _ in 0..adds {
        let (record, secret) = machine();
        let op = Operation::AddMachine(record);
        let proof = prove_possession(&deployment, &op, &secret).unwrap();
        let mut delta = propose(&builder_side.view(), op, &admin, Some(proof)).unwrap();
        let digest = delta.digest();
        delta.keeper_sig = Some(keeper.sign(contexts::ORDER, &digest.0).unwrap());
        let bytes = delta.to_bytes();
        builder_side.offer(&bytes).unwrap();
        add_chain.push(bytes);
    }
    let add_bytes = add_chain[0].len();
    let mut applying = Verifier::from_checkpoint(&checkpoint, &cpin).unwrap();
    // Readers hold no view, so apply never copies the state.
    let mut add_samples = Vec::with_capacity(adds);
    for change in &add_chain {
        let start = Instant::now();
        applying.offer(change).unwrap();
        add_samples.push(start.elapsed().as_secs_f64() * 1e6);
    }
    let add = percentiles(&mut add_samples);

    // One more host whose secret the bench keeps, then a chain of each U5
    // era host change on it, each timed on an independent copy of that
    // state (from a checkpoint, so no reader shares it and apply never
    // copies).
    let (host, host_secret) = machine();
    let op = Operation::AddMachine(host.clone());
    let proof = prove_possession(&deployment, &op, &host_secret).unwrap();
    let delta = propose(&applying.view(), op, &admin, Some(proof)).unwrap();
    applying.offer(&ordered(delta, &keeper)).unwrap();
    let (base, base_pin) = applying.checkpoint();
    let fresh = || Verifier::from_checkpoint(&base, &base_pin).unwrap();
    let id = host.installation_id;
    let ops = 201;

    let mut side = fresh();
    let mut replace_chain = Vec::with_capacity(ops);
    for _ in 0..ops {
        let (keys, secret) = machine();
        let op = Operation::ReplaceMachineKey(MachineKeyReplacement {
            installation_id: id,
            identity_key: keys.identity_key,
            wireguard_key: keys.wireguard_key,
        });
        let proof = prove_possession(&deployment, &op, &secret).unwrap();
        let bytes = ordered(
            propose(&side.view(), op, &admin, Some(proof)).unwrap(),
            &keeper,
        );
        side.offer(&bytes).unwrap();
        replace_chain.push(bytes);
    }
    let replace = time_apply(fresh(), &replace_chain);

    let mut side = fresh();
    let mut tag_chain = Vec::with_capacity(ops);
    for n in 0..ops {
        let set = if n.is_multiple_of(2) {
            SetHostTags {
                installation_id: id,
                tags: vec![HostRole::Relay.tag()],
                capability_report: Some([7; 32]),
            }
        } else {
            SetHostTags {
                installation_id: id,
                tags: vec![TagId([0x11; 16])],
                capability_report: None,
            }
        };
        let op = Operation::SetHostTags(set);
        let bytes = ordered(propose(&side.view(), op, &admin, None).unwrap(), &keeper);
        side.offer(&bytes).unwrap();
        tag_chain.push(bytes);
    }
    let tags = time_apply(fresh(), &tag_chain);

    // Peers have no rotation rate limit (the keeper holds it), so one host
    // can rotate in a chain here.
    let mut side = fresh();
    let mut rotate_chain = Vec::with_capacity(ops);
    let mut current = host_secret;
    for n in 0..ops {
        let (keys, secret) = machine();
        let rotation = HostKeyRotation {
            installation_id: id,
            identity_key: keys.identity_key,
            wireguard_key: keys.wireguard_key,
            accepted_at: 1_800_000_000 + 86_400 * u64::try_from(n).unwrap(),
        };
        let delta = propose_rotation(&side.view(), rotation, &current, &secret).unwrap();
        let bytes = ordered(delta, &keeper);
        side.offer(&bytes).unwrap();
        rotate_chain.push(bytes);
        current = secret;
    }
    let rotate = time_apply(fresh(), &rotate_chain);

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
        order.push(usize::try_from(x % u64::try_from(roster_size).unwrap()).unwrap());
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
        "{roster_size},{},{:.3},{:.3},{:.3},{:.3},{:.3},{add_bytes},{:.1},{:.1},{},{:.1},{:.1},{},{:.1},{:.1},{},{:.1},{:.1},{lookup_ns:.1},{baseline_ns:.1},{:.1},{held}",
        checkpoint.len(),
        verify.0,
        verify.1,
        load.0,
        load.1,
        encode.0,
        add.0,
        add.1,
        replace_chain[0].len(),
        replace.0,
        replace.1,
        tag_chain[0].len(),
        tags.0,
        tags.1,
        rotate_chain[0].len(),
        rotate.0,
        rotate.1,
        lookup_ns - baseline_ns,
    );
}

/// Countersign a proposal with the keeper key, as the keeper would.
fn ordered(mut delta: infraternal_roster::Delta, keeper: &RoleKey) -> Vec<u8> {
    let digest = delta.digest();
    delta.keeper_sig = Some(keeper.sign(contexts::ORDER, &digest.0).unwrap());
    delta.to_bytes()
}

/// Offer each change in order to `verifier` and return p50 and p99 of one
/// verify-and-apply, in microseconds.
fn time_apply(mut verifier: Verifier, chain: &[Vec<u8>]) -> (f64, f64) {
    let mut samples = Vec::with_capacity(chain.len());
    for change in chain {
        let start = Instant::now();
        verifier.offer(change).unwrap();
        samples.push(start.elapsed().as_secs_f64() * 1e6);
    }
    percentiles(&mut samples)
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

/// Run this binary as a child that loads `checkpoint` against `pin` and
/// reports the private memory growth in KiB.
fn memory_of(checkpoint: &[u8], pin: &Pin) -> u64 {
    let dir = tempfile_dir();
    let path = dir.join("checkpoint.bin");
    let pin = pin.to_bytes();
    let mut bytes = Vec::with_capacity(pin.len() + checkpoint.len());
    bytes.extend_from_slice(&pin);
    bytes.extend_from_slice(checkpoint);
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

/// Child side of [`memory_of`]: read the file, sample, load, sample.
fn memory_child(path: &str) {
    let bytes = std::fs::read(path).unwrap();
    let pin = Pin::from_bytes(&bytes[..Pin::BYTES]).unwrap();
    let before = private_kib();
    let verifier = Verifier::from_checkpoint(&bytes[Pin::BYTES..], &pin).unwrap();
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
