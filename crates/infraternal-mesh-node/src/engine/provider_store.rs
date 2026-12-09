//! Durable `WireGuard` state owned by a single iOS provider in its private app container.
//!
//! The provider creates this directory with iOS Data Protection and excludes it from backups.
//! The X25519 data-plane key stays here. The device's separate P-256 identity stays in the
//! Secure Enclave and is never passed to this store.

use super::node::{NodeStore, SavedState};
use crate::{
    dataplane::{Config, RotationContinuation},
    node_state::RotationSecret,
    policy::model::PublicKey,
};
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use gotatun::x25519::{PublicKey as X25519PublicKey, StaticSecret};
use nix::{
    fcntl::{Flock, FlockArg},
    libc::{O_DIRECTORY, O_NOFOLLOW, O_NONBLOCK},
    unistd::Uid,
};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

/// Bound complete peer snapshots before the deserializer reads them.
const MAX_SNAPSHOT_BYTES: u64 = 16 * 1024 * 1024;
/// The per-provider file recovered after a crash in an atomic replacement.
const INCOMPLETE_WRITE: &str = ".mesh-pending";
/// Exact length of a stored `WireGuard` X25519 private key.
const PRIVATE_BYTES: usize = 32;

/// The current provider holds this directory's exclusive lease for its whole lifetime.
pub struct ProviderStore {
    /// Verified path inside the extension's backup-excluded, protected storage.
    root: PathBuf,
    /// Prevent overlapping providers from restoring or rewriting this installation.
    _lease: Flock<File>,
}

impl ProviderStore {
    /// Save client relay coordinates under the active provider lease.
    /// # Errors
    /// Refuses server-role material and reports a failed durable update.
    pub fn save_relays(root: &Path, relays: &crate::relay_list::RelayList) -> io::Result<()> {
        if relays.serve.is_some() || !relays.valid() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        write_json(&root.join("relays.json"), relays)
    }

    /// Restore the client relay list under the same lease as the node snapshot.
    /// # Errors
    /// Reports an unreadable list or rejects a list carrying server-role material.
    pub fn load_relays(root: &Path) -> io::Result<Option<crate::relay_list::RelayList>> {
        let relays: Option<crate::relay_list::RelayList> = read_json(
            &root.join("relays.json"),
            infraternal_plugin_api::MAX_ACTION_BYTES as u64,
        )?;
        if relays
            .as_ref()
            .is_some_and(|list| list.serve.is_some() || !list.valid())
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(relays)
    }

    /// Resolve the accepted configuration beside the owner-only key and its journal.
    #[must_use]
    pub fn snapshot(root: &Path) -> PathBuf {
        root.join("mesh-public.json")
    }

    /// Verify the container directory and open it without following its final component.
    /// # Errors
    /// Refuses ownership changes, symlink aliases and permissions other than 0700.
    pub fn directory(root: &Path) -> io::Result<File> {
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_DIRECTORY)
            .open(root)?;
        let metadata = directory.metadata()?;
        if metadata.uid() != Uid::effective().as_raw() || metadata.mode() & 0o777 != 0o700 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(directory)
    }
}

impl NodeStore for ProviderStore {
    /// Read the public state and authority from the same accepted snapshot.
    fn load_public(path: &Path) -> io::Result<Option<SavedState>> {
        read_json(path, MAX_SNAPSHOT_BYTES)
    }

    /// Atomically commit the complete snapshot before sending the coordinator its acknowledgment.
    fn store_public(path: &Path, state: &SavedState) -> io::Result<()> {
        write_json(path, state)
    }

    /// If a replacement could not be staged, truncate the old snapshot before writing its fence.
    fn fence_public(path: &Path, state: &SavedState) -> io::Result<()> {
        let mut file = open_record(path, true)?.ok_or(io::ErrorKind::NotFound)?;
        file.set_len(0)?;
        serde_json::to_writer(&mut file, state).map_err(io::Error::other)?;
        file.sync_all()
    }

    /// Compare against the exact accepted durable base under the provider's exclusive lease.
    fn replace_public(path: &Path, state: &SavedState, expected: &Config) -> io::Result<()> {
        let before = Self::load_public(path)?.ok_or(io::ErrorKind::NotFound)?;
        if before.binding != state.binding || before.config.as_ref() != Some(expected) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Self::store_public(path, state)
    }

    /// Read the stored `WireGuard` key into a zeroizing buffer.
    fn load_private(&self) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        read_secret(&self.root.join("wireguard.key"), PRIVATE_BYTES)
    }

    /// Reuse the saved key or durably publish a fresh key before advertising its public identity.
    fn open_private(root: &Path) -> io::Result<(StaticSecret, PublicKey)> {
        let path = root.join("wireguard.key");
        let mut private = Zeroizing::new([0; PRIVATE_BYTES]);
        if let Some(saved) = read_secret(&path, PRIVATE_BYTES)? {
            private.copy_from_slice(&saved);
        } else {
            random(&mut *private)?;
            write_record(&path, |file| file.write_all(&private[..]))?;
        }
        let secret = StaticSecret::from(*private);
        let public = PublicKey(*X25519PublicKey::from(&secret).as_bytes());
        Ok((secret, public))
    }

    /// Change keys only for the committed operation already authorized by the durable journal.
    fn record_rotation_identity(
        &self,
        operation: &str,
        sequence: u64,
        private: &[u8],
        public: &PublicKey,
    ) -> io::Result<()> {
        let rotation = self.rotation_secret()?.ok_or(io::ErrorKind::NotFound)?;
        if rotation.operation_id != operation
            || rotation.sequence != sequence
            || !rotation.commit_requested
            || rotation.completed
            || private != &rotation.candidate[..]
            || *public != public_of(&rotation.candidate)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // The shared node can recover this exact intermediate record using the open journal.
        self.record_interface(public)?;
        write_record(&self.root.join("wireguard.key"), |file| {
            file.write_all(private)
        })
    }

    /// Retire a `WireGuard` key when the installation changes its approved device identity.
    fn retire_private(root: &Path) -> io::Result<()> {
        remove_record(&root.join("wireguard.key"))
    }

    /// Take the directory lease before restoration reads or writes any accepted intent.
    fn open(root: &Path) -> io::Result<Self> {
        let lease = Flock::lock(Self::directory(root)?, FlockArg::LockExclusiveNonblock)
            .map_err(|(_, error)| io::Error::from_raw_os_error(error as i32))?;
        remove_record(&root.join(INCOMPLETE_WRITE))?;
        Ok(Self {
            root: root.to_owned(),
            _lease: lease,
        })
    }

    /// Clear the journal and interface binding before retiring a previous enrollment's key.
    fn discard_rotation_state(&self) -> io::Result<()> {
        self.discard_rotation_journal()?;
        remove_record(&self.root.join("interface.json"))
    }

    /// Read the public identity associated with the last accepted key.
    fn recorded_interface(&self) -> io::Result<Option<PublicKey>> {
        read_json(&self.root.join("interface.json"), 1024)
    }

    /// Record the public identity used by snapshots and recovery.
    fn record_interface(&self, key: &PublicKey) -> io::Result<()> {
        write_json(&self.root.join("interface.json"), key)
    }

    /// Read the UDP listener port previously selected by the owned socket.
    fn recorded_listen_port(&self) -> io::Result<Option<u16>> {
        read_json(&self.root.join("listen-port.json"), 32)
    }

    /// Preserve the port across a restart or underlay transition.
    fn record_listen_port(&self, port: u16) -> io::Result<()> {
        write_json(&self.root.join("listen-port.json"), &port)
    }

    /// Decode the same protected rotation record used by desktop nodes.
    fn rotation_secret(&self) -> io::Result<Option<RotationSecret>> {
        read_secret(
            &self.root.join("rotation.key"),
            RotationSecret::RECORD_BYTES,
        )?
        .map(|record| RotationSecret::decode_record(&record))
        .transpose()
    }

    /// Publish rotation state before the new key is visible to the coordinator.
    fn save_rotation_secret(&self, state: &RotationSecret) -> io::Result<()> {
        let bytes = state.encode_record()?;
        write_record(&self.root.join("rotation.key"), |file| {
            file.write_all(&bytes)
        })
    }

    /// Check the previous authority journal against this replacement's operation.
    fn rotation_matches(&self, continuation: Option<&RotationContinuation>) -> io::Result<bool> {
        let Some(continuation) = continuation else {
            return Ok(false);
        };
        Ok(self.rotation_secret()?.is_some_and(|rotation| {
            rotation.operation_id == continuation.operation_id
                && rotation.sequence == continuation.sequence
        }))
    }

    /// Remove the predecessor's private bytes while retaining the retry proof.
    fn complete_rotation_secret(&self, operation: &str, sequence: u64) -> io::Result<()> {
        let mut rotation = self.rotation_secret()?.ok_or(io::ErrorKind::NotFound)?;
        if rotation.operation_id != operation
            || rotation.sequence != sequence
            || !rotation.commit_requested
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if !rotation.completed {
            let predecessor = public_of(&rotation.previous);
            rotation.previous.zeroize();
            rotation.previous = predecessor.0;
            rotation.completed = true;
            self.save_rotation_secret(&rotation)?;
        }
        Ok(())
    }

    /// Erase obsolete rotation material after the active key has been acknowledged.
    fn discard_rotation_journal(&self) -> io::Result<()> {
        remove_record(&self.root.join("rotation.key"))
    }
}

/// Derive the public identity without allocating or exporting the raw private key.
fn public_of(bytes: &[u8; PRIVATE_BYTES]) -> PublicKey {
    PublicKey(*X25519PublicKey::from(&StaticSecret::from(*bytes)).as_bytes())
}

/// Use the system CSPRNG before publishing a new local data-plane identity.
fn random(bytes: &mut [u8]) -> io::Result<()> {
    SystemRandom::new()
        .fill(bytes)
        .map_err(|_| io::Error::other("System random generator unavailable."))
}

/// Inspect an owner-only regular file without blocking on or following a named pipe or symlink.
fn open_record(path: &Path, writable: bool) -> io::Result<Option<File>> {
    let file = match OpenOptions::new()
        .read(true)
        .write(writable)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != Uid::effective().as_raw()
        || metadata.nlink() != 1
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(Some(file))
}

/// Read a bounded public record without a second snapshot-sized byte buffer.
fn read_json<T: DeserializeOwned>(path: &Path, max: u64) -> io::Result<Option<T>> {
    let Some(file) = open_record(path, false)? else {
        return Ok(None);
    };
    if file.metadata()?.len() > max {
        return Err(io::ErrorKind::InvalidData.into());
    }
    serde_json::from_reader(io::BufReader::new(file))
        .map(Some)
        .map_err(io::Error::other)
}

/// Read exactly one fixed-size sensitive record and clear it on all return paths.
fn read_secret(path: &Path, size: usize) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(mut file) = open_record(path, false)? else {
        return Ok(None);
    };
    if file.metadata()?.len() != u64::try_from(size).map_err(io::Error::other)? {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Zeroizing::new(vec![0; size]);
    file.read_exact(&mut bytes)?;
    Ok(Some(bytes))
}

/// Serialize public data directly to the staged file.
fn write_json(path: &Path, value: &impl Serialize) -> io::Result<()> {
    write_record(path, |file| {
        let mut buffered = io::BufWriter::new(file);
        serde_json::to_writer(&mut buffered, value).map_err(io::Error::other)?;
        buffered.flush()
    })
}

/// Publish a secure record with a private temporary while holding the directory lease.
fn write_record(path: &Path, write: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<()> {
    let root = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let temporary = root.join(INCOMPLETE_WRITE);
    let _ = open_record(path, false)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(&temporary)?;
    let result = (|| {
        write(&mut file)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        ProviderStore::directory(root)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

/// Remove only a verified record and make the removal durable before allowing another start.
fn remove_record(path: &Path) -> io::Result<()> {
    if open_record(path, false)?.is_some() {
        fs::remove_file(path)?;
        ProviderStore::directory(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()?;
    }
    Ok(())
}

/// Verify the provider's durable key and exclusive lease without opening a tunnel.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{
            node::Node,
            packet_flow_host::{
                NetworkSettings, OpenPacketFlow, PacketFlowHost, SettingsOwner, SettingsUpdate,
            },
        },
        enrolment::Enrolment,
    };
    use std::{
        net::UdpSocket,
        os::unix::fs::DirBuilderExt,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    /// Removes only the fixture directory created by this test.
    struct Fixture(PathBuf);
    impl Drop for Fixture {
        /// Retire the test-owned records even when an assertion fails.
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Give each test an exclusive private directory in its own temporary root.
    fn fixture() -> io::Result<Fixture> {
        let mut name = [0; 16];
        random(&mut name)?;
        let directory = std::env::temp_dir().join(format!(
            "infraternal-provider-{:032x}",
            u128::from_ne_bytes(name)
        ));
        fs::DirBuilder::new().mode(0o700).create(&directory)?;
        Ok(Fixture(directory))
    }

    /// An overlapping restore cannot regenerate a `WireGuard` key or replace an accepted record.
    #[test]
    fn provider_keeps_its_key_across_exclusive_leases() -> io::Result<()> {
        let fixture = fixture()?;
        let store = ProviderStore::open(&fixture.0)?;
        let (_, key) = ProviderStore::open_private(&fixture.0)?;
        store.record_interface(&key)?;
        assert!(ProviderStore::open(&fixture.0).is_err());
        drop(store);
        let reopened = ProviderStore::open(&fixture.0)?;
        let (_, restored) = ProviderStore::open_private(&fixture.0)?;
        assert_eq!(restored, key);
        assert_eq!(reopened.recorded_interface()?, Some(key));
        Ok(())
    }

    /// A provider restores bounded client coordinates and refuses server-role material.
    #[test]
    fn provider_restores_only_client_relay_lists() -> io::Result<()> {
        use crate::relay_list::{RelayEntry, RelayList, ServeRelay};

        let fixture = fixture()?;
        let _lease = ProviderStore::open(&fixture.0)?;
        assert!(ProviderStore::load_relays(&fixture.0)?.is_none());
        let mut list = RelayList {
            relays: vec![RelayEntry {
                name: "localhost".into(),
                port: 443,
                addresses: Vec::new(),
                websocket: true,
            }],
            serve: None,
        };
        ProviderStore::save_relays(&fixture.0, &list)?;
        assert_eq!(ProviderStore::load_relays(&fixture.0)?, Some(list.clone()));
        list.relays[0].port = 0;
        write_json(&fixture.0.join("relays.json"), &list)?;
        assert!(ProviderStore::load_relays(&fixture.0).is_err());
        list.relays[0].port = 443;
        list.serve = Some(ServeRelay {
            name: "localhost".into(),
            port: 443,
            websocket: true,
            leaf: "unused fixture leaf".into(),
            roots: vec!["unused fixture root".into()],
            revoked: Vec::new(),
        });
        write_json(&fixture.0.join("relays.json"), &list)?;
        assert!(ProviderStore::load_relays(&fixture.0).is_err());
        Ok(())
    }

    /// Records the provider callback without touching the build host's network settings.
    #[derive(Default)]
    struct FixtureSettings(AtomicUsize);

    impl SettingsOwner for FixtureSettings {
        /// The worker's shutdown is the only settings update in this fixture.
        fn install(&self, settings: Option<NetworkSettings>) -> SettingsUpdate<'_> {
            assert!(settings.is_none());
            self.0.fetch_add(1, Ordering::Relaxed);
            Box::pin(std::future::ready(Ok(())))
        }
    }

    /// The provider's open flow starts a real `GotaTun` worker and stays closed until policy.
    #[test]
    fn provider_starts_gotatun_with_packets_paused() -> io::Result<()> {
        let fixture = fixture()?;
        let reserved = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        ProviderStore::open(&fixture.0)?.record_listen_port(reserved.local_addr()?.port())?;
        drop(reserved);
        let settings = Arc::new(FixtureSettings::default());
        let (open, ready) = OpenPacketFlow::new(Arc::<FixtureSettings>::clone(&settings));
        let enrolled = Enrolment::new(b"fixture CA", "fixture device", b"fixture key");
        let node =
            Node::<PacketFlowHost>::restore_with_open(&fixture.0, Some(&enrolled), || Ok(open))?;
        assert!(node.active());
        let flow = ready.blocking_recv().map_err(io::Error::other)?;
        assert!(!flow.is_admitting());
        drop(node);
        assert_eq!(settings.0.load(Ordering::Relaxed), 1);
        Ok(())
    }
}
