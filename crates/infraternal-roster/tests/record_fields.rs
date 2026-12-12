//! A host record's install mode and execution UID must agree (join-link r2
//! §5, #801). Every verifier refuses a record that breaks the mapping:
//!
//! | Kind | Mode | Execution UID |
//! | --- | --- | --- |
//! | host | system | none |
//! | host | user | some, not 0 |
//! | device | any | none |

#![allow(clippy::unwrap_used)]

/// Shared fixtures: a one-admin genesis, machine keys and keeper signing.
mod common;

use common::{Fixture, machine};
use infraternal_roster::{
    InstallMode, MachineKind, MachineRecord, Operation, RosterError, propose, prove_possession,
};

/// A fresh host record with `mode` and `uid`.
fn host(mode: InstallMode, uid: Option<u32>) -> MachineRecord {
    let (mut record, _) = machine(vec![]);
    record.mode = mode;
    record.execution_uid = uid;
    record
}

/// A system host runs as root and names no UID; any UID is refused.
#[test]
fn a_system_host_with_any_uid_is_refused() {
    assert!(host(InstallMode::System, None).check_fields().is_ok());
    for uid in [0, 1, 501, u32::MAX] {
        assert!(
            matches!(
                host(InstallMode::System, Some(uid)).check_fields(),
                Err(RosterError::Refused(_))
            ),
            "system host with uid {uid}"
        );
    }
}

/// A user host runs as one non-root account: no UID, or UID 0, is refused.
#[test]
fn a_user_host_needs_a_non_root_uid() {
    assert!(host(InstallMode::User, Some(501)).check_fields().is_ok());
    for uid in [None, Some(0)] {
        assert!(
            matches!(
                host(InstallMode::User, uid).check_fields(),
                Err(RosterError::Refused(_))
            ),
            "user host with uid {uid:?}"
        );
    }
}

/// A device never has a UID, in either mode.
#[test]
fn a_device_never_has_a_uid() {
    for mode in [InstallMode::System, InstallMode::User] {
        let mut record = host(mode, None);
        record.kind = MachineKind::Device;
        assert!(record.check_fields().is_ok());
        record.execution_uid = Some(501);
        assert!(record.check_fields().is_err());
    }
}

/// The rule holds where it matters: an admin cannot add such a host, so no
/// verifier ever applies one.
#[test]
fn an_admin_cannot_add_a_host_with_a_wrong_uid() {
    let fx = Fixture::new();
    let verifier = fx.verifier();
    for (mode, uid) in [
        (InstallMode::System, Some(1000)),
        (InstallMode::User, None),
        (InstallMode::User, Some(0)),
    ] {
        let (mut record, secret) = machine(vec![]);
        record.mode = mode;
        record.execution_uid = uid;
        let op = Operation::AddMachine(record);
        let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
        assert!(
            matches!(
                propose(&verifier.view(), op, &fx.admin, Some(proof)),
                Err(RosterError::Refused(_))
            ),
            "{mode:?} host with uid {uid:?}"
        );
    }
}
