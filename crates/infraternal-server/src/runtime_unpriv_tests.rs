//! How the embedded infraternal agent starts in each install scope (D436, #892).
//!
//! The rule takes the effective uid and the system data folder as values, so every case runs
//! as an ordinary account; nothing here needs root or the real `/var/lib/infraternal`.
use super::{EmbeddedStartup, create_private_mesh_folder, embedded_startup};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// The unprivileged system server hands its child `<data>/sessions`, skips the host binding
/// (it runs only for the rootful and user servers, J501), and tells the child to refuse shells as
/// the server's own account (D422).
#[test]
fn unpriv_startup_uses_data_sessions_and_skips_the_host_binding() {
    let system = Path::new("/srv/test/infraternal/server");
    assert_eq!(
        embedded_startup(991, system, system),
        EmbeddedStartup {
            bind_mesh_identity: false,
            sessions: Some(system.join("sessions")),
            refuse_own_account: true,
            private_mesh_folder: true,
        }
    );
}

/// A root server on the same folder keeps today's start: host binding, default sessions.
#[test]
fn unpriv_startup_root_on_system_folder_binds_and_keeps_default_sessions() {
    let system = Path::new("/srv/test/infraternal/server");
    assert_eq!(
        embedded_startup(0, system, system),
        EmbeddedStartup {
            bind_mesh_identity: true,
            sessions: None,
            refuse_own_account: false,
            private_mesh_folder: false,
        }
    );
}

/// A per-user or development server elsewhere is unchanged, whoever runs it.
#[test]
fn unpriv_startup_other_folders_are_unchanged() {
    let system = Path::new("/srv/test/infraternal/server");
    for data in [
        Path::new("/home/a/.local/state/infraternal"),
        Path::new("/srv/test/infraternal"),
        Path::new("/srv/test/infraternal/server/nested"),
    ] {
        for euid in [0, 1000] {
            assert_eq!(
                embedded_startup(euid, data, system),
                EmbeddedStartup {
                    bind_mesh_identity: true,
                    sessions: None,
                    refuse_own_account: false,
                    private_mesh_folder: false,
                },
                "{} as {euid}",
                data.display()
            );
        }
    }
}

/// The mesh folder is created private, and an existing one is left exactly as it was, so a
/// second start (or a folder the mesh plugin already filled) never fails or changes mode.
#[test]
fn unpriv_startup_creates_a_private_mesh_folder_once() {
    let root = std::env::temp_dir().join(format!("unpriv-mesh-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&root).unwrap();
    let mesh = root.join("mesh");
    create_private_mesh_folder(&mesh).unwrap();
    let mode = std::fs::metadata(&mesh).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
    std::fs::write(mesh.join("kept"), b"x").unwrap();
    create_private_mesh_folder(&mesh).unwrap();
    assert!(mesh.join("kept").exists());
    assert!(create_private_mesh_folder(&root.join("missing/mesh")).is_err());
    std::fs::remove_dir_all(&root).unwrap();
}
