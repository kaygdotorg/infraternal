//! Builds the existing journaled enrollment, activation, start and linger steps for SSH setup (#190).

/// Enroll into private staged state before replacing a running installation.
pub(super) fn join(url: &str) -> String {
    format!(
        r#"
stage="$base/.bootstrap-lock"
[ -f "$stage/kind" ] && [ ! -L "$stage" ] || exit 71
[ "$(cat "$stage/transaction")" = "$transaction" ] || exit 72
# Retain the host's existing identity for immutable same-key re-enrollment.
# A preflight-prepared state copy already contains the proved private key.
# The copy stays in its private host-local transaction, never crossing SSH.
if [ ! -e "$stage/state" ] && [ ! -L "$stage/state" ]; then
    if [ -d "$base/state" ] && [ ! -L "$base/state" ]; then cp -a "$base/state" "$stage/state"; else mkdir -m 700 "$stage/state"; fi
fi
[ -d "$stage/state" ] && [ ! -L "$stage/state" ] && [ -O "$stage/state" ] && [ "$(stat -c '%a' "$stage/state")" = 700 ] || exit 71
# Enrollment writes only the staged identity and returns before service activation.
# Shim rendezvous belongs to the live service, outside identity replacement.
"$stage/payload" agent --data "$stage/state" join {} --enroll-only >/dev/null
"#,
        crate::transport::shell_quote(url)
    )
}

/// The shell lines that write the agent's systemd unit into `$stage/unit`.
///
/// A macro, not a `const`, so [`ACTIVATE`] can splice the same literal in with
/// `concat!` and the tests can run exactly the lines that ship. It reads the
/// prelude's `$host`, `$base`, `$manager` and `$wanted`, plus `$stage`.
///
/// A root unit relabels its binary `bin_t` before every start (#401). ACTIVATE
/// labels the payload once, but a later `restorecon` or full relabel puts the
/// file back to `/var/lib`'s `var_lib_t`, which systemd then refuses with
/// `203/EXEC`; the agent can't heal itself because it never gets to run. `+`
/// runs the step as root outside the unit's sandboxing, `-` means it can never
/// fail the unit, and the selinuxfs check makes it a no-op where `SELinux` is
/// absent or disabled. `chcon` follows `bin/current` to `bin/live`. No `$` and
/// no `;` appear in it, because systemd expands the one and splits on the
/// other in `Exec` lines. A rootless unit has no step: its binary under
/// `~/.local/share` is already executable for the account's service manager.
/// The mode comes from `$manager`, which the prelude sets from the install mode.
/// The root system service waits for `network-online.target`; a rootless unit
/// stays in its user manager and does not pull the system target into that manager.
macro_rules! service_unit {
    () => {
        r#"{
    printf '# infraternal bootstrap %s\n[Unit]\nDescription=infraternal host daemon\nStartLimitIntervalSec=0\n' "$host"
    if [ "$manager" = systemctl ]; then
        printf 'After=network-online.target\nWants=network-online.target\n'
    fi
    printf '[Service]\n'
    if [ "$manager" = systemctl ]; then
        printf 'ExecStartPre=-+/bin/sh -c "[ ! -e /sys/fs/selinux/enforce ] || chcon -t bin_t %s/bin/current"\n' "$base"
    fi
    printf 'ExecStart="%s/bin/current" agent --data "%s/state" --state "%s/sessions" run\nRestart=always\nRestartSec=2\nKillMode=process\nDelegate=yes\n[Install]\nWantedBy=%s\n' "$base" "$base" "$base" "$wanted"
} > "$stage/unit"
"#
    };
}

/// Publish the staged image, canonical launcher and optional short CLI symlink.
///
/// On NixOS (`/etc/NIXOS`) the root unit is never ours to write: NixOS builds
/// `/etc/systemd/system` from the person's configuration, read-only, and the
/// system service comes from the infraternal NixOS module (#795,
/// `install_scope::NIXOS_MODULE`). There the unit must be a link to
/// a regular file in `/nix/store` whose first line is the module's marker,
/// checked in that order so the marker is never read from anything but a
/// store file (a link to a FIFO or a device would block it). If it is, `$module`
/// is set: the unit is kept exactly as it is and never written, backed up,
/// enabled or disabled, and only `$base` changes. Without the module the step
/// refuses (exit 71) before anything changes, because the write would fail on
/// the read-only folder. A symlinked unit is refused everywhere else, as before,
/// so [`START`] can tell the module's unit from ours by the link alone.
pub(super) const ACTIVATE: &str = concat!(
    r##"
stage="$base/.bootstrap-lock"
[ "$(cat "$stage/transaction")" = "$transaction" ] || exit 72
if [ -e "$launcher" ] || [ -L "$launcher" ]; then
    [ -L "$launcher" ] && [ "$(readlink "$launcher")" = "$base/bin/current" ] || exit 71
    : > "$stage/had-launcher"
fi
module=no
if [ "$manager" = systemctl ] && [ -e /etc/NIXOS ]; then
    [ -L "$unit" ] && [ -f "$unit" ] || exit 71
    case "$(readlink -f "$unit")" in /nix/store/*) ;; *) exit 71 ;; esac
    [ "$(head -n 1 "$unit")" = "# infraternal nixos module" ] && module=yes || exit 71
elif [ -e "$unit" ] || [ -L "$unit" ]; then
    [ -f "$unit" ] && [ ! -L "$unit" ] && grep -Fxq "# infraternal bootstrap $host" "$unit" || exit 71
    cp "$unit" "$stage/previous-unit"
fi
[ $module = yes ] || ! $manager is-enabled infraternal-agent.service >/dev/null 2>&1 || : > "$stage/was-enabled"
$manager is-active infraternal-agent.service >/dev/null 2>&1 && : > "$stage/was-active" || :
# Conventional replacement suffixes may belong to another writer. Refuse them
# before activation; build all our replacements inside the owned transaction.
for replacement in "$base/bin/current.new" "$launcher.new" "$unit.new"; do
    [ ! -e "$replacement" ] && [ ! -L "$replacement" ] || exit 71
done
mkdir -p "$base/bin" "$(dirname "$unit")"
"##,
    // The launcher's folder (`/usr/local/bin` in root mode) is for every
    // account. Under this script's umask 077 a missing one, or a missing
    // folder above it, would be created 0700 and hide the command from
    // everyone but root, so it is made with umask 022 (J1087 #7); `mkdir -m`
    // would cover only the last folder. Kept to one shell line outside this
    // comment: the root command is within bytes of the 128 KiB single
    // argument limit (`every_setup_command_fits_one_kernel_argument_in_both_modes`).
    r##"(umask 022; mkdir -p "$(dirname "$launcher")")
# SELinux: systemd starts the service only from an executable file type, and
# the payload inherited /var/lib's var_lib_t (203/EXEC, #401). Keep its user,
# role and level, set bin_t and check it, before the running service stops.
# Rootless installs under ~/.local/share are already executable for the
# account's own service manager, so they are left as they are.
if [ "$(id -u)" = 0 ] && [ -e /sys/fs/selinux/enforce ]; then
    chcon -t bin_t "$stage/payload" 2>/dev/null || exit 78
    [ "$(stat -c '%C' "$stage/payload" | cut -d: -f3)" = bin_t ] || exit 78
fi
# Rename the old live binary/state into the transaction, not into a disposable
# upload file. This makes failures after a service stop explicitly reversible.
# Replacing a running daemon requires an acknowledged stop; otherwise its old
# authenticated connection could conceal a failed upgrade.
# Intent survives an interrupted reply after the manager stopped the old service.
: > "$stage/stopping"
if [ -f "$stage/was-active" ]; then
    if ! $manager stop infraternal-agent.service >/dev/null 2>&1; then
        : > "$stage/stop-refused"
        exit 1
    fi
else
    $manager stop infraternal-agent.service >/dev/null 2>&1 || :
fi
# Transfer lifetime ownership from the staging lease while replacing artifacts (#230).
handoff_setup_lease "$stage/payload" yes
# Journal ownership before replacement, after stopping the previous service.
# A refused prior stop is separate from an unknown/interrupted reply.
: > "$stage/activating"
if [ -e "$base/bin/live" ]; then : > "$stage/had-binary"; mv "$base/bin/live" "$stage/previous-binary"; fi
: > "$stage/replacing-binary"
mv "$stage/payload" "$base/bin/live"
if [ -e "$base/state" ]; then : > "$stage/had-state"; mv "$base/state" "$stage/previous-state"; fi
: > "$stage/replacing-state"
mv "$stage/state" "$base/state"
ln -s "$base/bin/live" "$stage/current"
mv -Tf "$stage/current" "$base/bin/current"
ln -s "$base/bin/current" "$stage/launcher"
: > "$stage/replacing-launcher"
mv -Tf "$stage/launcher" "$launcher"
# Create without replacement: even a dangling foreign infra belongs to its owner.
# Journal intent first so an interrupted activation can retire only our new link.
alias="${launcher%/*}/infra"
if [ ! -e "$alias" ] && [ ! -L "$alias" ]; then
    : > "$stage/creating-alias"
    if ! ln -sT infraternal "$alias"; then
        rm -f "$stage/creating-alias"
        printf 'ALIAS skipped\n'
    fi
elif [ ! -L "$alias" ] || [ "$(stat -c '%u' "$alias")" != "$(id -u)" ] || [ "$(readlink "$alias")" != infraternal ]; then
    printf 'ALIAS skipped\n'
fi
"##,
    service_unit!(),
    r#"if [ $module = yes ]; then rm -f "$stage/unit"; else
: > "$stage/replacing-unit"
mv -f "$stage/unit" "$unit"
fi
"#
);

/// Start the installed service. A symlinked unit here can only be the NixOS
/// module's, which [`ACTIVATE`] checked: its configuration already enables it,
/// so it is only started (#795).
pub(super) const START: &str = r#"
stage="$base/.bootstrap-lock"
[ ! -L "$stage" ] && [ "$(cat "$stage/transaction")" = "$transaction" ] || exit 72
# Keep the lease without the lifetime lock, then release this shell's copy so
# the service takes that lock itself before binding (#230).
handoff_setup_lease "$base/bin/live" no
$manager daemon-reload
exec 6<&-
if [ -L "$unit" ]; then $manager start infraternal-agent.service; else $manager enable --now infraternal-agent.service; fi
"#;

pub(super) const LINGER: &str = r#"
stage="$base/.bootstrap-lock"
[ "$(cat "$stage/transaction")" = "$transaction" ] || exit 72
if ! command -v loginctl >/dev/null 2>&1; then printf 'no\n'; exit 0; fi
uid=$(id -u)
if [ "$(loginctl show-user "$uid" -p Linger --value 2>/dev/null || :)" = yes ]; then printf 'yes\n'; exit 0; fi
# Intent precedes mutation so interrupted policy calls remain reversible.
: > "$stage/linger-requested"
if ! loginctl --no-ask-password enable-linger "$uid" >/dev/null 2>&1; then
    # An acknowledged refusal owns no policy change. Interrupted calls retain
    # intent, but later external enablement must not belong to this attempt.
    rm -f "$stage/linger-requested"
    printf 'no\n'
    exit 0
fi
state=$(loginctl show-user "$uid" -p Linger --value 2>/dev/null || :)
case "$state" in
    yes) printf 'yes\n';;
    no) rm -f "$stage/linger-requested"; printf 'no\n';;
    *) printf 'no\n';;
esac
"#;

#[cfg(test)]
mod tests {
    //! The unit that ACTIVATE writes, rendered by running its real shell lines.

    /// The relabel step a root unit must carry (#401): before every start, as
    /// root (`+`), give the binary `bin_t` again, so a `restorecon` or a full
    /// relabel can't leave systemd refusing it with `203/EXEC`. `-` keeps any
    /// failure from failing the unit, and the selinuxfs check makes it a no-op
    /// where `SELinux` is absent or disabled.
    const ROOT_RELABEL: &str = r#"ExecStartPre=-+/bin/sh -c "[ ! -e /sys/fs/selinux/enforce ] || chcon -t bin_t /var/lib/infraternal/bin/current""#;

    /// Run `service_unit!()` with the prelude values of one install mode and
    /// return the unit it wrote. Each call gets its own stage directory:
    /// tests run in parallel, and two renders of one mode must not share it.
    fn render(base: &str, manager: &str, wanted: &str) -> String {
        static RENDERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let stage = std::env::temp_dir().join(format!(
            "infraternal-unit-test-{}-{}-{}",
            std::process::id(),
            wanted,
            RENDERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&stage).unwrap();
        let status = std::process::Command::new("sh")
            .arg("-euc")
            .arg(service_unit!())
            .env("host", "0123456789abcdef0123456789abcdef")
            .env("base", base)
            .env("manager", manager)
            .env("wanted", wanted)
            .env("stage", &stage)
            .status()
            .unwrap();
        assert!(status.success());
        let unit = std::fs::read_to_string(stage.join("unit")).unwrap();
        std::fs::remove_dir_all(&stage).unwrap();
        unit
    }

    /// The root unit waits for network-online and relabels its binary before
    /// every start, ahead of `ExecStart`, while keeping setup checks intact.
    #[test]
    fn root_unit_relabels_its_binary_before_every_start() {
        let unit = render("/var/lib/infraternal", "systemctl", "multi-user.target");
        let lines: Vec<&str> = unit.lines().collect();
        let relabel = lines.iter().position(|line| *line == ROOT_RELABEL);
        let start = lines.iter().position(|line| line.starts_with("ExecStart="));
        assert!(relabel.is_some(), "{unit}");
        assert!(relabel < start, "{unit}");
        assert!(lines.contains(
            &r#"ExecStart="/var/lib/infraternal/bin/current" agent --data "/var/lib/infraternal/state" --state "/var/lib/infraternal/sessions" run"#
        ));
        assert!(lines.contains(&"KillMode=process"));
        assert!(lines.contains(&"WantedBy=multi-user.target"));
        assert!(lines.contains(&"After=network-online.target"));
        assert!(lines.contains(&"Wants=network-online.target"));
        // systemd expands `$` and splits commands on a lone `;` in Exec lines.
        assert!(!ROOT_RELABEL.contains('$') && !ROOT_RELABEL.contains(';'));
    }

    /// The NixOS module's agent unit carries every line of the root unit this
    /// installer writes, except the per-host bootstrap marker and the
    /// `[Install]` section that the module's `wantedBy` replaces (#795). So a
    /// NixOS host runs the same service, and a change to one fails here until
    /// the other follows.
    #[test]
    fn the_nixos_module_runs_the_same_root_service() {
        use infraternal_plugin_api::install_scope::{NIXOS_MODULE, NIXOS_MODULE_MARKER};
        let unit = render("/var/lib/infraternal", "systemctl", "multi-user.target");
        let module = NIXOS_MODULE
            .split("systemd.units.\"infraternal-agent.service\"")
            .nth(1)
            .and_then(|rest| rest.split("'';").next())
            .unwrap();
        let module: Vec<&str> = module.lines().map(str::trim).collect();
        assert!(module.contains(&NIXOS_MODULE_MARKER));
        let shipped = unit
            .lines()
            .filter(|line| !line.starts_with("# infraternal bootstrap "))
            .take_while(|line| *line != "[Install]");
        for line in shipped {
            assert!(module.contains(&line), "the module lacks {line:?}");
        }
        assert!(module.contains(&"ConditionPathExists=/var/lib/infraternal/bin/current"));
    }

    /// Run ACTIVATE's NixOS unit check alone, with `/etc/NIXOS` and `/nix/store` moved into
    /// `root`, against the unit link `unit`. Returns the exit code and the `$module` it set.
    fn nixos_unit_check(root: &std::path::Path, unit: &std::path::Path) -> (Option<i32>, String) {
        let start = super::ACTIVATE.find("module=no\n").unwrap();
        let end = super::ACTIVATE[start..].find("\nelif ").unwrap() + start;
        let block = super::ACTIVATE[start..end]
            .replace("/etc/NIXOS", root.join("NIXOS").to_str().unwrap())
            .replace("/nix/store/", &format!("{}/", root.join("store").display()));
        let output = std::process::Command::new("timeout")
            .args([
                "10",
                "sh",
                "-c",
                &format!("{block}\nfi\nprintf %s \"$module\""),
            ])
            .env("manager", "systemctl")
            .env("unit", unit)
            .output()
            .unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    }

    /// On NixOS the unit must be a link to a regular store file before its first line is
    /// read: a link to a FIFO, to `/dev/zero` or outside the store is refused (71) at once,
    /// never read; only the marked store file is the module's (#795).
    #[test]
    fn the_nixos_unit_is_checked_before_its_marker_is_read() {
        let root =
            std::env::temp_dir().join(format!("infraternal-nixos-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("store")).unwrap();
        std::fs::write(root.join("NIXOS"), b"").unwrap();
        let root = std::fs::canonicalize(&root).unwrap();
        let module = root.join("store/module.service");
        std::fs::write(&module, "# infraternal nixos module\n[Unit]\n").unwrap();
        let unmarked = root.join("store/other.service");
        std::fs::write(&unmarked, "[Unit]\n").unwrap();
        let outside = root.join("outside.service");
        std::fs::write(&outside, "# infraternal nixos module\n").unwrap();
        let fifo = root.join("store/fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let link = |name: &str, target: &std::path::Path| {
            let path = root.join(name);
            std::os::unix::fs::symlink(target, &path).unwrap();
            path
        };
        assert_eq!(
            nixos_unit_check(&root, &link("ok", &module)),
            (Some(0), "yes".into())
        );
        for (name, target) in [
            ("unmarked", unmarked.as_path()),
            ("outside", outside.as_path()),
            ("fifo", fifo.as_path()),
            ("zero", std::path::Path::new("/dev/zero")),
        ] {
            assert_eq!(
                nixos_unit_check(&root, &link(name, target)).0,
                Some(71),
                "{name}"
            );
        }
        assert_eq!(nixos_unit_check(&root, &module).0, Some(71), "a plain file");
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A rootless unit is left as it was: its binary under `~/.local/share` is
    /// already executable for the account's own service manager.
    #[test]
    fn rootless_unit_has_no_relabel_step() {
        let unit = render(
            "/home/someone/.local/share/infraternal",
            "systemctl --user",
            "default.target",
        );
        assert!(!unit.contains("ExecStartPre"), "{unit}");
        assert!(unit.lines().any(|line| line == "WantedBy=default.target"));
        assert!(!unit.contains("network-online.target"), "{unit}");
    }
}
