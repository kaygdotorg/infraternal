# Root-level state of a `build` host (#793): the CI user, its resource slice,
# the sysctls the privileged test row needs, and the Forgejo runner service.
#
# Applied by `system-manager switch` as root (docs/operations/ci.md). It only
# touches what is listed here: the host's own packages, sshd, users and the
# existing sysctl settings stay as the distribution has them.
#
# What it deliberately does not do:
#   - install distro packages (`nft`, `iptables-nft` at /usr/sbin): the
#     privileged test row runs inside a sandbox that bind-mounts the host's
#     /usr, so these must be real distro files. docs/operations/ci.md lists
#     the one `apt-get install` line.
#   - give `infraternal` sudo, a login password or SSH keys. It is a service
#     account; people reach it with `systemd-run --machine` or `sudo -u` as
#     root.
{ lib, pkgs, ... }:
let
  # uid/gid 1500 is fixed because scripts/root-slot-hold names `user-1500.slice`
  # for the build account. Keep the number in step with that script.
  id = 1500;
  home = "/home/infraternal";
  # Where the home profile (nix/hosts/roles/build-host/home.nix) writes the runner's
  # fixed settings, and where the Maintainer puts the one secret part (the
  # `server:` section with the runner uuid and token). See docs/operations/ci.md.
  runnerDir = "${home}/.config/forgejo-runner";
  # Store tools the runner and its job shells need.
  runnerTools = with pkgs; [ bash coreutils git findutils gnugrep gnused gnutar gzip xz curl ];
in
{
  nixpkgs.hostPlatform = "x86_64-linux";

  # --- The CI account ------------------------------------------------------
  users.groups.infraternal.gid = id;
  users.users.infraternal = {
    isNormalUser = true;
    uid = id;
    group = "infraternal";
    inherit home;
    createHome = true;
    description = "infraternal CI runner (host executor)";
    # A store path, so the account has a working shell on the very first
    # activation, before system-manager has built its own profile directory.
    shell = "${pkgs.bashInteractive}/bin/bash";
    # No `wheel`, no `sudo`: jobs run arbitrary branch code as this user.
    extraGroups = [ ];
    # Subordinate id ranges and lingering are NOT set here, on purpose; see
    # the two oneshot services below. system-manager creates accounts with
    # userborn, which writes only passwd, group and shadow, so `subUidRanges`
    # would be silently ignored. Its `linger` option is worse: the generated
    # service runs `loginctl disable-linger` for every user it does not
    # declare, which would switch off other projects' accounts on this shared
    # host. `autoSubUidGidRange` is off so nothing implies a range exists.
    autoSubUidGidRange = false;
  };

  # --- Kernel settings the gate relies on ----------------------------------
  # system-manager cannot set sysctls itself, so this drops the same file a
  # distribution package would. It takes effect at the next boot, or at once
  # with `sysctl --system` (the Maintainer step in docs/operations/ci.md).
  #   kernel.unprivileged_userns_clone  jobs create user namespaces without root
  #   fs.inotify.max_user_instances     dev servers, bun and cargo watchers share
  #                                     one uid; the stock 128 runs out
  environment.etc."sysctl.d/60-infraternal-ci.conf" = {
    text = ''
      kernel.unprivileged_userns_clone = 1
      fs.inotify.max_user_instances = 8192
    '';
    replaceExisting = true;
  };

  # The privileged row opens /dev/net/tun in its sandbox. Loading the module
  # at boot makes the node exist even on a host that has never created a TUN.
  environment.etc."modules-load.d/infraternal-ci.conf" = {
    text = "tun\n";
    replaceExisting = true;
  };

  # --- Subordinate ids and lingering ----------------------------------------
  # Both are one-shot, idempotent and touch only the `infraternal` account.
  #
  # Subordinate ids: the privileged test row maps ids with newuidmap, which
  # needs a range of at least 65536 that overlaps no other user's.
  # /etc/subuid on build-compute01 already gives `debian` 100000-165535, so
  # this range starts at 200000. The guard makes a second run (every
  # `system-manager switch`) a no-op, and never edits an existing entry.
  systemd.services.infraternal-subids = {
    description = "Subordinate uid/gid ranges for infraternal";
    wantedBy = [ "system-manager.target" ];
    # The account must exist before usermod can name it.
    after = [ "userborn.service" ];
    wants = [ "userborn.service" ];
    path = [ pkgs.shadow pkgs.gnugrep ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
    };
    script = ''
      set -eu
      if ! grep -q '^infraternal:' /etc/subuid; then
        usermod --add-subuids 200000-265535 infraternal
      fi
      if ! grep -q '^infraternal:' /etc/subgid; then
        usermod --add-subgids 200000-265535 infraternal
      fi
    '';
  };

  # Lingering keeps the user's systemd instance (and `$XDG_RUNTIME_DIR`) alive
  # with no login, for tools that expect a user manager inside a job. This is
  # the plain `enable-linger` for one user, which changes nobody else.
  systemd.services.infraternal-linger = {
    description = "Enable lingering for infraternal";
    wantedBy = [ "system-manager.target" ];
    after = [ "userborn.service" "systemd-logind.service" ];
    wants = [ "userborn.service" ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = "/usr/bin/loginctl enable-linger infraternal";
    };
  };

  # --- Resource slice -------------------------------------------------------
  # All CI work (the runner and every job it forks) lives in this slice, so a
  # runaway build cannot starve the operating system or, later, the equal
  # slice for the other project that will share this host.
  #   CPUWeight  relative share under contention; 100 is the systemd default,
  #              so two equal slices split the CPU evenly.
  #   MemoryMax  hard cap. The host has 82 GB; this leaves about 18 GB for the
  #              OS, the Nix daemon and page cache headroom.
  #   TasksMax   a fork-bomb guard; cargo and test rows spawn thousands.
  systemd.slices."infraternal-ci" = {
    description = "infraternal CI jobs";
    sliceConfig = {
      CPUWeight = 100;
      MemoryMax = "64G";
      TasksMax = 32768;
    };
  };

  # --- The runner ----------------------------------------------------------
  systemd.services.forgejo-runner = {
    description = "Forgejo Actions runner (infraternal CI, host executor)";
    wantedBy = [ "system-manager.target" ];
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];

    # Inert until the Maintainer has registered the runner and written the
    # connection file. Without it the service is skipped, not crash-looping.
    unitConfig.ConditionPathExists = "${runnerDir}/connection.yml";

    # Tools the runner itself needs to start jobs. Job steps run with this
    # PATH (host executor), so it also holds what the workflow's shell and
    # checkout use.
    path = runnerTools;
    # The `path` option alone would leave only store directories, hiding the
    # distribution's own tools from jobs (/usr/bin/newuidmap, /usr/sbin/nft).
    # So the PATH is spelled out: store tools first, then Determinate Nix, then
    # the distribution. gate.yml puts the same Nix directory in front, so a
    # step behaves the same when run by hand.
    environment.PATH = lib.mkForce (
      lib.makeBinPath runnerTools
      + ":/nix/var/nix/profiles/default/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    );

    serviceConfig = {
      User = "infraternal";
      Group = "infraternal";
      Slice = "infraternal-ci.slice";
      WorkingDirectory = home;

      # The runner reads one config file: the fixed settings from the home
      # profile followed by the Maintainer's connection file (which holds the
      # token). Concatenating them into a private runtime file keeps the token
      # out of the Nix store, out of argv and out of the environment. The
      # pre-step runs as the service user and the runtime directory is 0700,
      # so no other account can read the result. The service's own umask stays
      # at the default, because job steps inherit it.
      RuntimeDirectory = "forgejo-runner";
      RuntimeDirectoryMode = "0700";
      ExecStartPre = pkgs.writeShellScript "forgejo-runner-config" ''
        set -eu
        umask 077
        base=${runnerDir}/base.yml
        connection=${runnerDir}/connection.yml
        if [ ! -r "$base" ]; then
          echo "missing $base: apply the home profile first (docs/operations/ci.md)" >&2
          exit 1
        fi
        cat -- "$base" "$connection" > "$RUNTIME_DIRECTORY/config.yml"
      '';
      ExecStart = "${pkgs.forgejo-runner}/bin/forgejo-runner daemon --config /run/forgejo-runner/config.yml";
      # No ExecReload, on purpose. The runner traps only SIGINT and SIGTERM, so
      # a SIGHUP would kill it at once, and system-manager reloads a changed
      # unit on `switch`: that would cut running gates off. Without it, a
      # switch does a clean stop (SIGTERM, jobs drain up to
      # `shutdown_timeout`) and start, which also re-runs ExecStartPre.

      Restart = "on-failure";
      RestartSec = 10;
      # Let a running job finish on a stop; `runner.shutdown_timeout` in the
      # home profile is the real limit and this must be larger than it.
      TimeoutStopSec = "15min";
      # Jobs spawn long process trees; on stop, kill every one of them.
      KillMode = "control-group";
    };
  };
}
