# infraternal agent as the system service on NixOS (#795).
#
# Print this file with `infraternal agent nixos-module`, save it next to your
# configuration (for example /etc/nixos/infraternal-agent.nix), add one line
# to your configuration, and rebuild:
#
#   imports = [ ./infraternal-agent.nix ];
#   sudo nixos-rebuild switch
#
# Then run `infraternal agent move-to-system` as the account whose
# infraternal agent should become the system service. Importing the file is
# enough; `services.infraternal-agent.enable = false;` turns it off again.
#
# What it declares, and why:
# - infraternal-agent.service: the same service lines the installer writes
#   on other distributions, plus a PATH that reaches NixOS's own tools. It
#   runs the infraternal agent's own binary
#   from /var/lib/infraternal, never a /nix/store path. So an infraternal
#   agent update replaces that binary and restarts the service with no
#   rebuild, and garbage collection can't remove it. Until move-to-system
#   has put the binary there, the unit waits (ConditionPathExists).
# - infraternal-agent-undo.service: at boot, finishes undoing a move to the
#   system service that a crash or power cut interrupted. Each move leaves
#   its own undo script in /var/lib/infraternal-promotion and removes it when
#   the move ends either way. It runs before the agent's service, so the agent
#   never starts from a half-finished move, and it fails visibly (in
#   `systemctl --failed`) when an undo does.
#
# To remove the service: remove the import and rebuild. The host's identity
# and data stay in /var/lib/infraternal until you delete them, so the host
# can come back the same way.
{ config, lib, ... }:
{
  options.services.infraternal-agent.enable = lib.mkOption {
    type = lib.types.bool;
    default = true;
    description = "Run the infraternal agent as the system service.";
  };

  config = lib.mkIf config.services.infraternal-agent.enable {
    systemd.units."infraternal-agent.service" = {
      wantedBy = [ "multi-user.target" ];
      text = ''
        # infraternal nixos module
        [Unit]
        Description=infraternal host daemon
        StartLimitIntervalSec=0
        After=network-online.target
        Wants=network-online.target
        ConditionPathExists=/var/lib/infraternal/bin/current
        [Service]
        Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin:/run/current-system/sw/bin
        ExecStartPre=-+/bin/sh -c "[ ! -e /sys/fs/selinux/enforce ] || chcon -t bin_t /var/lib/infraternal/bin/current"
        ExecStart="/var/lib/infraternal/bin/current" agent --data "/var/lib/infraternal/state" --state "/var/lib/infraternal/sessions" run
        Restart=always
        RestartSec=2
        KillMode=process
        Delegate=yes
      '';
    };

    systemd.units."infraternal-agent-undo.service" = {
      wantedBy = [ "multi-user.target" ];
      text = ''
        # infraternal nixos module
        [Unit]
        Description=infraternal: undo an interrupted move to the system service
        ConditionDirectoryNotEmpty=/var/lib/infraternal-promotion
        After=local-fs.target
        Before=infraternal-agent.service
        [Service]
        Type=oneshot
        Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin:/run/current-system/sw/bin
        ExecStart=/bin/sh -c 'rc=0; for undo in /var/lib/infraternal-promotion/*/undo; do if [ -f "$$undo" ] && [ ! -L "$$undo" ]; then /bin/sh "$$undo" || rc=$$?; fi; done; exit $$rc'
      '';
    };
  };
}
