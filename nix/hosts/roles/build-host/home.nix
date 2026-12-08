# Home profile of the `infraternal` CI user on a `build` host (#793).
#
# Applied as that user with `home-manager switch` (docs/operations/ci.md).
# It writes the runner's fixed settings (`base.yml`), makes sure the scratch
# directories the gate expects exist, and puts a few tools in the user's
# profile. The secret part of the runner configuration (the `server:` section
# with its uuid and token) is NOT here: it lives only in
# `~/.config/forgejo-runner/connection.yml`, written by the Maintainer at
# registration time.
{ lib, pkgs, ... }:
let
  home = "/home/infraternal";
  yaml = pkgs.formats.yaml { };

  # Runner settings, as the runner's own config schema defines them.
  runnerBase = {
    log = { level = "info"; job_level = "info"; };
    runner = {
      # Written by the old interactive registration flow; unused with a
      # `server.connections` entry but the key must name a writable path.
      file = "${home}/.config/forgejo-runner/.runner";
      # How many jobs run at once. Raise it once `scripts/verify fast` is
      # known to fit the CPU and memory slice twice over.
      capacity = 2;
      timeout = "3h";
      # A stop (or a config change) waits this long for running jobs. Keep it
      # below the unit's TimeoutStopSec (15 min).
      shutdown_timeout = "10m";
      # One label, host executor: steps run directly as this user in a shell
      # the runner forks. There is no container engine on the host, so a
      # `docker:` label would never match anything.
      labels = [ "x86_64:host" ];
    };
    # Slice 1 has no cache (#793 scope); a job that wants one must say so.
    cache.enabled = false;
    host.workdir_parent = "${home}/.cache/act";
  };
in
{
  home.username = "infraternal";
  home.homeDirectory = home;
  # Frozen at the release this profile was written for. It selects defaults
  # for stateful options only; do not bump it to "upgrade".
  home.stateVersion = "25.05";

  # Tools a job may call outside `nix develop`: checkout and log handling.
  # The build toolchain comes from the repository's own dev shell, not here.
  home.packages = with pkgs; [ curl jq ];

  programs.git = {
    enable = true;
    # Jobs only fetch; this identity is never used to publish anything.
    settings.user = {
      name = "infraternal-ci";
      email = "ci@infraternal.invalid";
    };
  };

  xdg.configFile."forgejo-runner/base.yml".source = yaml.generate "base.yml" runnerBase;

  # Private scratch space for the gate: a short 0700 directory for TMPDIR
  # (long paths overflow unix-socket names), the per-run cargo target
  # directories, and the runner's working directory parent. Created at
  # activation so a job never races to create them.
  #
  # The runner's config directory is tightened here too: home-manager creates
  # it 0755 when it links base.yml, and it is where the Maintainer later puts
  # connection.yml (the runner token). `mkdir -m` does not change an existing
  # directory, hence the explicit chmod.
  home.activation.ciDirectories = lib.hm.dag.entryAfter [ "writeBoundary" ] ''
    run mkdir -p -m 0700 "${home}/.t" "${home}/.cache/ci" "${home}/.cache/act"
    run chmod 0700 "${home}/.config/forgejo-runner"
  '';
}
