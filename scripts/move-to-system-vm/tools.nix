# The programs `scripts/move-to-system-vm/run` needs on the build host (#795):
# qemu to boot the throwaway Debian VM unprivileged, and xorriso to write its
# cloud-init seed. Built from the nixpkgs pin in flake.lock (no second pin).
let
  lock = builtins.fromJSON (builtins.readFile ../../flake.lock);
  locked = lock.nodes.nixpkgs.locked;
  nixpkgs = builtins.fetchTree {
    inherit (locked) type owner repo rev narHash;
  };
  pkgs = import nixpkgs { system = "x86_64-linux"; };
in
pkgs.symlinkJoin {
  name = "move-to-system-vm-tools";
  paths = [ pkgs.qemu_kvm pkgs.xorriso ];
}
