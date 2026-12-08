# Host configurations for the machines that run our build and test jobs (#793).
#
# This is a separate flake on purpose. The repository's root flake carries the
# toolchain and the release package; every `nix develop` and release build
# evaluates it. The host roles here pull in system-manager and home-manager,
# which a developer or a release build never needs, so they live in their own
# flake with their own `flake.lock`. Changing a host role cannot move a
# toolchain pin, and bumping the toolchain cannot move a host.
#
# Roles:
#   build  An x86_64 Debian machine that runs one Forgejo Actions runner for
#          `scripts/verify fast`. See `docs/operations/ci.md` for the commands
#          that apply it. Nothing here is applied automatically.
#
# Check that a role evaluates and builds (no activation, safe anywhere):
#   nix build ./nix/hosts#systemConfigs.build.config.build.toplevel --no-link
#   nix build ./nix/hosts#homeConfigurations.infraternal-build.activationPackage --no-link
{
  description = "infraternal build host roles (system-manager and home-manager)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # system-manager manages the root-level parts (user, slice, service,
    # sysctl) on a distribution that is not NixOS. It follows our nixpkgs, as
    # its own documentation requires.
    system-manager = {
      url = "github:numtide/system-manager";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # home-manager owns the files inside the `infraternal` home directory.
    home-manager = {
      url = "github:nix-community/home-manager";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, system-manager, home-manager, ... }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
    in {
      # The two tools, pinned by this flake's lock, so `nix run .#<tool>` uses
      # the exact versions the configurations were evaluated with.
      packages.${system} = {
        system-manager = system-manager.packages.${system}.default;
        home-manager = home-manager.packages.${system}.default;
      };

      # Root-level state, applied as root with `system-manager switch`. It
      # does not run home-manager: the two layers are applied separately so a
      # failure in one is easy to place, and the home profile needs no root.
      systemConfigs.build = system-manager.lib.makeSystemConfig {
        modules = [ ./build/system.nix ];
      };

      # The `infraternal` user's own files, applied as that user with
      # `home-manager switch` (after the system layer has created the user).
      homeConfigurations.infraternal-build = home-manager.lib.homeManagerConfiguration {
        inherit pkgs;
        modules = [ ./build/home.nix ];
      };
    };
}
