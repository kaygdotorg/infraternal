# Development shell: the whole toolchain `scripts/verify fast` needs, from nix.
#
# `nix develop` gives every build machine the same compiler (read from
# rust-toolchain.toml, so the toml stays the single source of truth), the same
# JS runtime and the same helper tools. Nothing is installed outside nix.
{
  description = "infraternal build and development environment";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay }:
    let
      # Use the security release while nixpkgs-unstable still packages 1.4.4.
      bunSecurityRelease = final: prev: {
        bun = prev.bun.overrideAttrs (_: rec {
          version = "1.4.5";
          src = let
            sources = {
              aarch64-darwin = {
                asset = "darwin-aarch64";
                hash = "sha256-tda8LhPK8U5XyJZh6J79Bz/xYWW0G/5DiCYWQQYJzRA=";
              };
              aarch64-linux = {
                asset = "linux-aarch64";
                hash = "sha256-GGVqO/DqVkH1eWrkITt1JVV5pwoP3tLzN5M3hVaM34Q=";
              };
              x86_64-linux = {
                asset = "linux-x64-baseline";
                hash = "sha256-3LI6GKHC//EtV7zvaW27tC62f94p9DgW7LWVRZokxGM=";
              };
            };
            source = sources.${final.stdenvNoCC.hostPlatform.system};
          in final.fetchurl {
            url = "https://github.com/oven-sh/bun/releases/download/bun-v${version}/bun-${source.asset}.zip";
            inherit (source) hash;
          };
        });
      };
      # Share the compiler and Bun pins between the release and dev builds.
      overlays = [ rust-overlay.overlays.default bunSecurityRelease ];
      # verify fast targets Linux; on aarch64-darwin, scripts/macos-build-check
      # is the build and portable-test check (#320).
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system:
        f (import nixpkgs { inherit system overlays; }));
    in {
      packages = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (system:
        let pkgs = import nixpkgs { inherit system overlays; };
        in { default = pkgs.callPackage ./nix/package.nix {
          source = self.outPath;
          revision = self.rev or self.dirtyRev or "";
          epoch = self.lastModified or 0;
        }; });
      devShells = forAll (pkgs:
        let
          # Channel, components and musl targets come from rust-toolchain.toml.
          # The shell adds the arm64 macOS standard library on top, so the "macOS
          # compile" row in scripts/verify can type-check macOS code from Linux
          # (#260). The two iPhone targets (device and Simulator) come the same
          # way, for the "iOS compile" row (#580). The Windows compile row
          # (#70) needs the Windows standard library only. The browser target is
          # there for the "browser core" row and scripts/build-secrets-wasm (#609).
          # These stay out of
          # rust-toolchain.toml: nix/package.nix builds the Linux release from
          # that file, and its inputs should not grow.
          pinned = builtins.fromTOML (builtins.readFile ./rust-toolchain.toml);
          rust = (pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml).override {
            targets = pinned.toolchain.targets ++ [
              "aarch64-apple-darwin" "aarch64-apple-ios" "aarch64-apple-ios-sim"
              "x86_64-pc-windows-msvc" "wasm32-unknown-unknown"
            ];
          };
          # .cargo/rustc.sh asks `rustup which rustc` for the compiler. The
          # toolchain is already pinned by nix, so answer that one query and
          # refuse everything else; real rustup would download a compiler.
          rustupShim = pkgs.writeShellScriptBin "rustup" ''
            if [ "$1" = which ] && [ -n "$2" ]; then
              command -v "$2"
              exit
            fi
            echo "rustup shim: only 'rustup which <tool>' is supported (nix provides the toolchain)" >&2
            exit 1
          '';
          # The pinned Zig as a fixed-output derivation (D213, D328).
          # scripts/auth-toolchain copies it into the target directory instead
          # of downloading the same tarball again.
          zig = pkgs.callPackage ./nix/zig.nix { };
        in let
          # Reuse one pinned base environment and add only a lane's extra tools.
          mkDevShell = extraPackages: pkgs.mkShell {
            INFRATERNAL_ZIG = zig.unpacked;
            packages = [
              rust rustupShim
              pkgs.cargo-deny          # cargo-deny gate (deny.toml)
              pkgs.bun                 # TypeScript tests, tracer build
              pkgs.nodejs_26           # JavaScript CLI shebangs in type checks
              pkgs.vim                 # Real-editor terminal repaint fixture
              pkgs.openssh             # Release-signature and SSH key fixtures
              pkgs.minisign            # Verify signed libghostty-vt source archives
              pkgs.python3             # release and fixture scripts
              pkgs.gnumake pkgs.perl   # vendored OpenSSL build drivers
              pkgs.gcc                 # host-side build scripts and proc macros
              pkgs.curl pkgs.xz pkgs.gnutar pkgs.gzip  # auth-toolchain's download fallback
              pkgs.git pkgs.cacert
              pkgs.ripgrep              # release bundle ELF validation
              pkgs.zsh                  # check printed install commands under macOS's default shell (#580)
              pkgs.sccache             # opt-in shared compiler cache, see shellHook
              # The "browser core" row (#609). The bindgen version must equal
              # the wasm-bindgen crate in Cargo.lock; binaryen shrinks the module.
              pkgs.wasm-bindgen-cli pkgs.binaryen
            ] ++ extraPackages ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
              pkgs.file pkgs.binutils  # static-binary linkage checks (file, readelf)
              pkgs.util-linux          # prlimit for the key-memory check
            ];
            # Opt-in compiler cache shared by every job on a build machine (#329). The machine
            # sets INFRATERNAL_SCCACHE_DIR; with it unset (CI, releases, laptops) nothing changes
            # and no wrapper is installed. The cache only stores compiler outputs keyed by their
            # exact inputs, so a hit is byte-identical to a rebuild (proof on #329); it adds
            # nothing to any shipped artifact. The size cap bounds the disk it may use.
            shellHook = ''
              if [ -n "''${INFRATERNAL_SCCACHE_DIR:-}" ]; then
                export SCCACHE_DIR="$INFRATERNAL_SCCACHE_DIR"
                export SCCACHE_CACHE_SIZE="''${INFRATERNAL_SCCACHE_SIZE:-30G}"
                export RUSTC_WRAPPER=sccache
              fi
            '';
          };
        in {
          default = mkDevShell [ ];
          # The research kit builds a Go helper and tmux's yacc parser. Keep
          # those pinned tools out of the default shell to avoid widening it.
          head-to-head-kit = mkDevShell [ pkgs.go pkgs.bison ];
          # Adds brotli, to size the browser modules (#609, #580), and the C compiler for the
          # browser mesh peer's ring dependency (owner decision 3a, J1764: the browser WASM keeps
          # ring). The wrapped clang in nixpkgs adds host flags that wasm32 rejects, so the shell
          # names the unwrapped clang and llvm-ar from this flake's nixpkgs pin for the wasm32
          # target only. scripts/build-secrets-wasm sets its own compiler and is not affected.
          wasm = (mkDevShell [ pkgs.brotli ]).overrideAttrs (_: {
            CC_wasm32_unknown_unknown = "${pkgs.llvmPackages.clang-unwrapped}/bin/clang";
            AR_wasm32_unknown_unknown = "${pkgs.llvmPackages.llvm}/bin/llvm-ar";
          });
        });
    };
}
