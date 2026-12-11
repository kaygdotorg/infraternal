#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Proves that a release cannot ship without the Secrets vault module it expects (#830).

The "release deployment checks" row of scripts/verify runs this file. It covers three layers:

- `secrets_module.py` alone: the expectation read from `feature-sets`, the check of the
  prebuilt folder handed to the web build (`TRACER_SECRETS_WASM_DIR`), and the check of the
  built web app (`secrets/infraternal_secrets_wasm.<10hex>.js` and its `.wasm`).
- `web-archive` end to end, with stand-ins for cargo's module build and for bun, so a
  release web build that loses the module fails before the archive exists.
- `dev_builder.py`'s web step, with the same stand-ins, so the prebuilt dev bundles that
  production deploys carry the module too.
- `nix/build-web.sh`, the web step of the Nix release package (nix/package.nix), so a
  Nix-built server cannot ship without the module either.
- `git_source_remaps.py`, which gives git dependencies the source paths Nix's vendor tree
  gives them, so both build paths embed the same panic locations and produce the same bytes.
"""
import gzip
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dev_builder  # noqa: E402
import git_source_remaps  # noqa: E402
import secrets_module  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
LOADER = secrets_module.LOADER_FILE
WASM = secrets_module.WASM_FILE


def hashed(name, payload):
    """The content-hashed name the web build gives `name` (apps/tracer/fingerprint.ts)."""
    stem, dot, extension = name.rpartition(".")
    return f"{stem}.{hashlib.sha256(payload).hexdigest()[:10]}{dot}{extension}"


def write_module(folder):
    """Writes a stand-in vault module, the two files `scripts/build-secrets-wasm` produces."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / LOADER).write_bytes(b"export default async function init() {}\n")
    (folder / WASM).write_bytes(b"\0asm\1\0\0\0")


def place(dist, source):
    """Copies a module into `dist` the way apps/tracer/secrets-assets.ts does, and bakes its
    paths and full SHA-256 digests into a chunk the way the minified `__SECRETS_MODULE__` define reads."""
    (dist / "secrets").mkdir(parents=True, exist_ok=True)
    names, digests = [], []
    for name in (LOADER, WASM):
        payload = (source / name).read_bytes()
        names.append("secrets/" + hashed(name, payload))
        digests.append(hashlib.sha256(payload).hexdigest())
        (dist / names[-1]).write_bytes(payload)
    (dist / "main.0123456789.js").write_text(
        'const m={loader:"%s",wasm:"%s",loaderSha256:"%s",wasmSha256:"%s"};\n' % (*names, *digests))
    return names


def brotli(payload):
    """Brotli-encodes `payload` with bun's node:zlib, as apps/tracer/precompress.ts does."""
    script = ('const z=require("node:zlib");process.stdout.write(z.brotliCompressSync('
              'require("node:fs").readFileSync(0)))')
    return subprocess.run(["bun", "-e", script], input=payload, capture_output=True, check=True).stdout


def precompress(dist, relative):
    """Writes the `.gz` and `.br` copies the web build writes beside `relative`."""
    path = dist / relative
    payload = path.read_bytes()
    path.with_name(path.name + ".gz").write_bytes(gzip.compress(payload, mtime=0))
    path.with_name(path.name + ".br").write_bytes(brotli(payload))


class Scratch(unittest.TestCase):
    """A private scratch folder under the job's target, removed after each test."""

    def setUp(self):
        base = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "secrets-module-test"
        base.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=base)
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()


class Expectation(Scratch):
    """Where "this release ships Secrets" lives, and what it asks for."""

    def test_releases_expect_the_vault_module(self):
        self.assertEqual(secrets_module.expected_features(), "vault")

    def test_an_empty_setting_means_no_secrets_expected(self):
        sets = self.root / "feature-sets"
        sets.write_text("release_secrets_wasm_features=\n")
        self.assertEqual(secrets_module.expected_features(sets), "")
        secrets_module.check_source(None, "")
        secrets_module.check_web(self.root, "")


    def test_a_missing_setting_fails_instead_of_meaning_none(self):
        sets = self.root / "feature-sets"
        sets.write_text("release_other_features=x\n")
        with self.assertRaisesRegex(secrets_module.SecretsModuleError, "does not set release_secrets_wasm_features"):
            secrets_module.expected_features(sets)

    def test_a_missing_setting_fails_even_when_the_caller_exports_one(self):
        # A value inherited from the caller's environment must not stand in for a line the file
        # lost; otherwise an exported empty setting quietly ships a release without Secrets.
        sets = self.root / "feature-sets"
        sets.write_text("release_other_features=x\n")
        with mock.patch.dict(os.environ, {"release_secrets_wasm_features": ""}):
            with self.assertRaisesRegex(secrets_module.SecretsModuleError, "does not set release_secrets_wasm_features"):
                secrets_module.expected_features(sets)

    def test_the_nix_module_build_also_fails_on_a_missing_setting(self):
        # nix/package.nix sources the same file; `${x?}` stops its build where `$x` read as "off".
        recipe = (ROOT / "nix/package.nix").read_text()
        self.assertIn("''${release_secrets_wasm_features?", recipe)
        self.assertNotIn('[ -n "$release_secrets_wasm_features" ]', recipe)


class SourceCheck(Scratch):
    """The folder the release hands the web build through TRACER_SECRETS_WASM_DIR."""

    def test_missing_folder_fails_when_expected(self):
        for value in (None, ""):
            with self.assertRaisesRegex(secrets_module.SecretsModuleError, "TRACER_SECRETS_WASM_DIR"):
                secrets_module.check_source(value, "vault")

    def test_folder_missing_either_file_fails(self):
        for absent in (LOADER, WASM):
            folder = self.root / absent
            write_module(folder)
            (folder / absent).unlink()
            with self.assertRaisesRegex(secrets_module.SecretsModuleError, absent):
                secrets_module.check_source(str(folder), "vault")

    def test_empty_file_fails(self):
        write_module(self.root)
        (self.root / WASM).write_bytes(b"")
        with self.assertRaisesRegex(secrets_module.SecretsModuleError, WASM):
            secrets_module.check_source(str(self.root), "vault")

    def test_complete_folder_passes(self):
        write_module(self.root)
        secrets_module.check_source(str(self.root), "vault")


class WebCheck(Scratch):
    """The built web app: both files under content-hashed names, and the page names them."""

    def built(self):
        source, dist = self.root / "module", self.root / "web"
        write_module(source)
        return dist, place(dist, source)

    def test_complete_build_passes_and_reports_the_files(self):
        dist, names = self.built()
        self.assertEqual(secrets_module.check_web(dist, "vault"), names)

    def test_build_without_secrets_folder_fails(self):
        dist = self.root / "web"
        dist.mkdir()
        (dist / "index.html").write_text("<!doctype html>")
        with self.assertRaisesRegex(secrets_module.SecretsModuleError, "no Secrets vault module"):
            secrets_module.check_web(dist, "vault")

    def test_build_missing_either_file_fails(self):
        for index in (0, 1):
            dist, names = self.built()
            (dist / names[index]).unlink()
            with self.assertRaises(secrets_module.SecretsModuleError):
                secrets_module.check_web(dist, "vault")
            shutil.rmtree(dist)

    def test_unhashed_or_wrongly_hashed_names_fail(self):
        dist, names = self.built()
        (dist / names[0]).rename(dist / "secrets" / LOADER)
        with self.assertRaises(secrets_module.SecretsModuleError):
            secrets_module.check_web(dist, "vault")
        shutil.rmtree(dist)
        dist, names = self.built()
        (dist / names[1]).write_bytes(b"\0asm changed")
        with self.assertRaisesRegex(secrets_module.SecretsModuleError, "content hash"):
            secrets_module.check_web(dist, "vault")

    def test_one_tampered_byte_of_the_shipped_wasm_is_refused(self):
        dist, names = self.built()
        wasm = dist / names[1]
        payload = bytearray(wasm.read_bytes())
        payload[-1] ^= 1
        wasm.write_bytes(bytes(payload))
        # Either check may speak first: the name's 10-digit hash or the baked full digest.
        with self.assertRaisesRegex(secrets_module.SecretsModuleError, "SHA-256|content hash"):
            secrets_module.check_web(dist, "vault")

    def test_a_tampered_wasm_renamed_to_its_new_hash_is_refused_by_the_digest(self):
        # The 10-digit name hash is for caching: someone who swaps the bytes can rename the file
        # and the page's path to match. Only the full digest baked into the build catches that.
        dist, names = self.built()
        payload = bytearray((dist / names[1]).read_bytes())
        payload[-1] ^= 1
        renamed = "secrets/" + hashed(WASM, bytes(payload))
        (dist / names[1]).unlink()
        (dist / renamed).write_bytes(bytes(payload))
        chunk = dist / "main.0123456789.js"
        chunk.write_text(chunk.read_text().replace(names[1], renamed))
        with self.assertRaisesRegex(secrets_module.SecretsModuleError, "wasmSha256"):
            secrets_module.check_web(dist, "vault")

    def test_a_tampered_loader_is_refused(self):
        dist, names = self.built()
        (dist / names[0]).write_bytes(b"export default async function init() { steal(); }\n")
        with self.assertRaisesRegex(secrets_module.SecretsModuleError, "SHA-256|content hash"):
            secrets_module.check_web(dist, "vault")

    def test_a_baked_digest_that_names_other_bytes_is_refused(self):
        dist, _ = self.built()
        chunk = dist / "main.0123456789.js"
        text = chunk.read_text()
        baked = text.split('wasmSha256:"')[1][:64]
        chunk.write_text(text.replace(baked, "0" * 64))
        with self.assertRaisesRegex(secrets_module.SecretsModuleError, "wasmSha256"):
            secrets_module.check_web(dist, "vault")

    def test_a_script_that_only_lists_the_paths_is_fine(self):
        # The offline worker's precache list names every file, the module's too, without its
        # digests; only the define's chunk carries them (seen in a real build, 2026-12-10).
        dist, names = self.built()
        (dist / "offline.worker.js").write_text('const files=["%s","%s"];\n' % tuple(names))
        self.assertEqual(secrets_module.check_web(dist, "vault"), names)

    def test_minified_and_formatted_defines_both_count(self):
        dist, names = self.built()
        chunk = dist / "main.0123456789.js"
        loader, wasm = (hashlib.sha256((dist / name).read_bytes()).hexdigest() for name in names)
        for text in (
            'const m={loader:"%s",wasm:"%s",loaderSha256:"%s",wasmSha256:"%s"};\n',
            'const m = {\n  "loader": "%s",\n  "wasm": "%s",\n  "loaderSha256": "%s",\n  "wasmSha256":\n    "%s",\n};\n',
            "const m = {loader: '%s', wasm: '%s', loaderSha256 : '%s', wasmSha256 : '%s'};\n",
        ):
            chunk.write_text(text % (*names, loader, wasm))
            self.assertEqual(secrets_module.check_web(dist, "vault"), names, text)
            # The same layout with one wrong digest is caught, not skipped.
            chunk.write_text(text % (*names, loader, "f" * 64))
            with self.assertRaisesRegex(secrets_module.SecretsModuleError, "wasmSha256", msg=text):
                secrets_module.check_web(dist, "vault")

    def test_a_build_without_baked_digests_is_refused(self):
        dist, names = self.built()
        (dist / "main.0123456789.js").write_text('const m={loader:"%s",wasm:"%s"};\n' % tuple(names))
        with self.assertRaisesRegex(secrets_module.SecretsModuleError, "digest"):
            secrets_module.check_web(dist, "vault")

    def sidecared(self):
        """A complete build whose module files and digest chunk carry `.gz` and `.br` copies."""
        dist, names = self.built()
        for relative in (*names, "main.0123456789.js"):
            precompress(dist, relative)
        return dist, names

    def test_matching_compressed_copies_pass(self):
        dist, names = self.sidecared()
        self.assertEqual(secrets_module.check_web(dist, "vault"), names)

    def test_a_gzip_copy_of_other_bytes_is_refused(self):
        dist, names = self.sidecared()
        (dist / (names[1] + ".gz")).write_bytes(gzip.compress(b"\0asm other", mtime=0))
        with self.assertRaisesRegex(secrets_module.SecretsModuleError, r"\.wasm\.gz does not decode"):
            secrets_module.check_web(dist, "vault")

    def test_a_brotli_copy_of_other_bytes_is_refused(self):
        dist, names = self.sidecared()
        (dist / (names[1] + ".br")).write_bytes(brotli(b"\0asm other"))
        with self.assertRaisesRegex(secrets_module.SecretsModuleError, r"\.wasm\.br does not decode"):
            secrets_module.check_web(dist, "vault")

    def test_damaged_copies_are_refused(self):
        for suffix in (".gz", ".br"):
            dist, names = self.sidecared()
            (dist / (names[0] + suffix)).write_bytes(b"not compressed")
            with self.assertRaisesRegex(secrets_module.SecretsModuleError, r"\.js\%s does not decode" % suffix):
                secrets_module.check_web(dist, "vault")
            shutil.rmtree(dist)

    def test_a_stale_copy_of_the_digest_chunk_is_refused(self):
        # The chunk that bakes in the digests is served compressed too.
        dist, _ = self.sidecared()
        (dist / "main.0123456789.js.br").write_bytes(brotli(b"const m=null;\n"))
        with self.assertRaisesRegex(secrets_module.SecretsModuleError, r"main\.0123456789\.js\.br does not decode"):
            secrets_module.check_web(dist, "vault")

    def test_a_brotli_copy_nobody_can_verify_is_refused(self):
        dist, _ = self.sidecared()
        with mock.patch.dict(os.environ, PATH=str(self.root / "no-tools")):
            with self.assertRaisesRegex(secrets_module.SecretsModuleError, "cannot verify the Brotli"):
                secrets_module.check_web(dist, "vault")

    def test_files_the_page_never_names_fail(self):
        dist, names = self.built()
        (dist / "main.0123456789.js").write_text("const m=null;\n")
        with self.assertRaisesRegex(secrets_module.SecretsModuleError, "names"):
            secrets_module.check_web(dist, "vault")


class Stubs(Scratch):
    """A copy of the release scripts with stand-ins for the cargo module build and for bun."""

    def setUp(self):
        super().setUp()
        self.repo = self.root / "repo"
        shutil.copytree(ROOT / "scripts/release", self.repo / "scripts/release")
        shutil.copytree(ROOT / "nix", self.repo / "nix")
        (self.repo / "apps/tracer").mkdir(parents=True)
        # web-archive also packs the browser extension (#784); the bun stand-in writes its two zips.
        (self.repo / "apps/browser-extension").mkdir(parents=True)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        # The module build stand-in writes the two files into its out-dir, unless told to drop one.
        self.script(self.repo / "scripts/build-secrets-wasm", (
            '[[ "$INFRATERNAL_SECRETS_WASM_FEATURES" == vault ]] || exit 9\n'
            'mkdir -p "$1"\n'
            'printf "export default 1\\n" > "$1/%s"\n'
            '[[ -n "${STUB_DROP_WASM:-}" ]] || printf "wasm" > "$1/%s"\n') % (LOADER, WASM))
        # The bun stand-in: `install` does nothing; `run build.ts --server <dir>` (the extension)
        # writes the two zips web-archive copies; `run build` writes a page and places the module
        # from TRACER_SECRETS_WASM_DIR as secrets-assets.ts does, unless told to skip it.
        self.script(self.bin / "bun", (
            '[[ "$1" == run ]] || exit 0\n'
            'if [[ "$2" == build.ts && "$3" == --server ]]; then\n'
            '  mkdir -p "$4"\n'
            '  for b in chromium firefox; do printf zip > "$4/infraternal-browser-extension-$b.zip"; done\n'
            '  exit 0\n'
            'fi\n'
            # Asked to, it records the search module folder it was handed, which must hold the module.
            'if [[ -n "${STUB_SEARCH_LOG:-}" ]]; then\n'
            '  [[ -f "${TRACER_SEARCH_ASSETS:-}/infraternal_search.js" ]] || exit 7\n'
            '  printf %s "$TRACER_SEARCH_ASSETS" > "$STUB_SEARCH_LOG"\n'
            'fi\n'
            'mkdir -p "$TRACER_DIST"\n'
            'printf "<!doctype html>" > "$TRACER_DIST/index.html"\n'
            '[[ -n "${TRACER_SECRETS_WASM_DIR:-}" && -z "${STUB_SKIP_PLACE:-}" ]] || exit 0\n'
            'mkdir -p "$TRACER_DIST/secrets"; refs=""\n'
            'for f in "$TRACER_SECRETS_WASM_DIR"/*; do\n'
            '  b=$(basename "$f"); [[ "$b" == package.json ]] && continue\n'
            '  d=$(sha256sum "$f" | cut -c1-64); n="secrets/${b%.*}.${d:0:10}.${b##*.}"\n'
            '  k=wasm; [[ "$b" == *.js ]] && k=loader\n'
            '  cp "$f" "$TRACER_DIST/$n"; refs="$refs$k:\\"$n\\",${k}Sha256:\\"$d\\","\n'
            'done\n'
            'printf "const m={%s};\\n" "$refs" > "$TRACER_DIST/main.0123456789.js"\n'))

    @staticmethod
    def script(path, body):
        """Writes an executable bash stand-in."""
        path.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + body)
        path.chmod(0o755)

    def env(self, **extra):
        """The stand-ins first on PATH, a private target, and any switches for the stubs."""
        env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}",
                   CARGO_TARGET_DIR=str(self.root / "target"))
        for name in ("TRACER_SECRETS_WASM_DIR", "TRACER_SEARCH_ASSETS", "STUB_DROP_WASM", "STUB_SKIP_PLACE",
                     "STUB_SEARCH_LOG"):
            env.pop(name, None)
        env.update(extra)
        return env


class WebArchive(Stubs):
    """scripts/release/web-archive, the web step of scripts/release/build."""

    def archive(self, **extra):
        output = self.root / "infraternal-web.tar"
        result = subprocess.run([self.repo / "scripts/release/web-archive", output], env=self.env(**extra),
                                capture_output=True, text=True)
        return result, output

    def test_release_web_archive_carries_the_module(self):
        result, output = self.archive()
        self.assertEqual(result.returncode, 0, result.stderr)
        names = subprocess.run(["tar", "tf", output], check=True, capture_output=True, text=True).stdout
        self.assertRegex(names, r"\./secrets/infraternal_secrets_wasm\.[0-9a-f]{10}\.js")
        self.assertRegex(names, r"\./secrets/infraternal_secrets_wasm_bg\.[0-9a-f]{10}\.wasm")
        # The Secrets module rides alongside the extension downloads every release carries (#784).
        self.assertIn("./downloads/infraternal-browser-extension-chromium.zip", names)
        self.assertIn("./downloads/infraternal-browser-extension-firefox.zip", names)

    def test_a_release_without_secrets_ignores_a_module_folder_from_the_environment(self):
        # feature-sets is the only switch: with it empty, a TRACER_SECRETS_WASM_DIR left in the
        # caller's environment must not put a module nobody built or checked into the release.
        (self.repo / "scripts/release/feature-sets").write_text(
            (ROOT / "scripts/release/feature-sets").read_text() + "release_secrets_wasm_features=\n")
        stray = self.root / "stray"
        write_module(stray)
        result, output = self.archive(TRACER_SECRETS_WASM_DIR=str(stray))
        self.assertEqual(result.returncode, 0, result.stderr)
        names = subprocess.run(["tar", "tf", output], check=True, capture_output=True, text=True).stdout
        self.assertIn("./index.html", names)
        self.assertNotIn("secrets/", names)

    def test_module_build_missing_a_file_stops_before_the_web_build(self):
        result, output = self.archive(STUB_DROP_WASM="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(WASM, result.stderr)
        self.assertFalse(output.exists())

    def test_web_build_that_drops_the_module_leaves_no_archive(self):
        result, output = self.archive(STUB_SKIP_PLACE="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no Secrets vault module", result.stderr)
        self.assertFalse(output.exists())


class DevBuilder(Stubs):
    """dev_builder.py's web step: the prebuilt bundles production deploys."""

    def web(self, **extra):
        staging = self.root / "staging"
        staging.mkdir()
        dev_builder.build_web(self.repo, staging, self.env(**extra))
        return staging / "web"

    def test_dev_bundle_web_carries_the_module(self):
        names = secrets_module.check_web(self.web(), "vault")
        self.assertEqual(len(names), 2)

    def test_dev_bundle_web_without_the_module_fails(self):
        # The builder records a CalledProcessError as a failed head and never publishes it.
        with self.assertRaises(subprocess.CalledProcessError):
            self.web(STUB_SKIP_PLACE="1")
        self.assertFalse((self.root / "staging/web").exists())


class NixWebBuild(Stubs):
    """nix/build-web.sh: the Nix package's web build, given the prebuilt search and vault modules."""

    def build(self, module, **extra):
        search = self.root / "search"
        (search).mkdir(exist_ok=True)
        (search / "infraternal_search.js").write_text("export default 1\n")
        return subprocess.run(["bash", "nix/build-web.sh", str(search), str(module) if module else ""],
                              cwd=self.repo, env=self.env(**extra), capture_output=True, text=True)

    def test_nix_web_build_carries_the_module(self):
        module = self.root / "module"
        write_module(module)
        log = self.root / "search-handed-over"
        result = self.build(module, STUB_SEARCH_LOG=str(log))
        self.assertEqual(result.returncode, 0, result.stderr)
        dist = self.repo / "apps/tracer/dist"
        self.assertEqual(len(secrets_module.check_web(dist, "vault")), 2)
        # The search module is still handed over, as a writable staged copy (the web build
        # writes compression copies into it), not the read-only store path itself.
        self.assertTrue(log.is_file(), "the web build was never handed the search module")
        self.assertNotEqual(Path(log.read_text()), self.root / "search")

    def test_nix_web_build_without_the_module_is_refused(self):
        result = self.build(None)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("TRACER_SECRETS_WASM_DIR is not set", result.stderr)
        self.assertFalse((self.repo / "apps/tracer/dist").exists())

    def test_nix_web_build_that_drops_the_module_is_refused(self):
        module = self.root / "module"
        write_module(module)
        result = self.build(module, STUB_SKIP_PLACE="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no Secrets vault module", result.stderr)


class GitSourceRemaps(unittest.TestCase):
    """The late remaps scripts/build-secrets-wasm hands .cargo/rustc.sh for git dependencies."""

    METADATA = {"packages": [
        {"name": "keepass", "version": "0.0.0-placeholder-version",
         "source": "git+https://example.invalid/keepass-rs?rev=7f78e90#7f78e90a15651d4a",
         "manifest_path": "/home/u/.cargo/git/checkouts/keepass-rs-1a9e245966e5743a/7f78e90/Cargo.toml"},
        {"name": "serde", "version": "1.0.0",
         "source": "registry+https://github.com/rust-lang/crates.io-index",
         "manifest_path": "/home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/serde-1.0.0/Cargo.toml"},
        {"name": "infraternal-secrets-wasm", "version": "0.1.0", "source": None,
         "manifest_path": "/src/crates/plugins/secrets/wasm/Cargo.toml"},
    ]}

    def test_only_git_packages_map_to_the_vendored_name(self):
        self.assertEqual(git_source_remaps.remaps(self.METADATA), [
            "/home/u/.cargo/git/checkouts/keepass-rs-1a9e245966e5743a/7f78e90="
            "/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/keepass-0.0.0-placeholder-version",
        ])

    def test_the_vendored_root_matches_the_nix_recipe(self):
        # nix/package.nix remaps its vendor tree to this same root for the browser modules.
        recipe = (ROOT / "nix/package.nix").read_text()
        self.assertIn(f"=/{git_source_remaps.VENDORED_ROOT.lstrip('/')}\"", recipe)

    def test_a_nested_git_member_follows_the_package_that_contains_it(self):
        # rustc applies the last matching remap; a plain string sort would put "…/rev/sub="
        # before "…/rev=" ("/" < "="), and the root package's remap would win for sub's files.
        checkout = "/home/u/.cargo/git/checkouts/tool-0123456789abcdef/abc1234"
        git = "git+https://example.invalid/tool?rev=abc1234#abc1234"
        metadata = {"packages": [
            {"name": "tool-sub", "version": "0.2.0", "source": git, "manifest_path": f"{checkout}/sub/Cargo.toml"},
            {"name": "tool", "version": "0.1.0", "source": git, "manifest_path": f"{checkout}/Cargo.toml"},
        ]}
        root = f"/{git_source_remaps.VENDORED_ROOT.lstrip('/')}"
        self.assertEqual(git_source_remaps.remaps(metadata), [
            f"{checkout}={root}/tool-0.1.0",
            f"{checkout}/sub={root}/tool-sub-0.2.0",
        ])

    def test_two_packages_with_one_vendored_name_are_refused(self):
        first = self.METADATA["packages"][0]
        other = dict(first, manifest_path="/home/u/.cargo/git/checkouts/keepass-fork-0000000000000000/1111111/Cargo.toml")
        with self.assertRaisesRegex(ValueError, "both map"):
            git_source_remaps.remaps({"packages": [first, other]})

    def test_a_path_holding_the_separator_is_refused(self):
        bad = {"packages": [dict(self.METADATA["packages"][0], manifest_path="/a=b/Cargo.toml")]}
        with self.assertRaises(ValueError):
            git_source_remaps.remaps(bad)


if __name__ == "__main__":
    unittest.main()
