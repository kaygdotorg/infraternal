#!/usr/bin/env python3
"""Local release-bucket/signer stand-ins test publication, immutability and verification [224]."""
import hashlib
import hmac
import http.server
import os
import json
import urllib.parse
from pathlib import Path
import shutil
import socket
import subprocess
import tarfile
import threading
import tempfile
import unittest
import zipfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]


def release_key_tool():
    """The offline composite release key tool (#823), built once from this checkout into
    the normal target folder; the isolated release copies get it via RELEASE_KEY_TOOL."""
    target = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target'))
    subprocess.run(['cargo', 'build', '--quiet', '--locked', '-p', 'infraternal-sig', '--example', 'release_key'],
                   cwd=ROOT, env=dict(os.environ, CARGO_TARGET_DIR=str(target)), check=True)
    return target / 'debug/examples/release_key'
LICENSE_NOTICE_PATHS = (
    'licenses/libghostty-vt/README.md',
    'licenses/libghostty-vt/Unicode-3.0.txt',
    'licenses/libghostty-vt/aro-MIT.txt',
    'licenses/libghostty-vt/highway-Apache-2.0.txt',
    'licenses/libghostty-vt/highway-BSD-3-Clause.txt',
    'licenses/libghostty-vt/libghostty-vt-MIT.txt',
    'licenses/libghostty-vt/simdutf-Apache-2.0.txt',
    'licenses/libghostty-vt/simdutf-MIT.txt',
    'licenses/libghostty-vt/translate_c-MIT.txt',
    'licenses/libghostty-vt/uucode-MIT.txt',
    'licenses/libghostty-vt/wuffs-Apache-2.0.txt',
    'licenses/libghostty-vt/wuffs-MIT.txt',
)

ACCESS_KEY = 'FIXTUREACCESSKEY0123456789abcdef'
SECRET_KEY = 'fixture-secret+/~=0123456789abcdefABCDEF'


def sigv4_problem(handler, body, secret=SECRET_KEY, access=ACCESS_KEY):
    """Recompute curl's SigV4 signature; return why it is wrong, or None.

    The loopback origin is only a faithful stand-in when it rejects what R2
    would reject: wrong scope, unsigned host/date/payload hash, bad signature.
    """
    header = handler.headers.get('Authorization', '')
    match = __import__('re').fullmatch(
        r'AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/auto/s3/aws4_request, SignedHeaders=([a-z0-9;-]+), Signature=([0-9a-f]{64})', header)
    if not match:
        return 'authorization header shape'
    key, day, signed, signature = match.groups()
    if key != access or not handler.headers.get('User-Agent'):
        return 'access key or user agent'
    names = signed.split(';')
    for required in ('host', 'x-amz-date'):
        if required not in names:
            return 'unsigned ' + required
    if handler.headers['x-amz-date'][:8] != day:
        return 'date scope'
    payload = handler.headers.get('x-amz-content-sha256')
    if handler.command == 'PUT' and (payload != hashlib.sha256(body).hexdigest() or 'x-amz-content-sha256' not in names):
        return 'payload hash'
    url = urllib.parse.urlsplit(handler.path)
    query = sorted((urllib.parse.quote(k, safe='-_.~'), urllib.parse.quote(v, safe='-_.~'))
                   for k, v in urllib.parse.parse_qsl(url.query, keep_blank_values=True))
    canonical = '\n'.join([
        handler.command, url.path, '&'.join(f'{k}={v}' for k, v in query),
        ''.join(f'{n}:{handler.headers[n].strip()}\n' for n in names), signed,
        payload or hashlib.sha256(b'').hexdigest()])
    scope = f'{day}/auto/s3/aws4_request'
    to_sign = '\n'.join(['AWS4-HMAC-SHA256', handler.headers['x-amz-date'], scope, hashlib.sha256(canonical.encode()).hexdigest()])
    derived = ('AWS4' + secret).encode()
    for part in (day, 'auto', 's3', 'aws4_request'):
        derived = hmac.new(derived, part.encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(hmac.new(derived, to_sign.encode(), hashlib.sha256).hexdigest(), signature):
        return 'signature mismatch'
    return None


def curl_argv_leaks(port):
    """Return argv of live curl children aimed at this port that carry a secret."""
    leaks = []
    seen = 0
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            argv = (entry / 'cmdline').read_bytes().split(b'\0')
        except OSError:
            continue
        if not argv or Path(argv[0].decode(errors='replace')).name != 'curl' or f'127.0.0.1:{port}'.encode() not in b' '.join(argv):
            continue
        seen += 1
        joined = b' '.join(argv)
        if any(secret.encode() in joined for secret in (SECRET_KEY, ACCESS_KEY, 'fixture-caller+/~=')):
            leaks.append(joined)
    return seen, leaks


class ReleaseScripts(unittest.TestCase):
    def test_version_grammar_and_explicit_build_channel(self):
        scratch = Path(os.environ.get('CARGO_TARGET_DIR', Path.home() / '.cache/codex-scratch/release-channels/target'))
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            repo = Path(directory)
            shutil.copytree(ROOT / 'scripts/release', repo / 'scripts/release')
            shutil.copy(ROOT / 'Cargo.toml', repo / 'Cargo.toml')
            shutil.copytree(ROOT / 'licenses/libghostty-vt', repo / 'licenses/libghostty-vt')
            (repo / 'scripts/release/traefik_component.py').write_text('''import argparse, hashlib, json
from pathlib import Path
p=argparse.ArgumentParser(); p.add_argument("--release-version", required=True); p.add_argument("--os", required=True); p.add_argument("--arch", required=True); p.add_argument("--output", type=Path, required=True); a=p.parse_args()
name=f"traefik_v3.8.0_{a.os}_{a.arch}.tar.gz"; relative=f"components/{a.release_version}/proxy/{a.os}/{a.arch}/{name}"; payload=f"fixture:{a.os}:{a.arch}".encode(); destination=a.output/relative; destination.parent.mkdir(parents=True, exist_ok=True); destination.write_bytes(payload)
manifest={"component":"traefik","version":"3.8.0","release_version":a.release_version,"os":a.os,"arch":a.arch,"archive_filename":name,"archive_url":f"https://github.com/traefik/traefik/releases/download/v3.8.0/{name}","mirror_path":relative,"archive_sha256":hashlib.sha256(payload).hexdigest(),"archive_size":len(payload),"executable":"traefik","executable_sha256":"0"*64,"executable_size":1,"license":"MIT"}
(a.output/f"proxy-traefik-{a.os}-{a.arch}.json").write_text(json.dumps(manifest)+"\\n")
''')
            # The web build stand-in: a tiny archive, so the test needs no bun (#211 S6).
            (repo / 'scripts/release/web-archive').write_text('#!/usr/bin/env bash\nset -eu\nprintf "web-fixture\\n" > "$1"\n')
            (repo / 'scripts/release/web-archive').chmod(0o755)
            # The extension store stand-in (#952): two zips, kept out of the bundle.
            (repo / 'scripts/release/extension-store').write_text(
                '#!/usr/bin/env bash\nset -eu\nmkdir "$1"\n'
                'for b in chromium firefox; do printf "zip\\n" > "$1/infraternal-browser-extension-$b.zip"; done\n')
            (repo / 'scripts/release/extension-store').chmod(0o755)
            # This isolated packaging stand-in observes build inputs; real binaries are checked separately.
            for name, body in (
                ('auth-toolchain', '#!/usr/bin/env bash\nexit 0\n'),
                ('package-release', '#!/usr/bin/env bash\nset -eu\n[[ "$INFRATERNAL_RELEASE_BUILD" == 1 ]]\nmkdir -p "$1"\nfor name in infraternal infraternal-x86_64-musl infraternal-aarch64-musl infraternal-x86_64-session-musl infraternal-aarch64-session-musl; do printf "%s\\n" "$INFRATERNAL_RELEASE_VERSION" > "$1/$name"; done\n'),
            ):
                script = repo / 'scripts' / name
                script.write_text(body)
                if name == 'package-release':
                    script.write_text(script.read_text().replace(
                        'mkdir -p "$1"\n',
                        'mkdir -p "$1/licenses/libghostty-vt"\n'
                        'cp -R "$(dirname -- "$0")/../licenses/libghostty-vt/." "$1/licenses/libghostty-vt/"\n',
                    ))
                script.chmod(0o755)
            subprocess.run(['git', 'init', '-q', str(repo)], check=True)
            subprocess.run(['git', '-C', str(repo), '-c', 'user.name=Fixture', '-c',
                            'user.email=fixture@example.com', 'commit', '-qm', 'fixture', '--allow-empty'], check=True)
            env = dict(os.environ, CARGO_TARGET_DIR=str(repo / 'target'))
            def build(*args):
                return subprocess.run([str(repo / 'scripts/release/build'), *args], env=env, text=True, capture_output=True)
            for args in ((), ('--channel',), ('--channel','other'), ('--channel','stable','extra')):
                result = build(*args)
                self.assertEqual(result.returncode, 2, result.stderr)
            stable = tomllib.loads((ROOT / 'Cargo.toml').read_text())['workspace']['package']['version']
            edge = 'edge-20261110T010202Z'
            for channel, version in (('stable', stable), ('edge', edge)):
                self.assertEqual(build('--channel', channel).returncode, 2)
                mac = self.darwin_handoff(repo, 'mac-' + channel, version)
                result = build('--channel', channel, '--darwin', mac)
                self.assertEqual(result.returncode, 0, result.stderr)
                bundles = list((repo / 'target/releases').iterdir())
                bundle = next(p for p in bundles if (p.name.startswith('edge-')) == (channel == 'edge'))
                self.assertEqual(bundle.name, version)
                for name in ('VERSION','infraternal','infraternal-x86_64-musl','infraternal-aarch64-musl','infraternal-x86_64-session-musl','infraternal-aarch64-session-musl'):
                    self.assertEqual((bundle / name).read_text(), bundle.name+'\n')
                self.assertEqual((bundle / 'infraternal-web.tar').read_text(), 'web-fixture\n')
                # The extension's store packages sit beside the bundle, never in it (#952, #931 Q10).
                store = repo / 'target/extension-store' / bundle.name
                self.assertEqual(sorted(p.name for p in store.iterdir()), [
                    'infraternal-browser-extension-chromium.zip', 'infraternal-browser-extension-firefox.zip'])
                self.assertEqual([p for p in bundle.rglob('*') if p.suffix == '.zip' and 'extension' in p.name], [])
                targets = [('linux', 'amd64'), ('linux', 'arm64'), ('darwin', 'amd64'), ('darwin', 'arm64')]
                for os_name, arch in targets:
                    name = f'traefik_v3.8.0_{os_name}_{arch}.tar.gz'
                    relative = Path('components') / bundle.name / 'proxy' / os_name / arch / name
                    self.assertTrue((bundle / f'proxy-traefik-{os_name}-{arch}.json').is_file())
                    self.assertTrue((bundle / relative).is_file())
                checksums = (bundle / 'SHA256SUMS').read_text().splitlines()
                self.assertEqual(
                    {line.split()[1] for line in checksums},
                    {
                        str(p.relative_to(bundle)) for p in bundle.rglob('*')
                        if p.is_file() and p.name != 'SHA256SUMS' and p.relative_to(bundle).parts[0] != 'components'
                    },
                )
                self.assertTrue(set(LICENSE_NOTICE_PATHS).issubset({line.split()[1] for line in checksums}))
                self.assertEqual(subprocess.run(['sha256sum', '--strict', '--check', 'SHA256SUMS'], cwd=bundle, capture_output=True).returncode, 0)
                if channel == 'stable':
                    self.assertNotEqual(build('--channel', channel, '--darwin', mac).returncode, 0)
            self.darwin_bundle(repo, build, stable)
            for version in ('1.2','1.2.3-rc1','edge-20261011t071500Z','edge-20261011T071500z','../1.2.3','1.2.3\n'):
                for name in ('publish','verify'):
                    result = subprocess.run([str(repo / 'scripts/release' / name),version],env=env,text=True,capture_output=True)
                    self.assertEqual(result.returncode,2,result.stderr)

    def darwin_handoff(self, repo, name, version, body=None, status="Accepted", source=None):
        """Create a notarization handoff fixture with one CLI and both companion files."""
        source = source or subprocess.check_output(['git', '-C', str(repo), 'rev-parse', 'HEAD'], text=True).strip()
        directory = repo / name
        directory.mkdir()
        header = bytes.fromhex('cffaedfe0c000001')
        cli = body if body is not None else header + b'\0' * 24 + version.encode()
        (directory / 'VERSION').write_text(version + '\n')
        (directory / 'MACOS-BUILD').write_text(f'source {source}\nversion {version}\nnotarization {status}\n')
        (directory / 'infraternal-aarch64-darwin').write_bytes(cli)
        folder = f'infraternal-macos-arm64-{version}-{source[:12]}/'
        with zipfile.ZipFile(directory / 'infraternal-macos-arm64.zip', 'w') as archive:
            archive.writestr(folder + 'infraternal', cli)
            archive.writestr(folder + 'infraternal-desktop-helper', b'helper')
            archive.writestr(folder + 'InfraternalCaptureHelper.app/Contents/MacOS/InfraternalCaptureHelper', b'app')
        (directory / 'SHA256SUMS').write_text(''.join(
            f'{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n'
            for path in sorted(directory.iterdir())
        ))
        return str(directory)

    def darwin_bundle(self, repo, build, stable):
        """Accept a complete stamped Mac handoff and reject incompatible or failed builds."""
        header = bytes.fromhex('cffaedfe0c000001')
        def darwin(name, version, body=None, status="Accepted"):
            return self.darwin_handoff(repo, name, version, body, status)
        version = 'edge-20261110T010203Z'
        result = build('--channel', 'edge', '--darwin', darwin('mac-edge-standalone', version))
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = repo / 'target/releases' / version
        self.assertEqual((bundle / 'infraternal-x86_64-musl').read_text(), version + '\n', 'Linux payloads take the Mac build version')
        self.assertEqual((bundle / 'infraternal-aarch64-darwin').read_bytes(), (repo / 'mac-edge-standalone/infraternal-aarch64-darwin').read_bytes())
        self.assertIn('infraternal-aarch64-darwin', {line.split()[1] for line in (bundle / 'SHA256SUMS').read_text().splitlines()})
        self.assertEqual(subprocess.run(['sha256sum', '--strict', '--check', 'SHA256SUMS'], cwd=bundle, capture_output=True).returncode, 0)
        refusals = (
            ('stable', darwin('mac-stable-edge', 'edge-20261110T010204Z')),
            ('edge', darwin('mac-edge-stable', stable)),
            ('edge', darwin('mac-elf', 'edge-20261110T010205Z', b'\x7fELF' + b'\0' * 60 + b'edge-20261110T010205Z')),
            ('edge', darwin('mac-unstamped', 'edge-20261110T010206Z', header + b'\0' * 24 + b'edge-20261110T010207Z')),
            ('edge', darwin('mac-bad-version', '../1.2.3')),
            ('edge', darwin('mac-rejected', 'edge-20261110T010209Z', status='Invalid')),
            ('edge', str(repo / 'mac-missing')),
        )
        for channel, directory in refusals:
            with self.subTest(channel=channel, directory=directory):
                result = build('--channel', channel, '--darwin', directory)
                self.assertNotEqual(result.returncode, 0, directory)
        self.assertEqual(build('--channel', 'edge', '--other', darwin('mac-flag', 'edge-20261110T010208Z')).returncode, 2)

    def test_scripts_exist(self):
        for name in ('build', 'publish', 'verify'):
            self.assertTrue((ROOT / 'scripts/release' / name).is_file(), name)

    def test_release_json_rejects_duplicates_at_every_depth(self):
        # The Worker's answer is decoded strictly: nested objects must be as
        # unambiguous as the outer envelope.
        for body in (
            '{"version":"first","version":"second"}',
            '{"index":[{"version":"first","version":"second"}]}',
        ):
            with self.subTest(body=body):
                result = subprocess.run(
                    ['python3', str(ROOT / 'scripts/release/response.py'), 'signed'],
                    input=body, text=True, capture_output=True, check=False,
                )
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr, 'duplicate JSON fields in the release response\n')

    def test_s3_list_pages_are_parsed_strictly(self):
        ns = 'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'
        def page(extra='', name='infraternal-builds', prefix='releases/1/', count='0', truncated='false'):
            return (f'<?xml version="1.0" encoding="UTF-8"?><ListBucketResult {ns}><Name>{name}</Name>'
                    f'<Prefix>{prefix}</Prefix><KeyCount>{count}</KeyCount><MaxKeys>10</MaxKeys>'
                    f'<IsTruncated>{truncated}</IsTruncated>{extra}</ListBucketResult>')
        def entry(key='releases/1/x', etag='&quot;0123456789abcdef0123456789ABCDEF&quot;', size='5', more=''):
            return f'<Contents><Key>{key}</Key><LastModified>2026-12-09T11:39:00.000Z</LastModified><ETag>{etag}</ETag><Size>{size}</Size><StorageClass>STANDARD</StorageClass>{more}</Contents>'
        def wide(encoding, doctype='', prefix='releases/1/'):
            # A well-formed page in another encoding: one declaration, optional DTD.
            body = page(prefix=prefix)
            return (f'<?xml version="1.0" encoding="{encoding.upper()}"?>' + doctype + body[body.index('?>') + 2:]).encode(encoding)
        def check(body):
            raw = body if isinstance(body, bytes) else body.encode()
            result = subprocess.run(['python3', str(ROOT / 'scripts/release/response.py'), 's3-list', 'infraternal-builds', 'releases/1/'],
                                    input=raw, capture_output=True)
            return subprocess.CompletedProcess(result.args, result.returncode, result.stdout.decode(), result.stderr.decode())
        for label, body, out in (
            ('empty', page(), 'end\n'),
            ('empty and truncated', page(extra='<NextContinuationToken>1abc+/=</NextContinuationToken>', truncated='true'), 'next 1abc+/=\n'),
            ('objects', page(extra=entry() + entry('releases/1/components/1/a.tar.gz', '"x-2"', '7'), count='2'),
             'object 0123456789abcdef0123456789abcdef 5 x\nobject - 7 components/1/a.tar.gz\nend\n'),
            # An unbalanced quote is not an MD5 ETag (#820 review P3-b).
            ('leading quote only', page(extra=entry(etag='&quot;0123456789abcdef0123456789abcdef'), count='1'), 'object - 5 x\nend\n'),
            ('trailing quote only', page(extra=entry(etag='0123456789abcdef0123456789abcdef&quot;'), count='1'), 'object - 5 x\nend\n'),
            ('bare MD5', page(extra=entry(etag='0123456789abcdef0123456789abcdef'), count='1'), 'object 0123456789abcdef0123456789abcdef 5 x\nend\n'),
            ('odd name is encoded', page(extra=entry('releases/1/a b%'), count='1'), 'object 0123456789abcdef0123456789abcdef 5 a%20b%25\nend\n'),
        ):
            with self.subTest(label):
                result = check(body)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, out, ''))
        for label, body in (
            ('object hidden behind a zero count', page(extra=entry())),
            ('count above the entries', page(count='2', extra=entry())),
            ('key outside the prefix', page(extra=entry('releases/2/x'), count='1')),
            ('the prefix itself', page(extra=entry('releases/1/'), count='1')),
            ('size not a number', page(extra=entry(size='-1'), count='1')),
            ('repeated key field', page(extra=entry(more='<Key>releases/1/y</Key>'), count='1')),
            ('unknown entry field', page(extra=entry(more='<Surprise/>'), count='1')),
            ('folder', page(extra='<CommonPrefixes><Prefix>releases/1/a/</Prefix></CommonPrefixes>')),
            ('duplicate field', page(extra='<KeyCount>0</KeyCount>')),
            ('wrong bucket', page(name='other')),
            ('wrong prefix', page(prefix='releases/')),
            ('truncated without token', page(truncated='true')),
            ('token on a final page', page(extra='<NextContinuationToken>a</NextContinuationToken>')),
            ('bad token bytes', page(extra='<NextContinuationToken>a&amp;b</NextContinuationToken>', truncated='true')),
            ('unknown element', page(extra='<Surprise/>')),
            ('encoded keys', page(extra='<EncodingType>url</EncodingType>')),
            ('entity', '<!DOCTYPE x [<!ENTITY e "x">]>' + page()),
            # Wide encodings hide the markup bytes from a byte search (#820 review P2-c).
            ('entity in UTF-16', wide('utf-16', '<!DOCTYPE x [<!ENTITY e "releases/1/">]>', '&e;')),
            ('DTD in UTF-16', wide('utf-16', '<!DOCTYPE x [<!ENTITY e "x">]>')),
            ('page in UTF-16', wide('utf-16')),
            ('page in UTF-32', wide('utf-32')),
            ('not UTF-8', page(extra='<StartAfter>\xff</StartAfter>').encode('latin-1')),
            ('not xml', 'nope'),
            ('json', '{"success":true,"result":[]}'),
            ('wrong root', '<Error><Code>AccessDenied</Code></Error>'),
            ('too large', page(extra='<StartAfter>' + 'a' * 1_100_000 + '</StartAfter>')),
        ):
            with self.subTest(label):
                result = check(body)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr, 'the release response cannot be verified\n')

    def test_local_publication_is_verified_and_immutable(self):
        self.local_publication(tomllib.loads((ROOT / 'Cargo.toml').read_text())['workspace']['package']['version'])

    def test_edge_publication_is_verified_and_immutable(self):
        self.local_publication('edge-20261011T071500Z')

    def test_signed_session_images_are_verified(self):
        self.local_publication('0.1.0', verification_only=True)

    def test_signed_macos_binary_is_published_and_verified(self):
        """A bundle built with --darwin publishes the Mac binary under the signed manifest (#483)."""
        self.local_publication('edge-20261110T010203Z', include_darwin=True)

    def test_signed_macos_binary_is_checked_on_verification(self):
        self.local_publication('0.1.0', verification_only=True, include_darwin=True)

    def test_older_signed_releases_without_session_images_are_verified(self):
        self.local_publication('0.1.0', include_sessions=False, verification_only=True)

    def test_existing_or_partial_objects_refuse_publication(self):
        for name in ('infraternal', 'components/0.1.0/proxy/linux/amd64/partial'):
            with self.subTest(name=name):
                self.local_publication('0.1.0', preexisting=name)

    def test_partial_prefix_of_matching_objects_resumes(self):
        """Objects a cut-short run left behind are kept and the rest uploaded (#820)."""
        self.local_publication('edge-20261209T101610Z', scenario='resume')

    def test_partial_prefix_with_a_changed_object_refuses(self):
        self.local_publication('edge-20261209T101610Z', scenario='mismatch')

    def test_partial_prefix_with_a_foreign_object_refuses(self):
        self.local_publication('edge-20261209T101610Z', scenario='extra')

    def test_provider_error_mid_upload_then_rerun_completes(self):
        self.local_publication('edge-20261209T101610Z', scenario='fail-midway')

    def test_multi_page_listing_resumes(self):
        self.local_publication('edge-20261209T101610Z', scenario='pages')

    def test_listing_longer_than_ten_pages_refuses(self):
        self.local_publication('edge-20261209T101610Z', scenario='page-cap')

    def test_key_repeated_across_pages_refuses(self):
        self.local_publication('edge-20261209T101610Z', scenario='page-duplicate')

    def test_signed_release_states(self):
        self.local_publication('edge-20261209T101610Z', scenario='signed-states')

    def test_final_error_before_any_write_is_not_partial(self):
        self.local_publication('edge-20261209T101610Z', scenario='not-started')

    def test_unknown_first_upload_outcome_is_not_called_unwritten(self):
        self.local_publication('edge-20261209T101610Z', scenario='first-upload-unknown')

    def test_whole_prefix_is_revalidated_after_412_and_before_signing(self):
        self.local_publication('edge-20261209T101610Z', scenario='relist')

    def test_leftover_unsigned_manifest_resumes(self):
        self.local_publication('edge-20261209T101610Z', scenario='leftover-manifest')

    def test_listing_and_download_retry_transient_failures(self):
        self.local_publication('edge-20261209T101610Z', scenario='read-retries')

    def test_conditional_upload_race_is_verified(self):
        self.local_publication('edge-20261209T101610Z', scenario='race')

    def test_large_object_without_a_content_checksum_refuses(self):
        """A multipart ETag on a file too large to re-download cannot be proven equal."""
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            (folder / 'big').write_bytes(b'\0' * 1_048_577)
            (folder / 'names').write_text('big\n')
            (folder / 'listing').write_text('object - 1048577 big\n')
            result = subprocess.run(['python3', str(ROOT / 'scripts/release/publication_state.py'), 'plan', '1.2.3',
                                     str(folder), str(folder / 'names'), str(folder / 'listing')], capture_output=True, text=True)
            self.assertEqual((result.returncode, result.stdout), (1, ''))
            self.assertIn('big: the stored object cannot be verified', result.stderr)

    def test_truncated_empty_list_pages_are_followed(self):
        self.local_publication('0.1.0', truncated_pages=True)

    def test_new_publication_requires_both_session_images_before_upload(self):
        for arch in ('x86_64', 'aarch64'):
            with self.subTest(architecture=arch):
                self.local_publication('0.1.0', missing_session=arch)

    def test_new_publication_requires_all_engine_and_dependency_notices_before_upload(self):
        """Reject a new signed bundle before any network request if one notice is absent."""
        self.local_publication('0.1.0', missing_license=LICENSE_NOTICE_PATHS[1])

    def local_publication(self, version, include_sessions=True, verification_only=False, missing_session=None, missing_license=None, include_darwin=False, truncated_pages=False, preexisting=None, scenario=None):
        scratch = Path(os.environ.get('CARGO_TARGET_DIR', Path.home() / '.cache/codex-scratch/release-pipeline/target'))
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            repo = Path(directory)
            shutil.copytree(ROOT / 'scripts/release', repo / 'scripts/release')
            shutil.copy(ROOT / 'Cargo.toml', repo / 'Cargo.toml')
            (repo / 'release').mkdir()
            key = repo / 'key'
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
            public = key.with_suffix('.pub').read_text().split()
            (repo / 'release/allowed_signers').write_text('release@infraternal.com namespaces="infraternal-release" ' + ' '.join(public[:2]) + ' test\n')
            # And a throwaway composite key, the signature every binary checks (#823).
            tool = release_key_tool()
            composite = repo / 'composite-key'
            subprocess.run([str(tool), 'generate', str(composite), str(repo / 'release/composite_signers'), 'test'], check=True)
            # Only this isolated copy trusts the generated fixture keys.
            target = repo / 'target'
            bundle = target / 'releases' / version
            bundle.mkdir(parents=True)
            files = {name: ('synthetic ' + name).encode() for name in ('infraternal', 'infraternal-x86_64-musl', 'infraternal-aarch64-musl')}
            if include_sessions:
                for arch in ('x86_64', 'aarch64'):
                    name = f'infraternal-{arch}-session-musl'
                    files[name] = ('synthetic ' + name).encode()
            if include_darwin:
                files['infraternal-aarch64-darwin'] = b'synthetic infraternal-aarch64-darwin'
            if not verification_only:
                files.update({
                    'infraternal-aarch64-darwin': b'synthetic CLI',
                    'infraternal-macos-arm64.zip': b'synthetic Mac bundle',
                    'MACOS-BUILD': f'source {"0"*40}\nversion {version}\nnotarization Accepted\n'.encode(),
                    'infraternal-web.tar': b'web-fixture',
                })
                for name in LICENSE_NOTICE_PATHS:
                    if name != missing_license:
                        files[name] = (ROOT / name).read_bytes()
            component_archives = {}
            for os_name, arch in [('linux', 'amd64'), ('linux', 'arm64'), ('darwin', 'amd64'), ('darwin', 'arm64')]:
                filename = f'traefik_v3.8.0_{os_name}_{arch}.tar.gz'
                relative = f'components/{version}/proxy/{os_name}/{arch}/{filename}'
                payload = f'synthetic archive {os_name} {arch}'.encode()
                manifest = {
                    'component': 'traefik', 'version': '3.8.0', 'release_version': version,
                    'os': os_name, 'arch': arch, 'archive_filename': filename,
                    'archive_url': f'https://github.com/traefik/traefik/releases/download/v3.8.0/{filename}',
                    'mirror_path': relative, 'archive_sha256': hashlib.sha256(payload).hexdigest(),
                    'archive_size': len(payload), 'executable': 'traefik',
                    'executable_sha256': hashlib.sha256(b'synthetic executable').hexdigest(),
                    'executable_size': len(b'synthetic executable'), 'license': 'MIT',
                }
                files[f'proxy-traefik-{os_name}-{arch}.json'] = (json.dumps(manifest, sort_keys=True, separators=(',', ':')) + '\n').encode()
                component_archives[relative] = payload
            files["VERSION"] = (version + "\n").encode()
            for name, body in files.items():
                path = bundle / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(body)
            for relative, body in component_archives.items():
                path = bundle / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(body)
            store = {}
            requests = []
            error = [None]
            signature_problems = []
            curl_seen = [0]
            curl_leaks = []
            truncated_empty_pages = [truncated_pages]
            # Injected provider behaviour, consumed in order: (method, object name, action).
            # "error": answer 500 without storing; "forbidden": a final 403;
            # "drop": close the connection with no reply (a transport error);
            # "commit-error": store, then answer 500
            # (a write whose reply was lost); "foreign": another writer stores other bytes
            # first, so the PUT meets 412.
            faults = []
            # Objects whose listed ETag is a multipart one, which proves nothing about content.
            multipart = set()
            # Listing shape: the provider may return fewer keys than max-keys per page
            # ("page_size"), and "duplicate" repeats a page's last key on the next page.
            listing = {'page_size': None, 'duplicate': False}
            def sign_store():
                # Hash the uploaded objects, matching the real signer rather than
                # assuming the publisher included every locally built artifact.
                manifest = ''.join(hashlib.sha256(store[version + '/' + name]).hexdigest() + '  ' + name + '\n' for name in sorted(files) if version + '/' + name in store).encode()
                sums = repo / 'SHA256SUMS'
                sums.write_bytes(manifest)
                signature = sums.with_suffix('.sig')
                signature.unlink(missing_ok=True)
                subprocess.run(['ssh-keygen', '-Y', 'sign', '-f', str(key), '-n', 'infraternal-release', str(sums)], check=True, capture_output=True)
                composite_signature = sums.with_suffix('.csig')
                composite_signature.unlink(missing_ok=True)
                subprocess.run([str(tool), 'sign', str(composite), str(sums), str(composite_signature)], check=True)
                store[version + '/SHA256SUMS'] = manifest
                store[version + '/SHA256SUMS.csig'] = composite_signature.read_bytes()
                store[version + '/SHA256SUMS.sig'] = signature.read_bytes()
            class Handler(http.server.BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass
                def respond(self, status, body=b''):
                    self.send_response(status)
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    if self.command != 'HEAD':
                        self.wfile.write(body)
                def object_name(self):
                    return self.path.split('/releases/')[-1]
                def do_HEAD(self):
                    requests.append(('HEAD', self.path))
                    self.respond(200 if self.object_name() in store else 404)
                def do_PUT(self):
                    requests.append(('PUT', self.path))
                    body = self.rfile.read(int(self.headers['Content-Length']))
                    self.check_curl_argv()
                    problem = sigv4_problem(self, body)
                    if problem or not self.path.startswith('/s3/infraternal-builds/releases/'):
                        signature_problems.append(problem or 'path')
                        self.respond(403)
                        return
                    if self.headers.get('If-None-Match') != '*':
                        signature_problems.append('missing If-None-Match')
                        self.respond(400)
                        return
                    name = self.object_name()
                    fault = next((f for f in faults if f[0] == 'PUT' and version + '/' + f[1] == name), None)
                    if fault:
                        faults.remove(fault)
                        if fault[2] == 'error':
                            self.respond(500, b'<Error><Code>InternalError</Code></Error>')
                            return
                        if fault[2] == 'phantom-412':
                            # Claims the key exists, but nothing is stored under it.
                            self.respond(412)
                            return
                        if fault[2] == 'stray-then-store':
                            # Another writer drops an unrelated object; this PUT still succeeds.
                            store[version + '/intruder'] = b'stray'
                            store[name] = body
                            self.respond(200)
                            return
                        if fault[2] == 'stray-then-412':
                            # Another writer stores this very file and an unrelated object.
                            store[version + '/intruder'] = b'stray'
                            store[name] = body
                            self.respond(412)
                            return
                        if fault[2] == 'drop':
                            # Close without any reply: curl sees an empty response (exit 52).
                            self.close_connection = True
                            return
                        if fault[2] == 'forbidden':
                            self.respond(403)
                            return
                        if fault[2] == 'commit-error':
                            store[name] = body
                            self.respond(500)
                            return
                        store[name] = b'another writer'
                    if name in store:
                        self.respond(412)
                        return
                    store[name] = body
                    self.respond(200)
                def check_curl_argv(self):
                    seen, leaks = curl_argv_leaks(server.server_port)
                    curl_seen[0] += seen
                    curl_leaks.extend(leaks)
                def do_POST(self):
                    requests.append(('POST', self.path))
                    if self.headers.get('Authorization') != 'Bearer fixture-caller+/~=' or not self.headers.get('User-Agent'):
                        self.respond(401)
                        return
                    body = self.rfile.read(int(self.headers['Content-Length']))
                    if ('POST', 'sign', 'error') in faults:
                        faults.remove(('POST', 'sign', 'error'))
                        self.respond(503)
                        return
                    if json.loads(body) != {'version': version}:
                        error[0] = 'wrong version requested'
                        self.respond(400)
                        return
                    sign_store()
                    self.respond(200, b'{}')
                def get_fault(self, target):
                    # A signed GET fault for "list" or an object name: 429, or a dropped connection.
                    fault = next((f for f in faults if f[0] == 'GET' and f[1] == target), None)
                    if not fault:
                        return False
                    faults.remove(fault)
                    if fault[2] == 'drop':
                        self.close_connection = True
                    else:
                        self.respond(429)
                    return True
                def do_GET(self):
                    requests.append(('GET', self.path))
                    parsed = urllib.parse.urlsplit(self.path)
                    if parsed.path == '/s3/infraternal-builds' and self.get_fault('list'):
                        return
                    if parsed.path.startswith('/s3/infraternal-builds/releases/') and self.get_fault(self.object_name().split('/', 1)[-1]):
                        return
                    if parsed.path == '/s3/infraternal-builds':
                        self.check_curl_argv()
                        problem = sigv4_problem(self, b'')
                        query = urllib.parse.parse_qs(parsed.query)
                        if problem or query.get('list-type') != ['2']:
                            signature_problems.append(problem or 'list shape')
                            self.respond(403)
                            return
                        prefix = query['prefix'][0].removeprefix('releases/')
                        keys = sorted(name for name in store if name.startswith(prefix))
                        token = query.get('continuation-token', [None])[0]
                        if truncated_empty_pages[0] and token not in (None, 'tok1') and not token.startswith('after-'):
                            self.respond(403)
                            return
                        if truncated_empty_pages[0] and token is None:
                            keys, token, more = [], None, 'tok1'
                        else:
                            # The token uses only bytes the publisher accepts in a real token.
                            start = int(token.removeprefix('after-')) if token and token.startswith('after-') else 0
                            limit = min(int(query['max-keys'][0]), listing['page_size'] or 1000)
                            first = max(start - 1, 0) if listing['duplicate'] and start else start
                            keys, more = keys[first:start + limit], (f'after-{start + limit}' if len(keys) > start + limit else None)
                        page = f'<NextContinuationToken>{more}</NextContinuationToken>' if more else ''
                        def etag(key):
                            return '"' + (hashlib.md5(b'x' + store[key]).hexdigest() + '-2' if key in multipart else hashlib.md5(store[key]).hexdigest()) + '"'
                        contents = ''.join(
                            f'<Contents><Key>releases/{k}</Key><LastModified>2026-12-09T11:39:00.000Z</LastModified>'
                            f'<ETag>{etag(k).replace(chr(34), "&quot;")}</ETag><Size>{len(store[k])}</Size><StorageClass>STANDARD</StorageClass></Contents>'
                            for k in keys)
                        self.respond(200, (f'<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                                           f'<Name>infraternal-builds</Name><Prefix>releases/{prefix}</Prefix><KeyCount>{len(keys)}</KeyCount>'
                                           f'<MaxKeys>{query["max-keys"][0]}</MaxKeys><IsTruncated>{"true" if more else "false"}</IsTruncated>{page}{contents}</ListBucketResult>').encode())
                        return
                    if parsed.path.startswith('/s3/'):
                        self.check_curl_argv()
                        problem = sigv4_problem(self, b'')
                        if problem:
                            signature_problems.append(problem)
                            self.respond(403)
                            return
                    body = store.get(self.object_name())
                    self.respond(200 if body is not None else 404, body or b'')
            server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            env = dict(os.environ, CARGO_TARGET_DIR=str(target), XDG_STATE_HOME=str(repo / 'state'), CLOUDFLARE_ACCOUNT_ID='fixture', R2_ACCESS_KEY_ID=ACCESS_KEY, R2_SECRET_ACCESS_KEY=SECRET_KEY, RELEASE_CALLER_TOKEN='fixture-caller+/~=', RELEASE_TEST_ORIGIN=f'http://127.0.0.1:{server.server_port}', RELEASE_KEY_TOOL=str(tool))
            env.pop('CLOUDFLARE_API_TOKEN', None)
            def run(script, requested=version):
                return subprocess.run([str(repo / 'scripts/release' / script), requested], env=env, capture_output=True, text=True)
            try:
                if missing_session:
                    (bundle / f'infraternal-{missing_session}-session-musl').unlink()
                    self.assertNotEqual(run('publish').returncode, 0)
                    self.assertFalse(requests, "an incomplete new bundle must fail before network work")
                    return
                if missing_license:
                    result = run('publish')
                    self.assertNotEqual(result.returncode, 0, "an incomplete notice bundle must not be published")
                    self.assertFalse(requests, "an incomplete notice bundle must fail before network work")
                    return
                if verification_only:
                    store.update({version + '/' + name: body for name, body in files.items()})
                    sign_store()
                    verified = run('verify')
                    self.assertEqual(verified.returncode, 0, verified.stderr)
                    if include_sessions:
                        for arch in ('x86_64', 'aarch64'):
                            name = f'infraternal-{arch}-session-musl'
                            store[version + '/' + name] = b'tampered'
                            self.assertNotEqual(run('verify').returncode, 0)
                            store[version + '/' + name] = files[name]
                        del store[version + '/infraternal-aarch64-session-musl']
                        self.assertNotEqual(run('verify').returncode, 0)
                        store[version + '/infraternal-aarch64-session-musl'] = files['infraternal-aarch64-session-musl']
                        sign_store()
                    if include_darwin:
                        name = version + '/infraternal-aarch64-darwin'
                        self.assertEqual(run('verify').returncode, 0)
                        store[name] = b'tampered'
                        self.assertNotEqual(run('verify').returncode, 0, 'a changed signed Mac binary must fail verification')
                        del store[name]
                        self.assertNotEqual(run('verify').returncode, 0, 'an advertised Mac binary must be downloadable')
                    return
                if preexisting:
                    # A partial or unrelated object under the prefix refuses publication.
                    store[f'{version}/{preexisting}'] = b'old'
                    result = run('publish')
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(any(m in ('PUT', 'POST') for m, _ in requests), 'an existing object must stop publication before any write')
                    self.assertEqual(signature_problems, [])
                    self.assertIn('is in conflict and cannot be resumed', result.stderr)
                    return
                if scenario:
                    self.publication_scenario(scenario, version, run, store, requests, faults, multipart, listing,
                                              {**files, **component_archives}, signature_problems)
                    return
                for name in ('R2_ACCESS_KEY_ID', 'R2_SECRET_ACCESS_KEY'):
                    saved = env.pop(name)
                    self.assertEqual(run('publish').returncode, 1, name)
                    env[name] = saved
                self.assertFalse(requests, 'missing credentials must fail before network work')
                env['R2_SECRET_ACCESS_KEY'] = 'wrong-secret'
                self.assertNotEqual(run('publish').returncode, 0)
                self.assertFalse(any(m in ('PUT', 'POST') for m, _ in requests), 'a bad signature must stop publication')
                env['R2_SECRET_ACCESS_KEY'] = SECRET_KEY
                signature_problems.clear()
                del requests[:]
                (bundle / "VERSION").write_bytes(b"999.999.999\n")
                self.assertNotEqual(run('publish').returncode, 0)
                self.assertFalse(any(method in ('PUT', 'POST') for method, _ in requests), "wrong local version must fail before publication")
                (bundle / "VERSION").write_bytes((version + "\n").encode())
                result = run('publish')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('Published and verified', result.stdout)
                self.assertEqual(signature_problems, [], 'every S3 request carries a valid SigV4 signature')
                self.assertGreater(curl_seen[0], 0, 'the live curl children were inspected')
                self.assertEqual(curl_leaks, [], 'no secret may appear in curl argv')
                for secret in (SECRET_KEY, ACCESS_KEY, 'fixture-caller+/~='):
                    self.assertNotIn(secret, result.stdout + result.stderr)
                self.assertFalse(any('api' in path.split('/')[1:2] for _, path in requests), 'the REST objects API is no longer used')
                self.assertIsNone(error[0])
                self.assertFalse(any(method == "HEAD" for method, _ in requests))
                puts = {path.split(f'/releases/{version}/', 1)[-1] for method, path in requests if method == 'PUT'}
                self.assertEqual(len(puts), len(files) + len(component_archives))
                self.assertEqual(puts, set(files) | set(component_archives))
                signed_names = {line.split()[1] for line in store[version + '/SHA256SUMS'].decode().splitlines()}
                self.assertTrue(set(LICENSE_NOTICE_PATHS).issubset(signed_names), "signed release manifest omits engine or dependency notices")
                published_names = {
                    key[len(version) + 1:] for key in store
                    if key.startswith(version + '/') and key not in (version + '/SHA256SUMS', version + '/SHA256SUMS.sig', version + '/SHA256SUMS.csig')
                }
                self.assertTrue(set(LICENSE_NOTICE_PATHS).issubset(published_names), "published release objects omit engine or dependency notices")
                downloaded_names = {
                    path.split(f'/releases/{version}/', 1)[-1]
                    for method, path in requests if method == 'GET' and f'/releases/{version}/' in path
                }
                self.assertTrue(set(LICENSE_NOTICE_PATHS).issubset(downloaded_names), "public verification did not download every signed notice")
                before = len(requests)
                self.assertNotEqual(run('publish').returncode, 0)
                self.assertFalse(any(r[0] in ('PUT', 'POST') for r in requests[before:]))
                self.assertEqual(run('verify').returncode, 0)
                missing_notice = LICENSE_NOTICE_PATHS[1]
                notice_key = f'{version}/{missing_notice}'
                notice_body = store.pop(notice_key)
                self.assertNotEqual(run('verify').returncode, 0, "public verification must fail if a signed notice is missing")
                store[notice_key] = b'tampered notice'
                self.assertNotEqual(run('verify').returncode, 0, "public verification must fail if a signed notice is changed")
                store[notice_key] = notice_body
                store[version + '/infraternal-aarch64-musl'] = b'tampered'
                self.assertNotEqual(run('verify').returncode, 0)
                self.assertNotEqual(run('verify', '999.999.999').returncode, 0)
                self.assertNotEqual(run('publish', '999.999.999').returncode, 0)
                store[version + '/infraternal-aarch64-musl'] = files['infraternal-aarch64-musl']
                self.assertEqual(run('verify').returncode, 0)
                # Only the OpenSSH Ed25519 signature: refused (#823).
                composite_signature = store.pop(version + '/SHA256SUMS.csig')
                self.assertNotEqual(run('verify').returncode, 0)
                store[version + '/SHA256SUMS.csig'] = composite_signature
                del store[version + '/SHA256SUMS.sig']
                self.assertNotEqual(run('verify').returncode, 0)
            finally:
                server.shutdown()
                server.server_close()
                worker.join()
            self.assertNotEqual(run('verify').returncode, 0)

    def publication_scenario(self, scenario, version, run, store, requests, faults, multipart, listing, bundle, signature_problems):
        """Drive one re-run case of publish against the loopback bucket (#820).

        `bundle` maps every upload name to its bytes. Each case checks the exit status,
        the named object in the message, which PUTs were sent, and that a refusal wrote
        nothing.
        """
        component = next(name for name in bundle if name.startswith('components/'))
        def puts(since=0):
            return [path.split(f'/releases/{version}/', 1)[-1] for method, path in requests[since:] if method == 'PUT']
        def keep(*names):
            for name in names:
                store[f'{version}/{name}'] = bundle[name]
        def published(result):
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('Published and verified', result.stdout)
            for name, body in bundle.items():
                self.assertEqual(store[f'{version}/{name}'], body, name)
            self.assertEqual(signature_problems, [])
        def refused(result, *phrases):
            self.assertEqual(result.returncode, 1)
            for phrase in phrases:
                self.assertIn(phrase, result.stderr)
            self.assertFalse(any(m in ('PUT', 'POST') for m, _ in requests), 'a refusal writes nothing')
        if scenario == 'resume':
            # What the cut-short run of 2026-12-09 left: VERSION, MACOS-BUILD and a tarball.
            # MACOS-BUILD's ETag is multipart, so it is proven by a signed download.
            keep('VERSION', 'MACOS-BUILD', component)
            multipart.add(f'{version}/MACOS-BUILD')
            result = run('publish')
            published(result)
            self.assertIn('is partial but resumable: 3 of', result.stderr)
            self.assertEqual(sorted(puts()), sorted(set(bundle) - {'VERSION', 'MACOS-BUILD', component}))
            self.assertIn(('GET', f'/s3/infraternal-builds/releases/{version}/MACOS-BUILD'), requests)
            multipart.clear()
            again = run('publish')
            self.assertEqual(again.returncode, 1)
            self.assertIn(f'release {version} exists and is complete', again.stderr)
        elif scenario == 'mismatch':
            # Same size, other bytes: the single-part ETag disagrees.
            keep(component)
            store[f'{version}/VERSION'] = bytes(len(bundle['VERSION']))
            refused(run('publish'), f'release {version} is in conflict', "VERSION: the stored object's content differs")
            store[f'{version}/VERSION'] = b'short'
            refused(run('publish'), 'VERSION: the stored object has 5 bytes')
            # An unprovable ETag with other bytes is caught by the download.
            store[f'{version}/VERSION'] = bytes(len(bundle['VERSION']))
            multipart.add(f'{version}/VERSION')
            result = run('publish')
            refused(result, 'VERSION: the stored object differs from the bundle file')
            # Nothing is called matching before the download proved it (#820 review P3-b).
            self.assertNotIn('resumable', result.stderr)
        elif scenario == 'extra':
            keep('VERSION', 'MACOS-BUILD')
            for stray in ('infraternal.old', 'components/other/proxy/x.tar.gz', 'SHA256SUMS.csig'):
                with self.subTest(stray=stray):
                    store[f'{version}/{stray}'] = b'stray'
                    refused(run('publish'), f'{stray}: ', 'cannot be resumed')
                    del store[f'{version}/{stray}']
        elif scenario == 'fail-midway':
            # One transient 500 is retried inside the run; three in a row stop it.
            faults.append(('PUT', 'infraternal', 'error'))
            faults.extend([('PUT', 'infraternal-web.tar', 'error')] * 3)
            first = run('publish')
            self.assertEqual(first.returncode, 1)
            self.assertIn(f'release {version} is partial: uploading infraternal-web.tar failed (HTTP 500); run publish again to resume', first.stderr)
            self.assertIn('transient S3 failure (HTTP 500, curl 22), attempt 1 of 3', first.stderr)
            self.assertFalse(any(m == 'POST' for m, _ in requests), 'a partial release is never signed')
            stored = {key.split('/', 1)[1] for key in store}
            self.assertIn('infraternal', stored)
            self.assertNotIn('infraternal-web.tar', stored)
            # The re-run uploads only what is missing; then the signer fails once.
            before = len(requests)
            faults.append(('POST', 'sign', 'error'))
            second = run('publish')
            self.assertEqual(second.returncode, 1)
            self.assertIn('is partial but resumable', second.stderr)
            self.assertIn(f'release {version} is uploaded but signing failed', second.stderr)
            self.assertEqual(sorted(puts(before)), sorted(set(bundle) - stored))
            # The third run writes no object and resumes at signing.
            before = len(requests)
            third = run('publish')
            published(third)
            self.assertIn(f'{len(bundle)} of {len(bundle)} objects already stored', third.stderr)
            self.assertEqual(puts(before), [])
        elif scenario == 'pages':
            # Nine stored objects over pages of 4: every page is read and the run resumes.
            # The complete bundle still fits in 10 pages, as the relist before signing needs.
            listing['page_size'] = 4
            kept = sorted(bundle)[:9]
            keep(*kept)
            result = run('publish')
            published(result)
            self.assertIn('is partial but resumable: 9 of', result.stderr)
            self.assertEqual(sorted(puts()), sorted(set(bundle) - set(kept)))
            self.assertGreaterEqual(sum(1 for m, p in requests if m == 'GET' and p.startswith('/s3/infraternal-builds?')), 3)
        elif scenario == 'page-cap':
            # Eleven pages of one key: the listing is too long to be a bundle prefix.
            listing['page_size'] = 1
            keep(*sorted(bundle)[:11])
            refused(run('publish'), f'release {version} cannot be verified: its object listing has too many pages')
        elif scenario == 'page-duplicate':
            # A key repeated across pages is ambiguous.
            listing['page_size'] = 2
            listing['duplicate'] = True
            keep(*sorted(bundle)[:4])
            refused(run('publish'), 'the release state cannot be verified')
        elif scenario == 'signed-states':
            # A signed release is complete only with its manifest and both signatures (#820 review P2-b).
            keep(*bundle)
            signer = {name: b'signer ' + name.encode() for name in ('SHA256SUMS', 'SHA256SUMS.csig', 'SHA256SUMS.sig')}
            for missing in ('SHA256SUMS', 'SHA256SUMS.csig'):
                with self.subTest(missing=missing):
                    for name, body in signer.items():
                        store[f'{version}/{name}'] = body
                    del store[f'{version}/{missing}']
                    refused(run('publish'), f'release {version} is in conflict', f'the release is signed but {missing} is missing')
            for name, body in signer.items():
                store[f'{version}/{name}'] = body
            # Signed, but a bundle object is missing.
            del store[f'{version}/infraternal-web.tar']
            refused(run('publish'), 'the release is signed but infraternal-web.tar is missing')
            keep('infraternal-web.tar')
            # Signed with an object whose ETag proves nothing: not called complete.
            multipart.add(f'{version}/MACOS-BUILD')
            result = run('publish')
            refused(result, f'release {version} exists and is signed; run scripts/release/verify {version}')
            self.assertNotIn('complete', result.stderr)
            multipart.clear()
            refused(run('publish'), f'release {version} exists and is complete')
        elif scenario == 'not-started':
            faults.append(('PUT', 'VERSION', 'forbidden'))
            result = run('publish')
            self.assertEqual(result.returncode, 1)
            self.assertIn(f'release {version} was not written: uploading VERSION failed (HTTP 403)', result.stderr)
            self.assertNotIn('transient', result.stderr, 'a 403 is final, not retried')
        elif scenario == 'relist':
            last = [n for n in bundle if n.startswith('components/')][-1]
            # A 412 relist validates the whole prefix, not only the refused key (#820 review P2-a).
            faults.append(('PUT', 'infraternal', 'stray-then-412'))
            refused_sign = run('publish')
            self.assertEqual(refused_sign.returncode, 1)
            self.assertIn('intruder: this object is not part of the bundle', refused_sign.stderr)
            self.assertFalse(any(m == 'POST' for m, _ in requests), 'never signed with a stray object')
            for key in [k for k in store if k.startswith(version + '/')]:
                del store[key]
            requests.clear()
            # An object that appears after the last upload is caught by the relist before signing.
            faults.append(('PUT', last, 'stray-then-store'))
            result = run('publish')
            self.assertEqual(result.returncode, 1)
            self.assertIn('intruder: this object is not part of the bundle', result.stderr)
            self.assertFalse(any(m == 'POST' for m, _ in requests), 'never signed with a stray object')
            for key in [k for k in store if k.startswith(version + '/')]:
                del store[key]
            requests.clear()
            # A 412 for a key the relist does not show refuses.
            faults.append(('PUT', 'VERSION', 'phantom-412'))
            result = run('publish')
            self.assertEqual(result.returncode, 1)
            self.assertIn('VERSION: the upload was refused as existing, but the object is not listed', result.stderr)
            self.assertFalse(any(m == 'POST' for m, _ in requests))
        elif scenario == 'leftover-manifest':
            # The signer's SHA256SUMS without any signature is overwritten when signing: resume.
            keep('VERSION')
            store[f'{version}/SHA256SUMS'] = b'stale manifest from a failed signing'
            result = run('publish')
            published(result)
            self.assertIn('is partial but resumable: 1 of', result.stderr)
        elif scenario == 'read-retries':
            # 429 and a dropped connection are retried on the listing and on the
            # signed download that proves a multipart-ETag object.
            keep('MACOS-BUILD')
            multipart.add(f'{version}/MACOS-BUILD')
            faults.extend([('GET', 'list', '429'), ('GET', 'list', 'drop'),
                           ('GET', 'MACOS-BUILD', '429'), ('GET', 'MACOS-BUILD', 'drop')])
            result = run('publish')
            published(result)
            self.assertEqual(faults, [])
            self.assertIn('transient S3 failure (HTTP 429, curl 22), attempt 1 of 3', result.stderr)
            self.assertIn('transient S3 failure (HTTP 000, curl 52), attempt 2 of 3', result.stderr)
            self.assertEqual(result.stderr.count('attempt 2 of 3'), 2, 'list and download each retried twice')
            # Three failures in a row on the listing stop before any write.
            requests.clear()
            for key in [k for k in store if k.startswith(version + '/')]:
                del store[key]
            faults.extend([('GET', 'list', 'drop')] * 3)
            refused(run('publish'), f'release {version} cannot be verified: listing its objects failed (HTTP 000)')
        elif scenario == 'first-upload-unknown':
            # A 5xx or a lost connection on the first PUT says nothing about whether it
            # committed: never "was not written" (#820 review P2-d).
            for action, code in (('error', '500'), ('drop', '000')):
                with self.subTest(action=action):
                    faults.extend([('PUT', 'VERSION', action)] * 3)
                    result = run('publish')
                    self.assertEqual(result.returncode, 1)
                    self.assertNotIn('was not written', result.stderr)
                    self.assertIn(f'release {version} may be partial: uploading VERSION failed (HTTP {code}); run publish again to resume', result.stderr)
        elif scenario == 'race':
            # Our PUT commits but its reply is lost; the retry meets 412 and is verified.
            faults.append(('PUT', 'infraternal-x86_64-musl', 'commit-error'))
            published(run('publish'))
            self.assertEqual(puts().count('infraternal-x86_64-musl'), 2)
            # Another writer wins the key with other bytes: that 412 refuses.
            for key in [k for k in store if k.startswith(version + '/')]:
                del store[key]
            requests.clear()
            faults.append(('PUT', 'infraternal-aarch64-musl', 'foreign'))
            result = run('publish')
            self.assertEqual(result.returncode, 1)
            self.assertIn("infraternal-aarch64-musl: the stored object has", result.stderr)
            self.assertFalse(any(m == 'POST' for m, _ in requests), 'a conflicted release is never signed')
        else:
            self.fail(scenario)


class WebArchiveTests(unittest.TestCase):
    """Check that the signed web payload never carries the browser extension (#952, #931 Q10)."""

    def stage(self, folder, web_build_body):
        """Copies the release scripts into a scratch repo with a stand-in `web-build` and a stand-in
        `bun` that writes the extension packages, so no test needs bun or a WASM build. Returns the
        repo and the environment (the stand-ins first on PATH, a signer WASM folder left set)."""
        repo = Path(folder) / 'repo'
        (repo / 'scripts/release').mkdir(parents=True)
        for name in ('web-archive', 'extension-store'):
            shutil.copy2(ROOT / 'scripts/release' / name, repo / 'scripts/release' / name)
        web_build = repo / 'scripts/release/web-build'
        web_build.write_text('#!/usr/bin/env bash\nset -eu\nmkdir -p "$1"\n' + web_build_body)
        web_build.chmod(0o755)
        (repo / 'apps/browser-extension').mkdir(parents=True)
        tools = Path(folder) / 'tools'
        tools.mkdir()
        bun = tools / 'bun'
        bun.write_text(
            '#!/usr/bin/env bash\nset -eu\n'
            'case "$*" in\n'
            '  "run build.ts --server "*) out="$4"; mkdir -p "$out/chromium" "$out/firefox"\n'
            '     if [ -n "${INFRATERNAL_EXTENSION_SIGNATURE_ASSETS+set}" ]; then\n'
            '       printf "signer assets came from outside the build\\n" >&2; exit 8; fi\n'
            '     printf "unpacked\\n" > "$out/chromium/manifest.json"\n'
            '     for b in chromium firefox; do printf "zip-%s\\n" "$b" > "$out/infraternal-browser-extension-$b.zip"; done ;;\n'
            '  *) printf "unexpected bun %s\\n" "$*" >&2; exit 9 ;;\n'
            'esac\n')
        bun.chmod(0o755)
        # A signer WASM folder left in the environment must never reach a package: the extension
        # is always built from this checkout, so the scripts clear the variable.
        env = dict(os.environ, PATH=f'{tools}:{os.environ["PATH"]}',
                   INFRATERNAL_EXTENSION_SIGNATURE_ASSETS=str(Path(folder) / 'outside-wasm'))
        return repo, env

    def test_holds_no_extension_downloads(self):
        """The web payload is the web app alone: no downloads/ folder, no extension zip, and the
        extension is not even built for it."""
        with tempfile.TemporaryDirectory() as folder:
            repo, env = self.stage(folder, 'printf "app\\n" > "$1/index.html"\n')
            output = Path(folder) / 'infraternal-web.tar'
            result = subprocess.run([str(repo / 'scripts/release/web-archive'), str(output)], text=True,
                                    capture_output=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            with tarfile.open(output) as archive:
                names = sorted(name.removeprefix('./') for name in archive.getnames())
            self.assertIn('index.html', names)
            self.assertEqual([name for name in names if 'download' in name or name.endswith('.zip')], [])

    def test_refuses_a_web_build_with_a_downloads_folder(self):
        """A downloads/ folder that reaches the web build (a stale step, a stray copy) fails the
        archive instead of riding into the signed payload."""
        with tempfile.TemporaryDirectory() as folder:
            repo, env = self.stage(folder, 'printf "app\\n" > "$1/index.html"\n'
                                           'mkdir "$1/downloads"\nprintf zip > "$1/downloads/x.zip"\n')
            output = Path(folder) / 'infraternal-web.tar'
            result = subprocess.run([str(repo / 'scripts/release/web-archive'), str(output)], text=True,
                                    capture_output=True, env=env)
            self.assertEqual(result.returncode, 1)
            self.assertIn('downloads folder', result.stderr)
            self.assertFalse(output.exists())

    def test_extension_store_writes_the_two_store_packages(self):
        """The store packages are still built, one zip per browser and nothing else, for the
        owner to upload to the stores."""
        with tempfile.TemporaryDirectory() as folder:
            repo, env = self.stage(folder, '')
            output = Path(folder) / 'store'
            result = subprocess.run([str(repo / 'scripts/release/extension-store'), str(output)], text=True,
                                    capture_output=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(sorted(p.name for p in output.iterdir()), [
                'infraternal-browser-extension-chromium.zip',
                'infraternal-browser-extension-firefox.zip',
            ])
            self.assertEqual((output / 'infraternal-browser-extension-firefox.zip').read_bytes(), b'zip-firefox\n')
            again = subprocess.run([str(repo / 'scripts/release/extension-store'), str(output)], text=True,
                                   capture_output=True, env=env)
            self.assertEqual(again.returncode, 1)


class InstallerStreamTests(unittest.TestCase):
    """Check that the shell must receive a whole installer before starting work."""

    def test_every_incomplete_prefix_is_inert(self):
        """A closed pipe cannot start the installer at any byte boundary."""
        installer = (ROOT / 'scripts/release/install.sh').read_bytes()
        shell = [os.environ.get('INSTALLER_TEST_SH', 'sh'), '-x', '-s', '--', '--help']
        options = dict(capture_output=True, env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin'})
        for end in range(len(installer)):
            result = subprocess.run(shell, input=installer[:end], **options)
            traced = any(line.startswith(b'+') for line in result.stderr.splitlines())
            if traced or result.stdout:
                self.fail(f'installer executed at byte {end} of {len(installer)}')
        complete = subprocess.run(shell, input=installer, **options)
        self.assertIn(b'usage: install.sh', complete.stderr)


class InstallerEnvironmentTests(unittest.TestCase):
    """Check that installer tools and download origins follow explicit trust rules."""

    def test_ignores_tools_from_the_callers_path(self):
        """A caller's executable search path does not run a replacement tool."""
        with tempfile.TemporaryDirectory() as folder:
            for tool in ('awk', 'sed'):
                shim = Path(folder) / tool
                shim.write_text(f'#!/bin/sh\nprintf "%s\\n" "used caller tool" >&2\nexec /usr/bin/{tool} "$@"\n')
                shim.chmod(0o700)
            result = subprocess.run(
                ['sh', str(ROOT / 'scripts/release/install.sh')],
                env={'PATH': folder + ':/usr/bin:/bin', 'INFRATERNAL_RELEASE_ORIGIN': 'http://127.0.0.1:invalid'},
                capture_output=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b'used caller tool', result.stderr)

    def test_only_accepts_an_origin_without_url_extras(self):
        """Paths, credentials, queries, fragments and bad ports fail before a download."""
        for origin in (
            'https://127.0.0.1:1/path', 'https://fixture@127.0.0.1:1',
            'https://127.0.0.1:1/?fixture=yes', 'https://127.0.0.1:1/#fixture',
            'https://127.0.0.1:99999',
        ):
            with self.subTest(origin=origin):
                result = subprocess.run(
                    ['sh', str(ROOT / 'scripts/release/install.sh')],
                    env={'PATH': '/usr/bin:/bin', 'INFRATERNAL_RELEASE_ORIGIN': origin},
                    capture_output=True,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn(b'invalid release origin', result.stderr)

    def test_names_a_non_default_release_origin(self):
        """The operator can see the selected mirror before the first request."""
        with socket.socket() as reserved:
            reserved.bind(('127.0.0.1', 0))
            origin = f'http://127.0.0.1:{reserved.getsockname()[1]}'
            result = subprocess.run(
                ['sh', str(ROOT / 'scripts/release/install.sh')],
                env={'PATH': '/usr/bin:/bin', 'INFRATERNAL_RELEASE_ORIGIN': origin},
                capture_output=True,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'Using release origin: ' + origin.encode(), result.stderr)


class MacHandoffMemoryTests(unittest.TestCase):
    """Check artifact validation without reading a whole executable at once."""

    def test_finds_a_version_split_across_a_read_boundary(self):
        """Chunked version checking works even when two reads hold the stamp."""
        from unittest.mock import patch
        from macos_handoff import validate

        with tempfile.TemporaryDirectory() as temporary:
            source = '1' * 40
            version = 'edge-20261129T155959Z'
            mach_o = bytes.fromhex('cffaedfe0c000001')
            cli = mach_o.ljust(65530, b'\0') + version.encode()
            directory = Path(ReleaseScripts().darwin_handoff(
                Path(temporary), 'mac', version, cli, source=source,
            ))
            read_bytes = Path.read_bytes

            def limited_read(path):
                """Let validation read small metadata files normally."""
                if path.name == 'infraternal-aarch64-darwin':
                    raise AssertionError('validator read the whole executable')
                return read_bytes(path)

            with patch.object(Path, 'read_bytes', limited_read):
                validate(directory, version, source)


class HostPayloadFeatureTests(unittest.TestCase):
    """Check what the removable host payloads of a release are built with."""

    def test_every_host_payload_can_report_its_own_facts(self):
        """A joined machine names itself from its facts (#716); without them it shows as `macos-<id>`."""
        sets = (ROOT / 'scripts/release/feature-sets').read_text().splitlines()
        for name in ('release_host_cargo_args', 'release_macos_host_cargo_args'):
            with self.subTest(payload=name):
                line = next(line for line in sets if line.startswith(name + '=('))
                features = line.split('--features ', 1)[1].split()[0].rstrip(')').split(',')
                self.assertIn('plugin-host-facts', features)


class ServerFeatureTests(unittest.TestCase):
    """Check what the release server is built with."""

    def test_server_is_built_without_the_screen_relay(self):
        """The server ends no screen stream (#893, D422): its release build leaves `desktop` out."""
        sets = (ROOT / 'scripts/release/feature-sets').read_text().splitlines()
        line = next(line for line in sets if line.startswith('release_server_cargo_args=('))
        arguments = line.split('=(', 1)[1].rstrip(')').split()
        self.assertEqual(arguments[:2], ['--package', 'infraternal'])
        features = []
        for index, argument in enumerate(arguments):
            if argument == '--features':
                features += arguments[index + 1].split(',')
            elif argument.startswith('--features='):
                features += argument.split('=', 1)[1].split(',')
        self.assertNotIn('desktop', features)
        self.assertNotIn('--all-features', arguments)


if __name__ == '__main__':
    unittest.main()
