"""Write the seed corpus of `secrets_qr_parse` from the QR unlock vectors (#609).

Run from anywhere: `python3 fuzz/seed_secrets_qr.py`. The seeds go to
`fuzz/corpus/secrets_qr_parse/` and are built only from
`contracts/vectors/secrets/qr-unlock-v1.json`, whose values are synthetic. The
four relayed messages (`QrStart`, `QrRequest`, `QrApproval`, `QrAnswer`) each
get one valid seed and the edge cases the parsers must reject: an unknown
field, a lifetime one second over the 60 s limit, a field of the wrong length
and a positional array (which the decoder accepts). `crates/plugins/secrets/tests/qr_fuzz_seeds.rs`
replays every seed on the stable toolchain, so a stale seed fails `cargo test`.
The scanned code seed (`code`) is written by this script too, from the same vector.
"""
import json
from pathlib import Path

root = Path(__file__).resolve().parent
vectors = json.loads((root.parent / 'contracts/vectors/secrets/qr-unlock-v1.json').read_text())
out = root / 'corpus' / 'secrets_qr_parse'
out.mkdir(parents=True, exist_ok=True)

created_at = vectors['expires_at'] - 60
start = {
    'purpose': vectors['purpose'],
    'request_id': vectors['request_id'],
    'device_name': 'Firefox on Linux',
    'public_key': vectors['new_device_public_key'],
}
request = {
    **start,
    'account_id': vectors['account_id'],
    'device_id': vectors['device_id'],
    'source_address': '198.51.100.7',
    'created_at': created_at,
    'expires_at': vectors['expires_at'],
}
approval = {
    'request_id': vectors['request_id'],
    'public_key': vectors['approver_public_key'],
    'nonce': vectors['nonce'],
    'ciphertext': vectors['ciphertext'],
}
answer = {
    'request_id': vectors['request_id'],
    'approver_device_id': vectors['approver_device_id'],
    'public_key': vectors['approver_public_key'],
    'nonce': vectors['nonce'],
    'ciphertext': vectors['ciphertext'],
    'expires_at': vectors['expires_at'],
}

seeds = {
    'code': vectors['qr_text'],
    'start': start,
    'request': request,
    'approval': approval,
    'answer': answer,
    # Edge cases: each is refused by the typed decoder or by validate(), except the
    # 60 s lifetime and the positional answer, which decode (see the replay test).
    'start-unknown-field': {**start, 'extra': 1},
    'start-short-key': {**start, 'public_key': start['public_key'][:-2]},
    'request-lifetime-61': {**request, 'expires_at': created_at + 61},
    'request-lifetime-60': {**request, 'expires_at': created_at + 60},
    'approval-short-nonce': {**approval, 'nonce': approval['nonce'][:-2]},
    'approval-long-ciphertext': {**approval, 'ciphertext': approval['ciphertext'] + 'AA'},
    'answer-negative-expiry': {**answer, 'expires_at': -1},
    'answer-positional': list(answer.values()),
}
for name, value in seeds.items():
    text = value if isinstance(value, str) else json.dumps(value, separators=(',', ':'))
    (out / name).write_text(text)
