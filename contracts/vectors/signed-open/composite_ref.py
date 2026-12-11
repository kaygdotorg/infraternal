"""Standard-library reference for the composite ML-DSA-65 + Ed25519 signature (D434), for test vectors only.

What this is for. The signed-open vectors (contracts/signed-open.md) are made here, apart from the Rust
crate `infraternal-sig`, so the Rust tests check the contract and not themselves. hd01 has no Python crypto
packages and must not run cargo, so this module uses only `hashlib`.

What it implements.
- ML-DSA-65 from FIPS 204: key generation from a 32-byte seed, signing with caller-chosen randomness, and
  verification, with the external context `M' = 0 || len(ctx) || ctx || M`.
- Ed25519 from RFC 8032: key generation from a 32-byte seed, deterministic signing, and two verifiers. The
  strict one does what `infraternal-sig` does (canonical key, no small-order key, canonical `S`, cofactorless
  equation). The lax one skips the key checks, as the non-Rust verifiers measured by JSWIFT do, so a vector
  can show that a small-order key forgery passes a lax verifier and must be refused by the strict one.
- The composite of RFC 10073 (draft-ietf-lamps-pq-composite-sigs-19), id-MLDSA65-Ed25519-SHA512, with the
  raw encodings `infraternal-sig` uses: public key = ML-DSA key || Ed25519 key (1,984 bytes), secret = ML-DSA
  seed || Ed25519 seed (64 bytes), signature = ML-DSA signature || Ed25519 signature (3,373 bytes).

Invariants and limits.
- Vectors sign ML-DSA with all-zero randomness (the deterministic variant FIPS 204 allows) so every vector can
  be re-derived byte for byte. The product signs with fresh randomness; a verifier cannot tell the difference.
- This is slow, unhardened, variable-time Python. It never touches a real key and never ships. Verification in
  the product is Rust only (contracts/signed-open.md section 3).
- `self_test()` pins this code to the public known answers in crates/infraternal-sig/tests/vectors.
"""

import hashlib
from pathlib import Path

# ---------------------------------------------------------------- ML-DSA-65 (FIPS 204)

Q = 8380417
N = 256
D = 13
TAU = 49
LAMBDA = 192
GAMMA1 = 1 << 19
GAMMA2 = (Q - 1) // 32
K = 6
L = 5
ETA = 4
BETA = TAU * ETA
OMEGA = 55
MLDSA_PUBLIC_BYTES = 1952
MLDSA_SIGNATURE_BYTES = 3309


def _shake256(data, length):
    """H in FIPS 204: SHAKE256 truncated to `length` bytes."""
    return hashlib.shake_256(data).digest(length)


def _brv8(value):
    """Reverse the 8 bits of `value`, for the NTT root order."""
    return int(f"{value:08b}"[::-1], 2)


# The NTT roots: zeta^brv8(k) for the primitive 512th root of unity 1753 (FIPS 204 Appendix B).
_ZETAS = [pow(1753, _brv8(k), Q) for k in range(N)]
_INV_N = pow(N, Q - 2, Q)


def _ntt(poly):
    """Forward NTT (FIPS 204 Algorithm 41) on a copy of `poly`."""
    w = list(poly)
    m, length = 0, 128
    while length >= 1:
        start = 0
        while start < N:
            m += 1
            zeta = _ZETAS[m]
            for j in range(start, start + length):
                t = zeta * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
            start += 2 * length
        length //= 2
    return w


def _intt(poly):
    """Inverse NTT (FIPS 204 Algorithm 42) on a copy of `poly`, including the 1/256 factor."""
    w = list(poly)
    m, length = N, 1
    while length < N:
        start = 0
        while start < N:
            m -= 1
            zeta = Q - _ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = zeta * (t - w[j + length]) % Q
            start += 2 * length
        length *= 2
    return [x * _INV_N % Q for x in w]


def _pmul(a, b):
    """Pointwise product of two NTT-domain polynomials."""
    return [x * y % Q for x, y in zip(a, b)]


def _padd(a, b):
    """Sum of two polynomials mod q."""
    return [(x + y) % Q for x, y in zip(a, b)]


def _psub(a, b):
    """Difference of two polynomials mod q."""
    return [(x - y) % Q for x, y in zip(a, b)]


def _mat_vec(a_hat, v_hat):
    """A-hat times an NTT-domain vector, returned in the normal domain."""
    out = []
    for row in a_hat:
        acc = [0] * N
        for a, v in zip(row, v_hat):
            acc = _padd(acc, _pmul(a, v))
        out.append(_intt(acc))
    return out


def _centered(value, modulus):
    """`value mod+- modulus`: the representative in (-modulus/2, modulus/2]."""
    r = value % modulus
    return r - modulus if r > modulus // 2 else r


def _inf_norm(vec):
    """Largest absolute centered coefficient of a polynomial vector."""
    return max(abs(_centered(x, Q)) for poly in vec for x in poly)


def _pack(coeffs, bits):
    """Pack integers of `bits` bits each, little-endian bit order (FIPS 204 SimpleBitPack)."""
    acc = 0
    for i, c in enumerate(coeffs):
        acc |= c << (i * bits)
    return acc.to_bytes(len(coeffs) * bits // 8, "little")


def _unpack(data, bits):
    """Inverse of `_pack` for one 256-coefficient polynomial."""
    acc = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(acc >> (i * bits)) & mask for i in range(N)]


def _rej_ntt_poly(seed):
    """RejNTTPoly (FIPS 204 Algorithm 30): a uniform NTT-domain polynomial from SHAKE128."""
    stream = hashlib.shake_128(seed).digest(1344)
    out, pos = [], 0
    while len(out) < N:
        if pos + 3 > len(stream):
            stream = hashlib.shake_128(seed).digest(len(stream) * 2)
        b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        value = b0 | (b1 << 8) | ((b2 & 0x7F) << 16)
        if value < Q:
            out.append(value)
    return out


def _rej_bounded_poly(seed):
    """RejBoundedPoly (FIPS 204 Algorithm 31) for eta = 4: coefficients in [-4, 4]."""
    stream = _shake256(seed, 512)
    out, pos = [], 0
    while len(out) < N:
        if pos >= len(stream):
            stream = _shake256(seed, len(stream) * 2)
        z = stream[pos]
        pos += 1
        for half in (z & 0x0F, z >> 4):
            if half < 9 and len(out) < N:
                out.append((4 - half) % Q)
    return out


def _expand_a(rho):
    """ExpandA (FIPS 204 Algorithm 32): the k x l public matrix in the NTT domain."""
    return [[_rej_ntt_poly(rho + bytes([s, r])) for s in range(L)] for r in range(K)]


def _expand_s(rho_prime):
    """ExpandS (FIPS 204 Algorithm 33): the secret vectors s1 (length l) and s2 (length k)."""
    s1 = [_rej_bounded_poly(rho_prime + r.to_bytes(2, "little")) for r in range(L)]
    s2 = [_rej_bounded_poly(rho_prime + (r + L).to_bytes(2, "little")) for r in range(K)]
    return s1, s2


def _expand_mask(rho_pp, kappa):
    """ExpandMask (FIPS 204 Algorithm 34): the masking vector y with coefficients in (-gamma1, gamma1]."""
    y = []
    for r in range(L):
        packed = _unpack(_shake256(rho_pp + (kappa + r).to_bytes(2, "little"), 640), 20)
        y.append([(GAMMA1 - v) % Q for v in packed])
    return y


def _sample_in_ball(seed):
    """SampleInBall (FIPS 204 Algorithm 29): tau coefficients of +-1, the rest 0."""
    stream = _shake256(seed, 1024)
    signs = int.from_bytes(stream[:8], "little")
    pos = 8
    c = [0] * N
    for i in range(N - TAU, N):
        while True:
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = Q - 1 if (signs >> (i + TAU - N)) & 1 else 1
    return c


def _power2round(r):
    """Power2Round (FIPS 204 Algorithm 35): split r into (r1, r0) with r = r1 * 2^d + r0."""
    r = r % Q
    r0 = _centered(r, 1 << D)
    return (r - r0) >> D, r0


def _decompose(r):
    """Decompose (FIPS 204 Algorithm 36) with alpha = 2 * gamma2."""
    r = r % Q
    r0 = _centered(r, 2 * GAMMA2)
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * GAMMA2), r0


def _use_hint(h, r):
    """UseHint (FIPS 204 Algorithm 40)."""
    m = (Q - 1) // (2 * GAMMA2)
    r1, r0 = _decompose(r)
    if h and r0 > 0:
        return (r1 + 1) % m
    if h:
        return (r1 - 1) % m
    return r1


def _w1_encode(w1):
    """w1Encode (FIPS 204 Algorithm 28): 4 bits per coefficient."""
    return b"".join(_pack(poly, 4) for poly in w1)


def _hint_pack(h):
    """HintBitPack (FIPS 204 Algorithm 20)."""
    out = bytearray(OMEGA + K)
    index = 0
    for i, poly in enumerate(h):
        for j, bit in enumerate(poly):
            if bit:
                out[index] = j
                index += 1
        out[OMEGA + i] = index
    return bytes(out)


def _hint_unpack(data):
    """HintBitUnpack (FIPS 204 Algorithm 21). Returns None for a malformed hint."""
    h = [[0] * N for _ in range(K)]
    index = 0
    for i in range(K):
        end = data[OMEGA + i]
        if end < index or end > OMEGA:
            return None
        first = index
        while index < end:
            if index > first and data[index - 1] >= data[index]:
                return None
            h[i][data[index]] = 1
            index += 1
    if any(data[i] for i in range(index, OMEGA)):
        return None
    return h


def mldsa_keygen(seed):
    """ML-DSA-65 KeyGen_internal from a 32-byte seed. Returns (public key bytes, private state)."""
    expanded = _shake256(seed + bytes([K, L]), 128)
    rho, rho_prime, key = expanded[:32], expanded[32:96], expanded[96:]
    a_hat = _expand_a(rho)
    s1, s2 = _expand_s(rho_prime)
    t = [_padd(p, e) for p, e in zip(_mat_vec(a_hat, [_ntt(p) for p in s1]), s2)]
    t1, t0 = [], []
    for poly in t:
        pairs = [_power2round(x) for x in poly]
        t1.append([p[0] for p in pairs])
        t0.append([p[1] % Q for p in pairs])
    public = rho + b"".join(_pack(poly, 10) for poly in t1)
    tr = _shake256(public, 64)
    private = {"rho": rho, "key": key, "tr": tr, "s1": s1, "s2": s2, "t0": t0}
    return public, private


def mldsa_sign(private, message, context, rnd=bytes(32)):
    """ML-DSA-65 Sign with an external context (FIPS 204 Algorithms 2 and 7)."""
    m_prime = bytes([0, len(context)]) + context + message
    a_hat = _expand_a(private["rho"])
    s1_hat = [_ntt(p) for p in private["s1"]]
    s2_hat = [_ntt(p) for p in private["s2"]]
    t0_hat = [_ntt(p) for p in private["t0"]]
    mu = _shake256(private["tr"] + m_prime, 64)
    rho_pp = _shake256(private["key"] + rnd + mu, 64)
    kappa = 0
    while True:
        y = _expand_mask(rho_pp, kappa)
        kappa += L
        w = _mat_vec(a_hat, [_ntt(p) for p in y])
        w1 = [[_decompose(x)[0] for x in poly] for poly in w]
        c_tilde = _shake256(mu + _w1_encode(w1), LAMBDA // 4)
        c_hat = _ntt(_sample_in_ball(c_tilde))
        cs1 = [_intt(_pmul(c_hat, s)) for s in s1_hat]
        cs2 = [_intt(_pmul(c_hat, s)) for s in s2_hat]
        z = [_padd(a, b) for a, b in zip(y, cs1)]
        r = [_psub(a, b) for a, b in zip(w, cs2)]
        r0_norm = max(abs(_decompose(x)[1]) for poly in r for x in poly)
        if _inf_norm(z) >= GAMMA1 - BETA or r0_norm >= GAMMA2 - BETA:
            continue
        ct0 = [_intt(_pmul(c_hat, t)) for t in t0_hat]
        hint = []
        for ct, rr in zip(ct0, r):
            row = []
            for a, b in zip(ct, rr):
                # MakeHint(-ct0, w - cs2 + ct0): does adding -ct0 change the high bits?
                row.append(int(_decompose((b + a) % Q)[0] != _decompose(b)[0]))
            hint.append(row)
        if _inf_norm(ct0) >= GAMMA2 or sum(map(sum, hint)) > OMEGA:
            continue
        packed_z = b"".join(_pack([(GAMMA1 - _centered(x, Q)) for x in poly], 20) for poly in z)
        return c_tilde + packed_z + _hint_pack(hint)


def mldsa_verify(public, message, context, signature):
    """ML-DSA-65 Verify with an external context (FIPS 204 Algorithms 3 and 8)."""
    if len(public) != MLDSA_PUBLIC_BYTES or len(signature) != MLDSA_SIGNATURE_BYTES or len(context) > 255:
        return False
    rho = public[:32]
    t1 = [_unpack(public[32 + 320 * i: 32 + 320 * (i + 1)], 10) for i in range(K)]
    c_tilde = signature[:48]
    z = [[(GAMMA1 - v) % Q for v in _unpack(signature[48 + 640 * i: 48 + 640 * (i + 1)], 20)] for i in range(L)]
    hint = _hint_unpack(signature[48 + 640 * L:])
    if hint is None or _inf_norm(z) >= GAMMA1 - BETA:
        return False
    m_prime = bytes([0, len(context)]) + context + message
    mu = _shake256(_shake256(public, 64) + m_prime, 64)
    a_hat = _expand_a(rho)
    c_hat = _ntt(_sample_in_ball(c_tilde))
    az = _mat_vec(a_hat, [_ntt(p) for p in z])
    ct1 = [_intt(_pmul(c_hat, _ntt([(x << D) % Q for x in poly]))) for poly in t1]
    w_approx = [_psub(a, b) for a, b in zip(az, ct1)]
    w1 = [[_use_hint(h, x) for h, x in zip(hp, wp)] for hp, wp in zip(hint, w_approx)]
    return _shake256(mu + _w1_encode(w1), 48) == c_tilde


# ---------------------------------------------------------------- Ed25519 (RFC 8032)

P = 2**255 - 19
ED_L = 2**252 + 27742317777372353535851937790883648493
ED_D = -121665 * pow(121666, P - 2, P) % P
_SQRT_M1 = pow(2, (P - 1) // 4, P)


def _ed_add(a, b):
    """Add two points in extended coordinates (RFC 8032 section 5.1.4)."""
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    aa = (y1 - x1) * (y2 - x2) % P
    bb = (y1 + x1) * (y2 + x2) % P
    cc = t1 * 2 * ED_D * t2 % P
    dd = z1 * 2 * z2 % P
    e, f, g, h = bb - aa, dd - cc, dd + cc, bb + aa
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _ed_mul(scalar, point):
    """Scalar multiplication by double and add."""
    result = (0, 1, 1, 0)
    while scalar:
        if scalar & 1:
            result = _ed_add(result, point)
        point = _ed_add(point, point)
        scalar >>= 1
    return result


def _ed_equal(a, b):
    """Projective point equality."""
    return (a[0] * b[2] - b[0] * a[2]) % P == 0 and (a[1] * b[2] - b[1] * a[2]) % P == 0


def _ed_recover_x(y, sign):
    """Recover x from y and its sign bit, or None when no point has that y."""
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(ED_D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * _SQRT_M1 % P
    if (x * x - x2) % P:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


_G_Y = 4 * pow(5, P - 2, P) % P
_G = (_ed_recover_x(_G_Y, 0), _G_Y, 1, _ed_recover_x(_G_Y, 0) * _G_Y % P)


def ed_encode(point):
    """Compress a point to 32 bytes."""
    zinv = pow(point[2], P - 2, P)
    x, y = point[0] * zinv % P, point[1] * zinv % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def ed_decode(data, canonical=True):
    """Decompress 32 bytes to a point. With `canonical`, refuse y >= p; otherwise reduce y mod p, as lax decoders do."""
    value = int.from_bytes(data, "little")
    sign, y = value >> 255, value & ((1 << 255) - 1)
    if y >= P:
        if canonical:
            return None
        y -= P
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def ed_is_small_order(point):
    """True when 8 * point is the identity: the weak keys `infraternal-sig` refuses."""
    return _ed_equal(_ed_mul(8, point), (0, 1, 1, 0))


def ed_point_of_order(order):
    """A deterministic point whose order is exactly `order` (1, 2, 4 or 8): the cofactor part of a hashed point."""
    counter = 0
    while True:
        y = int.from_bytes(hashlib.sha256(b"signed-open vectors torsion" + bytes([counter])).digest(), "little") % P
        counter += 1
        x = _ed_recover_x(y, 0)
        if x is None:
            continue
        torsion = _ed_mul(ED_L, (x, y, 1, x * y % P))
        point = _ed_mul(8 // order, torsion)
        if ed_is_small_order(point) and all(
            not _ed_equal(_ed_mul(k, point), (0, 1, 1, 0)) for k in range(1, order)
        ) and _ed_equal(_ed_mul(order, point), (0, 1, 1, 0)):
            return point


def ed_keygen(seed):
    """Ed25519 key generation from a 32-byte seed. Returns (public key bytes, (scalar, prefix))."""
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return ed_encode(_ed_mul(scalar, _G)), (scalar, digest[32:])


def ed_sign(private, public, message):
    """Deterministic Ed25519 signing (RFC 8032 section 5.1.6)."""
    scalar, prefix = private
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % ED_L
    big_r = ed_encode(_ed_mul(r, _G))
    k = int.from_bytes(hashlib.sha512(big_r + public + message).digest(), "little") % ED_L
    return big_r + ((r + k * scalar) % ED_L).to_bytes(32, "little")


def ed_public_key_acceptable(public):
    """The key import rule of `infraternal-sig` `PublicKey::from_bytes`: canonical encoding, on the curve, not small order."""
    point = ed_decode(public, canonical=True)
    return point is not None and ed_encode(point) == public and not ed_is_small_order(point)


def ed_verify_strict(public, message, signature):
    """Verify as `infraternal-sig` does: acceptable key, canonical S, R not small order, cofactorless equation."""
    if len(signature) != 64 or not ed_public_key_acceptable(public):
        return False
    big_r = ed_decode(signature[:32], canonical=True)
    s = int.from_bytes(signature[32:], "little")
    if big_r is None or ed_is_small_order(big_r) or s >= ED_L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % ED_L
    return _ed_equal(_ed_mul(s, _G), _ed_add(big_r, _ed_mul(k, ed_decode(public))))


def ed_verify_lax(public, message, signature):
    """A verifier that skips the key checks, as the non-Rust ones measured by JSWIFT do. Never a product rule."""
    if len(signature) != 64:
        return False
    a = ed_decode(public, canonical=False)
    big_r = ed_decode(signature[:32], canonical=False)
    s = int.from_bytes(signature[32:], "little")
    if a is None or big_r is None or s >= ED_L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % ED_L
    return _ed_equal(_ed_mul(s, _G), _ed_add(big_r, _ed_mul(k, a)))


# ---------------------------------------------------------------- Composite (RFC 10073)

PREFIX = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"
PUBLIC_KEY_BYTES = MLDSA_PUBLIC_BYTES + 32
SIGNATURE_BYTES = MLDSA_SIGNATURE_BYTES + 64


def representative(context, message):
    """The composite message representative: Prefix || Label || len(ctx) || ctx || SHA-512(message)."""
    if not 1 <= len(context) <= 255:
        raise ValueError("composite context must be 1 to 255 bytes")
    return PREFIX + LABEL + bytes([len(context)]) + context + hashlib.sha512(message).digest()


class CompositeKey:
    """A composite signing key restored from 64 seed bytes (ML-DSA seed || Ed25519 seed), as `from_seed_bytes`."""

    def __init__(self, seeds):
        """Expand both seeds once; `public` is the 1,984-byte raw composite public key."""
        if len(seeds) != 64:
            raise ValueError("composite seeds are 64 bytes")
        self.mldsa_public, self._mldsa = mldsa_keygen(seeds[:32])
        self.ed_public, self._ed = ed_keygen(seeds[32:])
        self.public = self.mldsa_public + self.ed_public

    def sign(self, context, message):
        """Sign both halves over the representative; ML-DSA uses zero randomness so vectors are reproducible."""
        rep = representative(context, message)
        return mldsa_sign(self._mldsa, rep, LABEL) + ed_sign(self._ed, self.ed_public, rep)

    def mldsa_sign_only(self, context, message):
        """The ML-DSA half alone, for building forged composites around a weak Ed25519 key."""
        return mldsa_sign(self._mldsa, representative(context, message), LABEL)


def composite_verify(public, context, message, signature, lax_ed25519=False):
    """Check both halves. `lax_ed25519` swaps in the lax Ed25519 verifier, to show what a weak verifier accepts."""
    if len(public) != PUBLIC_KEY_BYTES or len(signature) != SIGNATURE_BYTES:
        return False
    rep = representative(context, message)
    ed_ok = (ed_verify_lax if lax_ed25519 else ed_verify_strict)(public[-32:], rep, signature[-64:])
    return ed_ok and mldsa_verify(public[:-32], rep, LABEL, signature[:-64])


def self_test(repo_root):
    """Pin this module to the public known answers the Rust crate tests against. Raises AssertionError on drift."""
    vectors = Path(repo_root) / "crates/infraternal-sig/tests/vectors"
    seed = (vectors / "lamps-seed.bin").read_bytes()
    key = CompositeKey(seed)
    assert key.public == (vectors / "lamps-key.bin").read_bytes(), "LAMPS composite public key"
    message = b"The quick brown fox jumps over the lazy dog."
    context = b"The lethargic, colorless dog sat beneath the energetic, stationary fox."
    known = (vectors / "lamps-sig.bin").read_bytes()
    assert composite_verify(key.public, context, message, known), "LAMPS composite signature"
    assert not composite_verify(key.public, context + b"!", message, known), "LAMPS signature under another context"
    # Ed25519 is deterministic, so our signing path must reproduce the LAMPS Ed25519 half exactly.
    assert key.sign(context, message)[-64:] == known[-64:], "LAMPS Ed25519 half"
    acvp_public, _ = mldsa_keygen((vectors / "acvp-seed.bin").read_bytes())
    assert acvp_public == (vectors / "acvp-key.bin").read_bytes(), "ACVP ML-DSA-65 key generation"
    own = key.sign(b"infraternal/signature-test/v1", message)
    assert composite_verify(key.public, b"infraternal/signature-test/v1", message, own), "own signature"
    # RFC 8032 section 7.1 test 1: the empty message under the all-0x9d seed.
    rfc_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    rfc_public, rfc_private = ed_keygen(rfc_seed)
    assert rfc_public.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "RFC 8032 key"
    assert ed_sign(rfc_private, rfc_public, b"").hex().startswith("e5564300c360ac72"), "RFC 8032 signature"
