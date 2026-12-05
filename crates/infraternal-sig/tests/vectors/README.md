# Composite signature test vectors

The three `lamps-*.bin` files contain the public test seed pair, verification
key and signature with context from RFC 10073, Appendix C. They are base64
decodings of `sk`, `pk` and `sWithContext` from the
[`id-MLDSA65-Ed25519-SHA512` vector](https://github.com/lamps-wg/draft-composite-sigs/blob/f0627ab/src/testvectors.json).

The `acvp-*.bin` files contain the seed and public key from the
[libcrux 0.0.12 ACVP key generation fixtures](https://github.com/celabshq/libcrux/tree/24330863b3d1d4179e4bcea8cef6bf6fa313057e/crates/testing/kats/acvp/mldsa-1_1_0_43/keygen).
They are hex decodings of `seed` in `prompt.json` and `pk` in
`expectedResults.json`, group 2, case 26.
