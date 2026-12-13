<!-- Records the origin and local scope of the decided SSH engine source. -->
# Pinned SSH engine

Published russh 0.65.4, upstream commit 4977b1afba8802137ac93f3e2c8bf916c35f437c,
registry checksum 569d8c45e20c123af2fc5ecb4803fde0a98572449ba4c24ed97741d7b02fedf7.
The original licence and notices are retained. The mesh uses the D289 engine
with ring and its existing algorithm policy.

| Local patch | Status after the upstream update |
| --- | --- |
| PKCS#5 without RSA (#912) | Keep decryption and padding errors before reporting the unsupported key type. |
| Manual receive credit and strict window accounting (#221) | Retained. Upstream channel state checks do not provide acknowledged credit updates independent of blocked output. |
| Owned server connection future | Retained. Host-key verification does not replace cancellation by the connection owner. |
| Deferred request reply ownership and ordering | Retained. The upstream channel checks and the local reply queue have separate roles. |
| Pipelined certificate startup | Retained. Upstream host-key verification remains in place. The signed request enters upstream's outstanding request count, while service acceptance remains tracked separately. |
| Narrowed legacy transport, ciphers and groups (#413) | Retained. The HMAC factories use upstream's verification implementation and keep the local feature gates. |
| Checked strict key-exchange sequence accounting (#538) | Retained for group exchange and optimistic startup. The upstream host-key verification changes do not replace the sequence accounting. |
| Reuse negotiated receive dimensions (#538) | Reapplied. MAC verification does not change the packet reader's length accounting. |
| Ciphertext read-ahead (#538) | Reapplied. The buffer carries ciphertext across reads and lets the packet reader choose the key. |
| Buffered receive regressions (#538) | Reapplied. These exercise the receive boundaries across transport reads and rekey. |
| Packet-reader fuzz interface (#538, #561) | Retained. The workspace fuzz target drives the shipping parser through a feature that remains disabled in release builds. |

Regression tests for connection ownership and receive credit live in
`crates/plugins/ssh/tests/mesh_flow.rs`. The upstream wasm32 clock still uses
chrono through russh-util 0.52.0 (#532).
