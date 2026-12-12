# U5 contract: role tags, host statements and signed receipts

Status: **frozen 2026-12-10** for the U5 fan-out (#801). Design and reasons:
[docs/design/u5-role-tags.md](../docs/design/u5-role-tags.md). Decisions:
D434 (hybrid signatures only), D449 (roster), D491 (untrusted server), D496
(hosts name their owner).

Changing a byte below is a contract change: update the Rust code
(`crates/infraternal-roster/src/{roles,host_statement}.rs`), the TS mirror
(`packages/protocol/src/u5-roles.ts`), the independent generator
(`contracts/vectors/u5/generate.py`) and this file together, and post it on
#801.

All integers are big-endian. Optionals are a presence byte (`0`/`1`) and the
value. Tag lists are a `u16` count and strictly ascending 16-byte IDs (at
most 64). Every signature is the D434 composite ML-DSA-65 + Ed25519 from
`infraternal-sig`: public key 1,984 bytes, signature 3,373 bytes.

## 1. Roster format

The roster is `IFR2` (jroster-own, D496): every host record carries a
mandatory `owner: AccountId`, and people have roster keys. U5 adds no new
record field. Roles live in the existing signed `tags` list.

## 2. Role tags

```text
role tag = SHA-512("infraternal role tag v1" || 0x00 || name)[0..16]
```

| Role | Tag |
| --- | --- |
| `backup` | `fd7670d6e0267a2b97572efba0cc76ee` |
| `credential-proxy` | `e5740e4a12d1a060149ad57f3cefae3a` |
| `logs` | `c5c27930bc16fead3088f328bee87da2` |
| `publish` | `c731c3a8ba52ce86c5b57e6c1072d804` |
| `relay` | `359be377b1052d547262a7da56d1c95c` |
| `secrets` | `045eef3748cffc4298de7c42ba000af7` |
| `ui` | `5153496f1c1ef529fef833a2d5a28b75` |

The list is closed. Any other tag is a plain label: it grants nothing and
triggers no check (D491 Q4). Delegations (keeper, permit publisher) are
never tags.

A role is **in force** on a host only while both of these hold:

1. its tag is in the host's record at the roster generation the reader
   verified; and
2. the newest role status the host signed for that tag, at that generation
   or a later one, says `applied`.

Secrets membership (JSEC-SYNC) is exactly the set of hosts where `secrets`
is in force.

## 3. Operations

| Wire tag | Name | Payload | Approver |
| --- | --- | --- | --- |
| 14 | ReplaceMachineKey (recovery, jroster-own) | unchanged | an admin, or the owner's person key |
| 15 | SetHostTags | below | an admin (passkey-gated). The owner's person key only when the role tags stay exactly as they were (owner Q2, 2026-12-10: only admins assign roles; people tag their own hosts with plain tags) |
| 16 | RotateHostKey | below | the host itself (approver role byte `3`), with its **old** identity key |

**SetHostTags (15)**

```text
installation_id [16] | tags (u16 count, ascending [16] each) | option(capability_report [32])
```

The whole tag set is replaced. `capability_report` is the SHA-256 of the
signed capability report (§4) the approver looked at. It must be present
when the change adds a role tag the host did not have. The keeper refuses a
role tag whose report line has a refusal. The host checks again before it
applies (§4, role status).

**RotateHostKey (16)**

```text
installation_id [16] | identity_key [1984] | option(wireguard_key [32]) | accepted_at u64
```

- Approver: `Approver::Host(installation_id)`, encoded as role byte `3` and
  then the 16-byte ID. It signs the change digest under
  `infraternal/roster/change/host/v1` with the key the roster holds now.
- Possession: the new key signs `Digest::of("infraternal roster host rotation v1", [deployment, payload])`
  under `infraternal/roster/possession/host-rotation/v1`.
- Limits: the keeper refuses a rotation whose `accepted_at` is more than
  300 s from its own clock, and refuses more than one per host in any
  86,400 s. Recovery (14) is not limited by these.
- Effects: the old identity key and old WireGuard key are retired for good.
  Owner, kind, mode, mesh addresses and tags are kept.

## 4. Host statements

A host signs these with its roster identity key (the durable key from U5
slice 1, pinned in its record). The signed form is the statement bytes and
then the 3,373-byte signature over exactly those bytes.

Shared head (124 bytes):

```text
marker [4] | deployment_id [32] | installation_id [16] | roster_generation [64] | issued_at u64
```

`roster_generation` is the generation ID the host had verified when it
signed. A reader checks the signature with the key the host's record holds
at that generation. If the reader's roster is older than that generation,
it fetches the newer roster first; it never trusts a key the statement
names for itself.

| Kind | Marker | Context | Body |
| --- | --- | --- | --- |
| Capability report | `IHC1` | `infraternal/host/capability/v1` | `u16` count (at most 32), then ascending `role_tag [16] \| reason u16` |
| Role status | `IHS1` | `infraternal/host/role-status/v1` | `role_tag [16] \| state u8 \| reason u16` |
| Save receipt | `ISR1` | `infraternal/secrets/save-receipt/v1` | see §5 |

Role states:

- `1`, applied: the reason is `0`.
- `2`, refused: the reason is not `0`.
- `3`, released: the tag left the roster and the host let the role go. The
  reason is `0`.

Every other combination is refused.

### Reason codes

`0` means no reason. The host never sends text; the device shows the words
after "<host> can't hold <role>:".

| Code | Name | Words |
| --- | --- | --- |
| 1 | unknown-role | its infraternal agent is too old to know this role. Update it, then try again. |
| 2 | not-built-in | its infraternal agent was built without this role. |
| 3 | platform-unsupported | this role doesn't run on its operating system. |
| 4 | user-install | it was set up for one user. This role needs the system-wide setup. |
| 5 | not-in-mesh | it isn't in the mesh yet. |
| 6 | no-durable-identity | it has no lasting host key yet. Update its infraternal agent. |
| 7 | roster-not-verified | it hasn't checked the signed host list yet. Wait a moment, then try again. |
| 8 | low-disk | it's low on disk space. |
| 9 | local-policy | its own settings don't allow this role. |

An unknown code is a decode error. There is no compatibility window.

## 5. Save receipt (Secrets, #830)

```text
head (marker ISR1) | vault [16] | expected_generation u64 | generation u64
                   | write_digest [32] | write_key [32] | ciphertext_sha256 [32]
```

- `vault`: the 16 raw bytes of `vault_<32 lowercase hex>`.
- `expected_generation`: the generation the write replaced (`0` for the
  vault's first write). `generation` must be greater; otherwise the receipt
  is refused at decode.
- `write_digest`: SHA-256 of the **exact bytes the vault's write proof
  signs** (JSEC-PQFIX, layout (b): the message the composite proof on
  chunk 0 signs, which carries the chunk hash chain head).
- `write_key`: the write key's short form, defined in §6.
- `ciphertext_sha256`: SHA-256 of the stored ciphertext, the same value the
  write message carries.

A receipt names exactly one write. Two writes differ in at least one of
`expected_generation`, `generation` or `write_digest`, so they never share a
receipt. A receipt for one vault never counts for another, and a receipt
for one host never counts for another. A device counts a save as stored on
a host only after it verifies that host's receipt against the host's key
from the roster, with `secrets` in force on that host (§2).

## 6. Key short form

```text
key short form = SHA-256(raw 1,984-byte composite public key)
```

There is no label and no length prefix. Secrets `owner_list` (layout (b))
and save receipts both use this form for write keys, and the same form
names any composite key elsewhere.

## 7. Label registry

Each signature context or digest domain is used for one purpose only. The
test `roles::tests::every_label_is_unique` checks that they are all
distinct.

| Label | Kind | Use |
| --- | --- | --- |
| `infraternal role tag v1` | hash prefix | role tag IDs |
| `infraternal/roster/change/host/v1` | context | a host approving its own rotation |
| `infraternal/roster/possession/host-rotation/v1` | context | a rotation's new key proving itself |
| `infraternal roster host rotation v1` | digest domain | the rotation possession statement |
| `infraternal/host/capability/v1` | context | capability report |
| `infraternal/host/role-status/v1` | context | role status |
| `infraternal/secrets/save-receipt/v1` | context | save receipt |
| `infraternal/roster/signer-wrap/v2` | KDF info and AEAD data | a person's roster signer seed wrapped under one passkey's PRF output for the signer's own input (Q5 (c), #801 lane h; added 2026-12-10, coordinator approved; v2 2026-12-12, #926 P2-1: v1 was sealed under the sign-in input and is retired, no wrap of it is kept) |
| `infraternal/roster/signer-prf/v1` | hash prefix | the roster signer's PRF input, `SHA-256(label \| 0x00 \| salt [32] \| account [16] \| credential ID)`; only a ceremony asks for it (#926 P2-1, orch salt separation, 2026-12-12) |
| `infraternal/secrets/write/v2`, `infraternal/secrets/delete/v2` | context | **reserved for JSEC-PQFIX** composite write and delete proofs (v1 is the Ed25519 form it replaces) |

## 8. Vectors

The vectors are in `contracts/vectors/u5/vectors.txt`, one `name hex` pair
per line. They are written by `generate.py`, an independent implementation
of this text. Signatures are randomized, so they are not vectors: the Rust
tests sign and verify each kind, and check that a signature is refused when
it was made under another kind's context or by another host's key.
