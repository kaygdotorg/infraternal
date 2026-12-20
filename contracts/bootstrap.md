# Contract: lockstep upgrades

Status: draft for #10. Implements DECISIONS 17: the frozen upgrade handshake
for which contracts/wire.md reserves frame types `0xF0–0xFF`.

## Lockstep upgrades (DECISIONS 17)

When an agent connects, its `Hello` carries its version. If the version is not
the server's version, the server starts the **upgrade handshake**. This
handshake is frozen forever, so an agent from any old version can upgrade:

```
server → agent  UpgradeOffer { version, arch, size, sha256, signature }
agent  → server UpgradeAccept | UpgradeDecline { reason }
server → agent  binary bytes (chunked, resumable by offset)
agent:          write to the inactive slot, fsync, check SHA-256 and the signature,
                rename the symlink `next`, ask the service manager to restart
new agent:      must send CheckIn within 30 s
                otherwise the supervisor wrapper flips `current` back and restarts the old slot
agent  → server UpgradeResult { ok | rolled_back, logs_tail }
```

- Signature: release binaries are signed with Ed25519. The public key is
  embedded in the binary. Dev builds use a separate dev key, and agents from
  release builds refuse it.
- Downgrade: only if the server sends `UpgradeOffer` with `downgrade=true`
  and a valid signature (DECISIONS 17).
- Failures (wrong arch, `noexec`, disk full, SELinux denial, crash at start)
  roll back and report an `UpgradeResult` with the reason. An agent that
  fails to upgrade keeps working in a restricted read-only mode. It gets a
  new offer on its next connection.
