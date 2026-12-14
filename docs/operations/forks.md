<!-- Lists every forked or vendored dependency and how the weekly upstream check covers it (#971). -->
# Forked and vendored dependencies

The owner wants every fork synced with upstream often, so our patches keep
working with the latest code (GotaTun 2026-11-15 #260, libcrux 2026-12-13
#762, all forks 2026-12-13 #971). `scripts/fork-upstream-sync` is the one
command the orchestrator schedules each week:

```sh
scripts/fork-upstream-sync check           # control host: git + HTTPS only, ~20 s cold, ~10 s warm
scripts/fork-upstream-sync sync            # build host: per-fork rebase + tests, never moves a pin
scripts/fork-upstream-sync check --only rustls
```

It prints one `FORK <name> <status> exit=<code>` line per fork and exits
with the highest code: in `check`, 0 current, 1 behind, 2 setup or network
error; in `sync`, each per-fork script's own code (3 conflict, 4 tests
failed). Bumping a pin is always a separate lane through TRAIN.

## Inventory (measured 2026-12-13)

| name | upstream (release line) | our patches | behind | per-fork script |
|---|---|---|---|---|
| gotatun | mullvad/gotatun `main` | 161 | 21 | `gotatun-upstream-sync` ([guide](gotatun-fork.md)) |
| libcrux | celabshq/libcrux `main` | 4 | 52 | `libcrux-upstream-sync` (branch `jzeroize-libcrux-sync`, not on dev yet) |
| keepass | sseemayer/keepass-rs `master` | 16 | 10 | none |
| http | hyperium/http `master` | 1 | 1 | none |
| hyper | hyperium/hyper `master` | 3 | 9 | none |
| rustls | rustls/rustls `rel-0.23` (we ship 0.23.x) | 2 | 29 | none |
| russh | vendored 0.65.4 (registry 0.66.1) | 10 ([list](../../vendor/russh/INFRATERNAL.md)) | 1 minor | none |
| russh-sftp | vendored 3.0.1 (registry 4.0.0) | 2 ([list](../../vendor/russh-sftp/INFRATERNAL.md)) | 1 major | none |

Forks without a per-fork script are reported by `check` only. The small git
series (http, hyper, rustls, keepass) can reuse the libcrux script's shape
when they need regular rebases. The vendored crates have no git history here,
so updating them means re-applying the listed patches to a new release.

When `sync` runs for gotatun, set `GOTATUN_FORK` to its long-lived checkout so
its `rerere` cache survives between runs.
