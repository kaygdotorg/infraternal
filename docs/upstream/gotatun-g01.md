<!-- G01 status note for the owner: the ring-only build fix is already upstream (#260, J1860). -->
# G01: ring-only build without `aws-lc-rs`

**Status (2026-12-05, J1860): already upstream. No action and no branch.**

- Our fork commit (`bba3dcf` in the J1141 list) set the workspace dependency
  `gotatun-crypto = { path = "gotatun-crypto", default-features = false }`, so a dependent that asks
  for `device,ring` does not also build `aws-lc-rs`.
- Upstream `main` took the same one-line change as `d16adae` ("Depend on `gotatun-crypto` without
  its default features", Omer Sadika, 2026-12-01). It is already in upstream `24f2ac3`, the base of
  the previous pin `cfb799f3`.
- J1739's sync onto `24f2ac3` dropped our commit, because it had nothing left to change. Neither
  `cfb799f3` nor the new pin `2b1325f` carries a G01 commit.
- Check on the synced fork (`2b1325f`): the fork test step "no aws-lc-rs in the device,ring build"
  passed (`cargo tree` for `--no-default-features --features device,ring` lists no `aws-lc-rs`).
  The log is attached to #260.

Nothing needs to be submitted. §3.0 and §5 of [gotatun.md](gotatun.md) list G01 as done.
