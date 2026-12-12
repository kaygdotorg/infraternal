<!-- Runbook for a deliberate roster re-genesis, owner R1 (a), #801 U5. -->
# Starting the signed roster over (re-genesis)

The signed roster (D449) names its admins by their keys. Each person's key comes from a seed
that only their passkeys can unwrap; the recovery words do not open it. If the **only** admin
loses every passkey and recovers the account, nobody can sign roster changes any more. The
deployment then starts a new roster: owner decision R1 (a), re-genesis and re-pair.

Use this runbook only in that case. As long as any admin still has a working passkey, there is
nothing to start over: that admin signs as usual.

## When

- The only admin recovered their account with the recovery words, and
- no device of theirs can sign roster changes (every passkey they had is gone).

## Steps

1. **Stop the server's service** on the server host, for example
   `sudo systemctl stop infraternal-server`. The command refuses while anything answers on the
   server's control socket (`<data>/restart/control.sock`). A socket file that nobody answers
   on does not count.
2. **Run the command as root**, with the server's data folder. Start with the dry run: it
   makes every check below and shows where the keeper folder would go, and changes nothing.

   ```sh
   sudo infraternal server roster regenesis --data /var/lib/infraternal --dry-run
   sudo infraternal server roster regenesis --data /var/lib/infraternal --yes
   ```

   Without `--yes` (or with `--dry-run`) it changes nothing. With `--yes` it changes two things:
   - it moves the keeper folder `<data>/roster-keeper` to
     `<data>/roster-keeper.regenesis-<YYYYMMDD-HHMMSS>` (UTC). It never deletes it, so the old
     roster stays on disk to inspect;
   - in the server database, it drops any genesis that was waiting for a retry and writes a
     one-row marker (`roster_regenesis_requested`).

   Running it again before the next step is harmless: it moves nothing twice.
3. **Start the server** and **sign in as the admin**. The sign-in makes the new roster with no
   extra screen. The server draws a new deployment and keeper, and tells its own host's
   infraternal agent to drop the old roster once (`roster.genesis_reset`). Then the admin's
   browser signs the new genesis.
4. **Bring the other hosts back.** Every other host still trusts the old roster, and a genesis
   never carries a remote host (join link §9), so none is in the new one. On each host, run
   `infraternal up --rejoin` (the join-link re-pair, contract `ju5-contract` §9).

## What it does not do

- It does not touch accounts, passkeys, sessions or host certificates.
- It does not run on its own. A server that loses its keeper folder by accident, with no
  marker, does **not** start over: its next genesis start fails loudly, because the server's
  own host still holds the old roster (K1). Restore the keeper folder from a backup
  instead.
- Retries of the new genesis (a refused sign-in, or a restart before it finishes) reuse the
  same new deployment and keeper. The server's host is reset only once.

## Checks afterwards

- The server log has no `Roster re-genesis waits` line after the admin's sign-in.
- The old keeper folder is still at `<data>/roster-keeper.regenesis-<stamp>`. Delete it only
  after every host has rejoined.
