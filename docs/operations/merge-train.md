# The merge train (D481, #790)

Branches reach `dev` through the merge train. A job gates its own branch
once. It does not merge `dev` back in and gate again when `dev` moves. The
train merges ready branches onto `dev` in batches and runs the full gate once
per batch. A red batch is bisected to find the branch that broke it.

Everything is in two files:

| Piece | File |
| --- | --- |
| The train's logic (collect, batch, gate, land, bisect, report) | `scripts/merge-train` (Python, standard library only) |
| When and where it runs | `.forgejo/workflows/train.yml` |
| Tests (throwaway git repositories, no forge, no network) | `scripts/test-merge-train.py`, run by `scripts/verify` |

## For a job: getting a branch onto `dev`

1. Push the branch. The `Gate` workflow runs the `scripts` lane on its head;
   a full gate for the branch is still run locally before it is marked ready
   (docs/operations/ci.md, #1046).
2. When the local full gate is green, mark the branch ready with its merge
   message. If the branch changes `.forgejo/workflows/train.yml`, wait for
   the orchestrator's review first (see "Trust boundary" below).
   The message must name the issue (`#N`), because the train reports there:

   ```sh
   scripts/merge-train ready j1234-thing --message-file msg.txt
   ```

   This pushes an annotated tag `ready/j1234-thing` on origin's current head
   of the branch (`--sha` picks another commit). The tag's message is the
   merge message. Marking again moves the mark to the new head.
3. The train comments on the issue when the branch lands (with its
   `green/<n>`) or when it is dropped (with the reason and the run link).
   A dropped branch is fixed on the branch, gated again and marked again.

Other commands: `scripts/merge-train status` lists the ready queue and the
last green tags. `scripts/merge-train unready <name>` takes a branch out.

## What one train does

The push of a `ready/*` tag starts the `Merge train` workflow on the `x86-gate`
runner. One train runs at a time (concurrency group `merge-train`). A second
push queues behind the running one.

1. **Collect.** Read every `ready/*` tag, oldest first. For each one, ask
   Forgejo for the branch push's scripts-lane status on that exact commit
   (context `Gate / verify scripts (push)`, matched exactly;
   `MERGE_TRAIN_GATE_CONTEXT` in the workflow's environment replaces it if the
   workflow or job is renamed). Branch pushes run only the scripts lane
   (#1046); the job still runs the full gate locally before marking ready, and
   the train gates each merged batch with the full `scripts/verify fast`:
   - green: the branch can go into a batch;
   - red: dropped, and its issue is told;
   - running or missing: left for a later train (see "Known limits"). So is
     a branch whose status the train could not read (network, a 5xx): it
     logs `gate_state_unknown` and waits.
   A mark whose commit is already in `dev` is removed.
2. **Batch.** Take the first 4. Merge them onto `dev` in order, each with
   `--no-ff` and its message, the same merge commits a person would make. A
   branch that conflicts with `dev` plus the branches before it is dropped.
   The rest still merge.
3. **Gate once.** Run `scripts/verify fast` on the merged result in the dev
   shell, with a short private TMPDIR and one build folder that all of this
   run's gates share. A split batch therefore rebuilds only what changed.
4. **Green.** In one atomic push, move `dev` to the result and create the
   annotated tag `green/<n>` (the next number). The push is leased on the `dev`
   the batch was built on, so it can never overwrite a newer `dev`. Then the
   ready tags are deleted. Each deletion is leased on the tag the train read,
   so a job that marked a newer commit in the meantime keeps its mark. A
   commit status `merge-train` with the run link is set on the new `dev`.
5. **`dev` moved during the gate.** If the move changed only notes that no
   build or test reads, the batch is merged again onto the new `dev` and
   lands without a second gate (the PROCESS rule of 2026-11-11). Those notes
   are an allowlist (`DOCS` in the script): `DECISIONS.md` and Markdown
   under `docs/design`, `docs/operations`, `docs/verification`, `docs/perf`,
   `docs/reviews`, `docs/proposals` and `docs/upstream`, minus the pages the
   site build copies. Markdown that is a build input (`docs/user/`,
   `contracts/`, crate READMEs, `THIRD_PARTY_NOTICES.md`) is not on it. A
   rename counts as a deletion plus an addition. Any other move gates the
   batch again on the new `dev`.
6. **Red: bisect.** A single branch is dropped. A larger batch is split into
   halves that are gated in turn, front half first. Green halves land, red
   halves split again. With one bad branch in a batch of 4, that is 5 gates
   at most: all 4, then 2 + 2, then 1 + 1. The good branches land in that same
   run.
7. **Repeat** with the next 4 ready branches, until the queue is empty or no
   further gate can finish inside the 160-minute budget. The estimate for
   the next gate is 45 minutes before the first one, then the smaller of the
   first gate and 30 minutes (later gates reuse the first one's build), then
   the latest gate. The run is red when it dropped a branch (exit 2), so it
   stands out in the Actions list. A run whose budget ran out before any
   branch landed or dropped logs `train_stalled` and exits 3: the next run
   would start from the same queue, so it must not look green.

Every step prints one JSON line to the run log. The train keeps no state of
its own: the queue is the `ready/*` tags, the history is the `green/*` tags
and the issue comments.

## Design choices and why

**Ready marker: an annotated tag `ready/<branch>`.** It pins the exact commit
that passed its gate, so later pushes to the branch are not merged by
accident. It carries the merge message, and pushing it needs only the git
access a job already has. A tag push does not start the `Gate` workflow,
which runs for branch pushes only.
Rejected:
- A label on the issue: it pins no commit, carries no message, and needs
  an API token to set.
- A `ready/<branch>` branch: it would start the gate again for nothing.
- A queue file on `dev`: every mark would be a commit to `dev`, which
  changes `dev` and gates the batch again.

**Trigger: the tag push, plus `workflow_dispatch`.** The train starts the
moment something is ready.
Rejected:
- `schedule`: Forgejo runs schedules only from the default branch, which is
  `main`, and `main` holds only stable builds. A timer would also add up to
  one period of waiting to every merge.
- A push to a `train` branch: it works the same way, but it is one more
  thing to push. The ready tag already is the event.

**Authentication: the run's automatic token, no stored secret.** Forgejo
gives every run a token that "has write permission to the repository and can
be used to push commits", reaches only this repository, and expires with the
run. Pushes made with it start no workflows, so moving `dev` does not re-run
the gate on `dev`. The train uses that token for its pushes (`dev`, the
green tag, deleting ready tags) and for three API calls (read a commit
status, comment on an issue, set a commit status). The token reaches git
through its environment and the API through a request header, never argv.
Rejected: a scheduled script on a build host with its own deploy key. That
adds a credential to keep, rotate and protect, and the token makes it
unnecessary.

**Trust boundary.** Write access to `kayg/infraternal` is already the
boundary (docs/operations/ci.md): anyone who can push a branch can run code
as `infraternal` on the build host, and `dev` is unprotected (owner,
2026-12-08, J2), so they could push `dev` directly too. The train adds no new
power. A tag push runs `train.yml` as it is in the tagged commit, so a ready
branch could change the workflow. The train's logic is always taken from
`dev`'s `scripts/merge-train`, which protects against mistakes in a branch,
not against a malicious writer. That would need a protected `dev` with the
train as its only writer, which the owner declined. Anyone with access to
the build host account can read the token while a run lasts. That account
can already push. The gate itself runs without the token: the train strips
`FORGEJO_TOKEN` and every `GIT_CONFIG_*` variable from the gate's
environment, so the batched branches' code cannot read it.

**A branch that changes `train.yml` is reviewed before it is marked ready.**
Pushing `ready/<name>` runs `.forgejo/workflows/train.yml` from the tagged
commit, not from `dev`, with the repository-write token in its environment.
A branch that edits that file therefore runs its own version with that
token the moment it is marked, before any gate or review looks at it. So a
branch whose diff touches `.forgejo/workflows/train.yml` is reviewed by the
orchestrator first, and only then marked ready. Check before marking:

```sh
git diff --name-only origin/dev...origin/<branch> -- .forgejo/workflows/train.yml
```

**Scripts, not AI.** Every step above is deterministic git and three API
calls. Nothing in the train asks a model anything.

## GitHub mirror (D388): an orchestrator step, not CI

The mirror needs a GitHub credential, and CI holds no secrets. It stays with
the orchestrator on hd01, which already has the `gh` credential:

```sh
scripts/merge-train --repo <clone on hd01> mirror --to github
```

It copies origin's `dev` and `main` to the `github` remote, fast-forward only.
A run with nothing new pushes nothing. **Owner/orchestrator step (not done
here):** run it after each green train, or from a timer on hd01 every few
minutes.
Rejected: a Forgejo push mirror. It would copy every ref, including job
branches and the `ready/*` tags, to the public mirror. Also rejected: a
GitHub token as an Actions secret, which breaks "CI holds no secrets".

## First run (orchestrator)

1. This change reaches `dev` the old way (it brings the workflow and the
   script with it).
2. Dry run, which moves nothing and posts nothing:
   `fj -H git.kayg.org actions dispatch --repo kayg/infraternal -I dry_run=true train.yml dev`.
   Read the run log: the batch, the gate result and `"landed"` lines for
   the ready branches.
3. Real run: mark 3 gated branches ready. The push of the last mark starts
   the train. Branches older than this change start no train by themselves
   (`ready` says so). Dispatch on `dev` without `dry_run` then.
4. Stop the old `merge.sh` path so the two never race. If they did, the
   train's leased push would refuse to overwrite `dev` and the train would
   gate again, so nothing breaks, but time is wasted.

## Known limits and later slices

- A branch marked ready while its own gate is still running waits until the
  next train starts. Mark branches after their gate is green, or dispatch the
  train once more.
- The full gate is today's `scripts/verify fast` (about 47 minutes cold on
  build-compute01). The ≤10-minute branch tier and ≤30-minute train tier
  are slice 4 (J1). `MERGE_TRAIN_GATE` in the workflow's environment
  replaces the gate command (bash, run in the work tree) when the train
  tier exists.
- Test-server deploys after a green train are slice 5 (plan R), not this
  workflow.

## Measured

On hd01, on a shared bare copy of the real repository, with three real
branches and a no-op gate: one train took 15 s wall in total, including the
cold fetch of the whole history into an empty workspace. The merges and the
`dev` + `green/1` push took about 1 s. One of the three branches
(`j1752-spacing`) conflicted with current `dev` and was dropped alone. The
other two landed in `green/1`. The train's own cost is noise next to one gate.
