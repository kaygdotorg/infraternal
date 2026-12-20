# CI: the fast gate on build-compute01 (#793)

Slice 1 of the CI plan. Forgejo Actions runners run `scripts/verify fast` in
lanes: a push to a gate ref (`dev`, `main`, `train/*`) runs all four lanes.
A push to any other branch starts no CI run (owner decision 2026-12-20,
#1173); the `scripts` lane can still be run on a branch by hand. The merge train is described in
`docs/operations/merge-train.md`.

## What runs where

| Piece | Where | Defined in |
| --- | --- | --- |
| Workflow `Gate` | a push to a gate ref (`dev`, `main`, `train/*`) runs all four lanes in `gate.yml`; `gate-branch.yml` runs scripts only, started by hand (workflow_dispatch) on any branch; other branch pushes run nothing (#1173); both call `gate-lane.yml` | `.forgejo/workflows/gate.yml`, `.forgejo/workflows/gate-branch.yml`, `.forgejo/workflows/gate-lane.yml` |
| Runner `forgejo-runner` (label `x86_64`, host executor, 2 jobs at once) | build-compute01, as user `infraternal` (uid/gid 1500), in `infraternal-ci.slice` | `nix/hosts/roles/build-host/system.nix`, `nix/hosts/roles/build-host/home.nix` |
| Job steps | directly on the host as `infraternal`, no container | the runner's `host` label |
| Toolchain | the repository's own `nix develop` shell | root `flake.nix` |
| `nft`, `iptables-nft`, browser libraries | Debian packages at the distro paths | the `apt-get` line below |

How it fits together:

- `nix/hosts/` is its own flake with its own `flake.lock`. The repository's
  root flake is not touched, so `nix develop` and release builds do not
  evaluate system-manager or home-manager.
- **system-manager** (root, one `switch`) owns: the `infraternal` user and
  group, `/etc/sysctl.d/60-infraternal-ci.conf`
  (`kernel.unprivileged_userns_clone=1`, `fs.inotify.max_user_instances=8192`),
  `tun` in `modules-load.d`, the slice and the `forgejo-runner` service. Two
  small idempotent one-shot services cover what system-manager's own user
  handling does not: `infraternal-subids` adds `infraternal:200000:65536` to
  `/etc/subuid` and `/etc/subgid` (only if the user has no line yet; `debian`
  already holds 100000), and `infraternal-linger` runs `loginctl
  enable-linger infraternal`. The `linger` option of system-manager is not
  used: it disables lingering for every account it does not declare, which
  would hit other projects' users on this shared host.
- **home-manager** (as `infraternal`) owns: `~/.config/forgejo-runner/base.yml`
  (labels, capacity, timeouts), git, the scratch directories `~/.t`,
  `~/.cache/ci`, `~/.cache/act`.
- The runner's one secret, its uuid and token, lives only in
  `~/.config/forgejo-runner/connection.yml` (mode 0600). On start the service
  joins `base.yml` and `connection.yml` into a private file under
  `/run/forgejo-runner` (0700). The service does not start while
  `connection.yml` is absent.
- The slice `infraternal-ci.slice` has `CPUWeight=100`, `MemoryMax=64G` (the
  host has 82 GB) and `TasksMax=32768`. When the other project gets its
  runner it takes an equal slice; split the memory then so the two caps plus
  the operating system fit in RAM.
- A gate-ref push (`dev`, `main`, `train/*`) starts four jobs, one per gate
  lane (`tests`, `host`, `cross`, `scripts`); any other branch push starts
  nothing (#1173: kit branches are proven by their kits, and per-branch runs
  queued ahead of the merge train). A by-hand start of `gate-branch.yml`
  starts only the `scripts` job. The selection uses a case-sensitive push
  branch filter because Forgejo folds case for expression equality and
  `startsWith`. The two entry workflows use distinct per-branch concurrency
  group prefixes (`gate-full-` and `gate-branch-`), because Forgejo lowercases
  group names and cancels across workflows, so a by-hand run on a mixed-case
  branch cannot cancel a gate-ref run. tests, host and cross run on
  `x86-gate`; scripts
  runs on `gate-any`, a label every runner carries (build-std too), so it takes
  any free slot. Both compute hosts carry both `gate-any` and `x86-gate`, so a
  by-hand scripts job can occupy a slot on a compute host alongside a
  gate job; each x86 host runs its dedicated `x86-gate` runner of capacity 1
  that only accepts `x86-gate`, plus the shared runner whose capacity drops to
  1, so a host still runs two jobs at once. The merge train itself also runs on
  `x86-gate` (`.forgejo/workflows/train.yml`). Lane labels are unchanged.
  Forgejo's queue is first-in, first-out across labels' waiting jobs, so
  without a runner of their own gate jobs waited p50 41 min behind branch
  pushes (#798, 2026-12-09; branch pushes were limited to the scripts lane in
  #1046 and start no run since #1173). Each job holds a
  warm slot of its lane with `flock`: a lasting checkout and target directory
  in `~/.cache/ci/warm/<lane>/<slot>/{src,target}`, kept between runs so only
  what changed rebuilds (#798). A slot's target starts cold when flake.nix,
  flake.lock or rust-toolchain.toml changed, once a week (`cleaned-at`), when
  it passes 90 GiB, or when the disk has less than 80 GiB free. The slot's dev
  shell is a Nix profile (`devshell/profile`), so automatic garbage collection
  keeps it. Old `~/.cache/ci/r<run id>` and `~/.t/r*` directories untouched for
  190 minutes are swept at the start of each job. The job's
  short private `TMPDIR` (`~/.t/r<run id><lane initial>`) is deleted when it
  ends.
- Each lane's output is also kept on its host for 7 days in
  `~/.cache/ci/logs/<UTC time>-<commit>-<lane>.log`; the job's first lines
  name the host and file.

Trust boundary: a host executor has no isolation. Anyone who can push a branch
to `kayg/infraternal` can run any code as `infraternal` on the machine. Keep
write access to the repository to people you would give that account. The
runner is registered for this one repository only (below), never globally.

The older `.forgejo/workflows/ci.yml` asks for a `docker` runner that does not
exist, so its push and pull_request triggers are switched off (manual only)
until a container-capable runner is added.

## Check the configuration builds (no activation)

On any x86_64 machine with Nix, from a checkout:

```sh
nix build ./nix/hosts#systemConfigs.build --no-link
nix build ./nix/hosts#homeConfigurations.infraternal-build.activationPackage --no-link
```

## Apply on build-compute01 (Maintainer, as root)

Only build-compute01. Run each block in order.

### 1. Packages at distro paths

The privileged test row binds the host's `/usr` into its sandbox, so these
must be real Debian files (`/usr/sbin/nft`, `/usr/sbin/iptables-nft`). Most
are already installed; the line is safe to repeat.

`git` is there for the workflow's checkout step; the runner's own PATH also
carries a Nix copy, but the distro one keeps the host usable without it.

```sh
apt-get update
apt-get install --yes git nftables iptables uidmap fonts-liberation \
  libnss3 libnspr4 libatk1.0-0t64 libatk-bridge2.0-0t64 libcups2t64 libdrm2 \
  libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 libxrandr2 libgbm1 \
  libasound2t64 libpango-1.0-0 libcairo2 libx11-6 libxext6 libxcb1 libdbus-1-3
```

### 2. Root-level state (system-manager)

The repository is private and the host holds no credential for it, so the
operator (the Maintainer, from a machine that can read the repository) sends
the tree in. Only `nix/hosts` is needed. Once this work is merged, use `dev`
in place of `infra-s1-ci-gate`.

```sh
# On the operator's machine, inside a clone of kayg/infraternal:
git archive infra-s1-ci-gate nix/hosts \
  | netbird ssh root@build-compute01.vpn.kayg.org \
      'rm -rf /var/tmp/infraternal-ci && mkdir -p /var/tmp/infraternal-ci && tar -x -C /var/tmp/infraternal-ci'
```

Then on build-compute01, as root. `path:` flake references avoid Git's "not
owned by current user" check and need no `.git` directory. `.#system-manager`
is the lock-pinned system-manager from the same flake, so the tool and the
configuration cannot drift. `PATH` is set explicitly because a root shell on
Debian does not always carry the Nix profile.

```sh
export PATH=/nix/var/nix/profiles/default/bin:$PATH
cd /var/tmp/infraternal-ci/nix/hosts
nix run path:.#system-manager -- switch --flake path:.#build
sysctl --system
modprobe tun                    # so a fresh host has /dev/net/tun without a reboot
id infraternal                  # uid=1500(infraternal) gid=1500(infraternal)
systemctl status infraternal-subids infraternal-linger --no-pager   # both "active (exited)"
grep infraternal /etc/subuid /etc/subgid   # infraternal:200000:65536 in both
loginctl show-user infraternal | grep Linger   # Linger=yes
systemctl cat infraternal-ci.slice
```

`system-manager switch` must be run as root. If it reports an existing
unmanaged file under `/etc`, the entry has `replaceExisting`, so the old file
is kept as `*.system-manager-backup`.

### 3. The user's files (home-manager, as `infraternal`)

```sh
cd /var/tmp/infraternal-ci/nix/hosts
runuser -u infraternal -- env -i HOME=/home/infraternal USER=infraternal \
  PATH=/nix/var/nix/profiles/default/bin:/usr/bin:/bin \
  nix run path:.#home-manager -- switch --flake path:.#infraternal-build
ls -la /home/infraternal/.config/forgejo-runner/base.yml
rm -rf /var/tmp/infraternal-ci
```

### 4. Enable Actions for the repository (Forgejo v17, on the Forgejo host)

In the web UI as the repository owner: `kayg/infraternal` > Settings >
Repository > Advanced > tick **Enable Repository Actions**. If Actions are off
for the whole instance, the instance setting `[actions] ENABLED = true` in
`app.ini` comes first (needs a Forgejo restart).

### 5. Register the runner (token is typed by hand, never stored in the repo)

In the web UI: `kayg/infraternal` > Settings > Actions > Runners >
**Create new runner**. Name it `build-compute01`. Forgejo shows a **UUID** and
a **token** once.

Then, on build-compute01 as root, write them straight into the runner's
private file. Turn shell history off first so the token is not kept:

```bash
set +o history
install -d -m 0700 -o infraternal -g infraternal /home/infraternal/.config/forgejo-runner
install -m 0600 -o infraternal -g infraternal /dev/null /home/infraternal/.config/forgejo-runner/connection.yml
cat > /home/infraternal/.config/forgejo-runner/connection.yml <<'EOF'
server:
  connections:
    forgejo:
      url: https://git.kayg.org/
      uuid: PASTE-THE-UUID
      token: PASTE-THE-TOKEN
EOF
set -o history
```

### 6. Start and check

```sh
systemctl restart forgejo-runner      # the unit is inert until connection.yml exists
systemctl status forgejo-runner --no-pager
journalctl -u forgejo-runner -n 30 --no-pager   # "declared successfully", labels [x86_64]
systemd-cgls -u infraternal-ci.slice            # the runner sits in the slice
```

In the web UI the runner (Settings > Actions > Runners) must show **Idle**
with the label `x86_64`. Then push any branch; the `Gate` workflow starts.

## Rollback

Reverse order of the apply, as root on build-compute01 unless noted:

1. `systemctl stop forgejo-runner` (waits up to 10 minutes for running jobs).
2. In the web UI remove the runner (Settings > Actions > Runners), then
   `rm /home/infraternal/.config/forgejo-runner/connection.yml`. This also
   revokes its token.
3. Home layer, as `infraternal` (same clean `env -i` as step 3): list with
   `home-manager generations`, then run the `activate` script of the previous
   generation it prints. To drop the profile entirely, `home-manager uninstall`.
4. Root layer. Step 3 deleted `/var/tmp/infraternal-ci`, so first send the tree
   again with the `git archive` pipe from step 2, then
   `nix run path:.#system-manager -- deactivate` from it removes the units, the slice and the `/etc` files it placed. To go
   back one generation instead: `nix-env --profile
   /nix/var/nix/profiles/system-manager-profiles --rollback`, then
   `nix run path:.#system-manager -- activate`.
   system-manager does not delete the `infraternal` user, its home, its
   subid lines or its lingering; only when the account is truly retired, run
   `loginctl disable-linger infraternal`, `userdel -r infraternal`, then drop
   its two lines from `/etc/subuid` and `/etc/subgid`.
5. Distro packages from step 1 stay; they are harmless.

## Operating notes

- Raise or lower parallel jobs: edit `capacity` in `nix/hosts/roles/build-host/home.nix`,
  redo step 3, then `systemctl restart forgejo-runner`. The runner reads its
  config once and handles only SIGINT and SIGTERM, so a reload would not
  re-run the step that joins `base.yml` and `connection.yml`; a restart does.
- Stop cleanly: `systemctl stop forgejo-runner` waits up to 10 minutes for a
  running job (`shutdown_timeout`), then cancels it.
- A run that was cancelled leaves only its lane's warm slot behind, which the
  next run of that slot reuses: the workflow removes its `~/.t/r<run id>*`.
  To start a lane cold, delete `~/.cache/ci/warm/<lane>` while no job runs.
- `scripts/root-slot-hold` names a build account called `claude` with uid
  1500. The fast gate does not call it; reconcile the account name with this
  `infraternal` user before any gate that does.
