# Manage the bounded setup lease while the shared guard protects journal mutation.
# Proof notes are beside Installation::script in install.rs [17][243].
lease_birth_field() {
 process_birth_field "$1" || return 1
 lease_actual_birth=$process_birth
}
read_lease_birth() {
 process_start_ticks "$1" || return 1
 lease_actual_birth=$process_start_ticks
}
start_setup_lease() {
 exec 7< "$stage"
 flock -n 7 || exit 73
 # The lease protects slow uploads for as long as the authored reader moves
 # bytes. It checks consumption every 30 seconds and retires after six checks
 # in a row without progress: an idle lease lives at least 180 seconds (well
 # past the caller's 30-second transfer-inactivity limit), and an abandoned one
 # is gone within 210 seconds of its last step, so the card can promise
 # "within 4 minutes" (#807). Sleep children own no lock descriptors.
 (
  # Progress output belongs to the upload command, never its background lease.
  exec 3>&-
  exec 9<&-
  if [ "${lease_runtime:-no}" != yes ]; then exec 6<&-; fi
  lease_sleeper=
  trap '[ -z "$lease_sleeper" ] || kill "$lease_sleeper" 2>/dev/null; exit 0' TERM INT HUP
  lease_consumed=0
  if [ -f "$stage/transfer-progress" ] && [ ! -L "$stage/transfer-progress" ]; then
   IFS= read -r lease_consumed < "$stage/transfer-progress" || exit 0
  fi
  case "$lease_consumed" in ''|*[!0-9]*) exit 0;; esac
  [ "${#lease_consumed}" -le 18 ] || exit 0
  lease_idle=0
  while :; do
   (exec 7<&-; exec 6<&-; exec sleep 30) &
   lease_sleeper=$!
   wait "$lease_sleeper" || exit 0
   lease_sleeper=
   lease_next=0
   if [ -f "$stage/transfer-progress" ] && [ ! -L "$stage/transfer-progress" ]; then
    IFS= read -r lease_next < "$stage/transfer-progress" || exit 0
   fi
   case "$lease_next" in ''|*[!0-9]*) exit 0;; esac
   [ "${#lease_next}" -le 18 ] || exit 0
   if [ "$lease_next" -gt "$lease_consumed" ]; then
    lease_consumed=$lease_next
    lease_idle=0
   else
    lease_idle=$((lease_idle + 1))
    [ "$lease_idle" -lt 6 ] || exit 0
   fi
  done
 ) >/dev/null 2>&1 &
 lease_pid=$!
 read_lease_birth "$lease_pid" || exit 73
 lease_birth=$lease_actual_birth
 printf '%s %s\n' "$lease_pid" "$lease_birth" > "$stage/lease"
 # Fork publication can precede the child's descriptor teardown (#189, #190).
 # Wait until it has dropped the parent guard and, unless it keeps the
 # runtime lock, that lock too; then require the exact transaction lock.
 lease_checks=0
 while [ -L "/proc/$lease_pid/fd/9" ] || { [ "${lease_runtime:-no}" != yes ] && [ -L "/proc/$lease_pid/fd/6" ]; }; do
  lease_checks=$((lease_checks + 1))
  [ "$lease_checks" -le 1000 ] || exit 73
  sleep 0.001
 done
 [ ! -L "$stage" ] && [ "$stage" -ef "/proc/$lease_pid/fd/7" ] || exit 73
 exec 7<&-
}
# Stop the proved lease holder, then acquire the transaction's journal flock.
# Callers hold the parent guard and have validated the exact transaction.
retire_setup_lease() {
 if [ -e "$stage/lease" ] || [ -L "$stage/lease" ]; then
  [ -f "$stage/lease" ] && [ ! -L "$stage/lease" ] && [ -O "$stage/lease" ] || exit 71
  case "$(stat -c '%a:%h:%s' "$stage/lease")" in
   600:1:[0-9]|600:1:[1-5][0-9]|600:1:6[0-4]) :;;
   *) exit 71;;
  esac
  read -r lease_pid lease_birth extra < "$stage/lease"
  [ -z "$extra" ] || exit 71
  case "$lease_pid:$lease_birth" in *[!0-9:]*|:*|*:) exit 71;; esac
  # PID/birth and the exact descriptor authorize signalling, not liveness:
  # an exited lease keeps its /proc stat until reaped but has no descriptors.
  # It may also exit between these checks and kill. In both cases only the
  # journal flock below decides whether retirement is complete (#439).
  if [ -r "/proc/$lease_pid/stat" ] && read_lease_birth "$lease_pid" && [ "$lease_actual_birth" = "$lease_birth" ]; then
   [ ! -L "$stage" ] || exit 73
   if [ "$stage" -ef "/proc/$lease_pid/fd/7" ]; then
    kill "$lease_pid" 2>/dev/null || :
   fi
  fi
 fi
 if [ -d "$stage" ] && [ ! -L "$stage" ]; then
  exec 7< "$stage"
  flock -w 2 7 || exit 73
 fi
}

# Change lease ownership only under the parent setup guard and exact transaction.
handoff_setup_lease() {
 retire_setup_lease
 rm -f "$stage/lease"
 runtime="$base/sessions"
 if [ ! -e "$runtime" ] && [ ! -L "$runtime" ]; then mkdir "$runtime"; fi
 [ -d "$runtime" ] && [ ! -L "$runtime" ] && [ -O "$runtime" ] && [ "$(stat -c '%a' "$runtime")" = 700 ] || exit 71
 lifetime="$runtime/.lifetime-lock"
 identity=$(stat -c '%d:%i' "$base")
 if [ ! -e "$lifetime" ] && [ ! -L "$lifetime" ]; then
  "$1" --bootstrap-runtime "$base" "$identity" inspect </dev/null
  : > "$lifetime"
 fi
 [ -f "$lifetime" ] && [ ! -L "$lifetime" ] && [ -O "$lifetime" ] && [ "$(stat -c '%a:%h' "$lifetime")" = 600:1 ] || exit 71
 exec 6< "$lifetime"
 "$1" --bootstrap-runtime "$base" "$identity" inspect <&6
 lease_runtime=$2
 start_setup_lease
}

# A commit deletes what a Replace, Re-enroll or Take over set aside: a
# replaced journal with its rollback copies, or a whole superseded or
# taken-over install with its old key and unit (and a Take over's set-aside
# left half-built). The host now serves the committed install, and no
# set-aside copy is kept (D337, D359). Until this commit they stay, for
# rollback and Put it back. Every commit runs this, including
# finish_stuck_upgrade (#305 P2-3). Only our own private directories under
# those fixed names are removed.
# Make the committed install durable before anything it replaces is deleted
# (J349 P2-1): renames and deletes reach the disk through the filesystem
# journal within seconds, file data can wait much longer, so after a power cut
# the old install could be gone beside a new binary that is empty. Only when a
# set-aside exists (Replace, Re-enroll, Take over): one syncfs of the
# filesystem holding $base. If it fails, refuse rather than delete.
settle_set_aside() {
 for settle_aside in "$base".bootstrap-replaced-* "$base".bootstrap-superseded-* "$base".bootstrap-takeover-*; do
  [ -d "$settle_aside" ] && [ ! -L "$settle_aside" ] || continue
  sync -f "$base" || exit 1
  return 0
 done
}
retire_set_aside() {
 settle_set_aside
 for set_aside in "$base".bootstrap-replaced-* "$base".bootstrap-superseded-* "$base".bootstrap-takeover-* "$base".bootstrap-taking-*; do
  [ -d "$set_aside" ] && [ ! -L "$set_aside" ] && [ -O "$set_aside" ] || continue
  rm -rf "$set_aside"
 done
 # Cancel tokens of attempts whose set-aside never arrived (#305, J202 P2).
 for set_aside in "$base".bootstrap-cancel-*; do
  [ -f "$set_aside" ] && [ ! -L "$set_aside" ] && [ -O "$set_aside" ] || continue
  rm -f -- "$set_aside"
 done
}
