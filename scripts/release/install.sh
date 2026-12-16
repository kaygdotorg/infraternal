#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Installs the signed Linux x86-64 server, or joins a Linux device or an
# Apple silicon Mac to a server. Stable is the default release channel. Use
# --channel edge to opt into edge. Both paths check the signed channel pointer,
# version and payload checksum. Mac join also checks Apple signatures and
# notarization before it runs up.
#
# The server path installs the whole signed release (program, web app archive,
# signed list and both signatures) into a folder only root can change,
# /opt/infraternal unless --dir says otherwise, and prints the `server init`
# line to run next (#1055, owner ruling Q14.1 a). `server init` seeds root's
# release folder from that folder, so updates work and the web app is served.
# The installer writes its fixed `infraternal-install-owner` marker inside the
# folder as root's ownership record; it is not a signed release name, is not
# listed in SHA256SUMS and `server init` ignores it while copying the six
# allowlisted release files. It never puts anything on PATH: `server init`
# publishes the system command itself.
#
# Root does the server install itself, from this same program text: the run as
# the person checks the folder and the channel pointer (to fail fast, before
# sudo asks for a password), then hands the text to `sudo /bin/sh -c` with
# `--root-install`. Root then downloads every file into its own private staging
# folder beside the install folder and runs the whole verification there,
# against the keys embedded below. Root never reads a file the person can
# change, so it never trusts the person's checks.
# Run as root to begin with, it skips the person's checks and starts at the
# root step, so it never writes under the TMPDIR it inherited.
#
# Usage:
#   curl -qfsSL --proto '=https' --proto-redir '=https' --tlsv1.2 https://infraternal.com/install.sh | sh
#   curl -qfsSL --proto '=https' --proto-redir '=https' --tlsv1.2 https://infraternal.com/install.sh | sh -s -- --channel edge
#   sh install.sh [--channel stable|edge] [--dir ABSOLUTE_PATH]
#   sh install.sh --join https://server.example [--channel stable|edge] [--root]
# --root adds the Mac as a system service that runs before anyone signs in. It keeps the Mac on
# the mesh but opens no shells there (D354); the web install wizard never passes it (#799).
# Treat the whole stream as one command. The final closing parenthesis must be the last byte.
(
# The program is kept as text, so the root step can run exactly this text. A fixed system
# PATH is set first, so no tool from the caller's PATH runs; main narrows it again.
PATH=/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin
# Some shells write a here-document this large to a temporary file under TMPDIR and read
# it back by name. TMPDIR comes from the caller, and the text below is what runs (as root,
# after sudo), so it is captured with TMPDIR set to /tmp, and only when /tmp is a sticky
# folder that root owns, where no other account can replace a file it did not make. (On a
# Mac /tmp is root's link to /private/tmp; the trailing slash checks the folder itself.)
installer_program="$(
  [ -w /tmp/ ] && [ "$(find /tmp/ -prune -type d -user 0 -perm -1000)" = /tmp/ ] || {
    printf 'The installer needs /tmp to be a sticky folder owned by root.\n' >&2
    exit 1
  }
  TMPDIR=/tmp
  cat <<'INSTALLER'
main() {
  set -eu
  # The person's locale decides whether Unicode marks are safe; read it before LC_ALL=C below.
  style_locale="${LC_ALL:-${LC_CTYPE:-${LANG:-}}}"
  PATH=/usr/bin:/bin:/usr/sbin:/sbin
  if ! command -v uname >/dev/null 2>&1 && [ -x /run/current-system/sw/bin/uname ]; then
    PATH="$PATH:/run/current-system/sw/bin"
  fi
  LC_ALL=C
  export PATH LC_ALL
  # A CDPATH from the person's shell makes `cd -P` print the folder it entered, so
  # `$(cd -P "$HOME" && pwd -P)` would hold the path twice. Resolving paths must not depend on it.
  unset CDPATH

  channel="stable"
  dir=""
  # `--root-install ST_ON SE_ON TRUECOLOR LIGHT CI CHANNEL DIR ORIGIN`: the root step of a server
  # install (see the header). sudo drops the person's environment, so the person's run
  # passes its styling decisions and the values root needs; root checks every one again.
  root_install=0 fail_status=1
  if [ "${1:-}" = --root-install ]; then
    [ "$#" -eq 9 ] || exit 2
    root_install=1 st_on="$2" se_on="$3" color_true="$4" color_light="$5" CI="$6" channel="$7" dir="$8" root_origin="$9"
    shift 9
    for flag in "$st_on" "$se_on" "$color_true" "$color_light"; do
      case "$flag" in 0|1) ;; *) exit 2 ;; esac
    done
    # Root's own failures say so themselves; this status tells the person's run not to
    # print a second line about it.
    fail_status=3
  fi
  server=""
  join=0
  root=0
  # The publisher's Apple team, which every Mac program must be signed by. The
  # site build writes it from its own configuration; the repository holds only
  # this placeholder, so a copy from the source tree cannot add a Mac.
  apple_team="@INFRATERNAL_APPLE_TEAM_ID@"
  # Terminal styling, the installer's one copy of docs/design/CLI-STYLE.md (#833). It
  # follows the CLI's detection order for each stream on its own: the stream must be a
  # terminal, TERM set and not dumb, NO_COLOR empty and the locale UTF-8, or that stream
  # stays plain ASCII (no marks, no color, `->` for a next action). CI keeps 16 colors
  # without truecolor. Without truecolor, a COLORFGBG whose last index is 7 or 15 (a light
  # background) picks the normal ANSI colors; any other or no background, the bright ones.
  # Everything is printf with fixed escape strings; no value from the network is ever used
  # as a format string.
  # style_stream FD: true when FD gets the UTF-8 marks and color.
  style_stream() {
    [ -t "$1" ] && [ -n "${TERM:-}" ] && [ "$TERM" != dumb ] && [ -z "${NO_COLOR:-}" ] && [ "$st_utf8" = 1 ]
  }
  style_init() {
    st_links=0
    if [ "$root_install" = 0 ]; then
      st_on=0 se_on=0 color_true=0 color_light=0
      case "$style_locale" in *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) st_utf8=1 ;; *) st_utf8=0 ;; esac
      [ -n "${CI:-}" ] || case "${COLORTERM:-}" in truecolor|24bit) color_true=1 ;; esac
      c_bg="${COLORFGBG:-}"
      c_bg="${c_bg##*;}"
      case "$c_bg" in
        ''|*[!0-9]*) ;;
        *)
          while case "$c_bg" in 0?*) true ;; *) false ;; esac; do c_bg="${c_bg#0}"; done
          case "$c_bg" in 7|15) color_light=1 ;; esac
          ;;
      esac
      style_stream 2 && se_on=1
      if style_stream 1; then
        st_on=1
        if [ -z "${CI:-}" ]; then
          # OSC 8 has no capability query: the same conservative list as the CLI, and never
          # inside a multiplexer, where support depends on its configuration.
          case "${TERM_PROGRAM:-}" in Hyper|iTerm.app|terminology|WezTerm|vscode|Ghostty) st_links=1 ;; esac
          case "$TERM" in xterm-kitty|xterm-ghostty|xterm-wezterm) st_links=1 ;; esac
          case "${VTE_VERSION:-}" in ''|*[!0-9]*) ;; *) [ "$VTE_VERSION" -ge 5000 ] && st_links=1 ;; esac
          [ -n "${WT_SESSION:-}${DOMTERM:-}${KONSOLE_VERSION:-}" ] && st_links=1
          [ -n "${TMUX:-}${STY:-}${ZELLIJ:-}" ] && st_links=0
        fi
      fi
    fi
    if [ "$se_on" = 1 ]; then
      se_reset="$(printf '\033[0m')" se_bold="$(printf '\033[1m')"
      if [ "$color_true" = 1 ]; then
        se_fail="$(printf '\033[38;2;218;54;54m')" se_wait="$(printf '\033[38;2;137;116;34m')"
      elif [ "$color_light" = 1 ]; then
        se_fail="$(printf '\033[31m')" se_wait="$(printf '\033[33m')"
      else
        se_fail="$(printf '\033[91m')" se_wait="$(printf '\033[93m')"
      fi
    else
      se_reset='' se_bold='' se_fail='' se_wait=''
    fi
    if [ "$st_on" = 1 ]; then
      st_reset="$(printf '\033[0m')" st_bold="$(printf '\033[1m')"
      if [ "$color_true" = 1 ]; then
        st_label="$(printf '\033[38;2;118;118;118m')" st_good="$(printf '\033[38;2;34;136;42m')"
        st_wait="$(printf '\033[38;2;137;116;34m')" st_link="$(printf '\033[4;38;2;52;117;207m')"
        st_path="$(printf '\033[38;2;169;101;42m')"
      elif [ "$color_light" = 1 ]; then
        st_label="$(printf '\033[2m')" st_good="$(printf '\033[32m')" st_wait="$(printf '\033[33m')"
        st_link="$(printf '\033[4;34m')" st_path="$(printf '\033[33m')"
      else
        st_label="$(printf '\033[2m')" st_good="$(printf '\033[92m')" st_wait="$(printf '\033[93m')"
        st_link="$(printf '\033[4;94m')" st_path="$(printf '\033[93m')"
      fi
    else
      st_reset='' st_bold='' st_label='' st_good='' st_wait='' st_link='' st_path=''
    fi
  }
  # style_heading_link TEXT URL: a bold heading that ends with a URL inside the sentence
  # (Q6: it stays inline, underlined in the link color, an OSC 8 link where supported).
  # URL must already have passed valid_origin, so it holds no control bytes.
  style_heading_link() {
    if [ "$st_links" = 1 ]; then
      printf '%s%s%s\033]8;;%s\033\\%s%s%s\033]8;;\033\\\n' "$st_bold" "$1" "$st_reset" "$2" "$st_link" "$2" "$st_reset"
    else
      printf '%s%s%s%s%s%s\n' "$st_bold" "$1" "$st_reset" "$st_link" "$2" "$st_reset"
    fi
  }
  # style_pair WIDTH LABEL VALUE [ROLE]: two-space indent, label padded to WIDTH in the label
  # tone, then the value; ROLE "path" or "link" colors it, "bold" makes it bold.
  style_pair() {
    case "${4:-}" in path) c="$st_path" ;; link) c="$st_link" ;; bold) c="$st_bold" ;; *) c='' ;; esac
    if [ -n "$c" ]; then
      printf '  %s%-*s%s  %s%s%s\n' "$st_label" "$1" "$2" "$st_reset" "$c" "$3" "$st_reset"
    else
      printf '  %s%-*s%s  %s\n' "$st_label" "$1" "$2" "$st_reset" "$3"
    fi
  }
  # style_done TEXT / style_step TEXT: an outcome line with ✓, or a step underway with →.
  # Only a styled terminal gets them; pipes keep the installer's original output.
  style_done() { [ "$st_on" = 1 ] && printf '%s✓%s %s\n' "$st_good" "$st_reset" "$1" || :; }
  style_step() { [ "$st_on" = 1 ] && printf '%s→%s %s\n' "$st_wait" "$st_reset" "$1" || :; }
  # style_ask QUESTION HINT: `? Question? (y/N) ` without a newline; plain: `Question? [y/N] `.
  style_ask() {
    if [ "$st_on" = 1 ]; then
      printf '%s?%s %s%s%s %s(%s)%s ' "$st_wait" "$st_reset" "$st_bold" "$1" "$st_reset" "$st_label" "$2" "$st_reset"
    else
      printf '%s [%s] ' "$1" "$2"
    fi
  }
  # say_next FD TEXT: a next action on FD, `→ TEXT` styled or `-> TEXT` plain. Later lines of
  # TEXT are indented under the action text, two columns styled and three plain.
  say_next() {
    if { [ "$1" = 1 ] && [ "$st_on" = 1 ]; } || { [ "$1" = 2 ] && [ "$se_on" = 1 ]; }; then
      if [ "$1" = 1 ]; then n_mark="$st_wait→$st_reset"; else n_mark="$se_wait→$se_reset"; fi
      n_indent='  '
    else
      n_mark='->' n_indent='   '
    fi
    printf '%s\n' "$2" | {
      IFS= read -r n_line
      printf '%s %s\n' "$n_mark" "$n_line"
      while IFS= read -r n_line; do printf '%s%s\n' "$n_indent" "$n_line"; done
    } >&"$1"
  }
  # say_done TEXT: a result on stdout, `✓ TEXT` with a bold headline, or the bare words.
  say_done() {
    if [ "$st_on" = 1 ]; then
      printf '%s✓%s %s%s%s\n' "$st_good" "$st_reset" "$st_bold" "$1" "$st_reset"
    else
      printf '%s\n' "$1"
    fi
  }
  # fail TEXT [NEXT [STATUS]]: stop with `✗ TEXT` on stderr (the bare words when plain), a
  # blank line and the next action when one is known, then exit STATUS (default 1).
  fail() {
    progress_stop
    if [ "$se_on" = 1 ]; then
      printf '%s✗%s %s%s%s\n' "$se_fail" "$se_reset" "$se_bold" "$1" "$se_reset" >&2
    else
      printf '%s\n' "$1" >&2
    fi
    if [ -n "${2:-}" ]; then
      printf '\n' >&2
      say_next 2 "$2"
    fi
    exit "${3:-$fail_status}"
  }
  # progress_start TEXT / progress_stop: the one progress line for long work, on stderr only.
  # When both streams are styled terminals outside CI it waits 300 ms, then cycles `→ TEXT.`,
  # `..`, `...` until stopped and is cleared before the result prints. Otherwise, outside CI,
  # one static `-> TEXT...` line; CI prints none.
  progress_pid=''
  progress_start() {
    if [ "$st_on" = 1 ] && [ "$se_on" = 1 ] && [ -z "${CI:-}" ]; then
      (
        trap 'exit 0' TERM
        sleep 0.3 2>/dev/null || sleep 1
        p_dots=.
        while :; do
          printf '\r\033[K%s→%s %s%s' "$se_wait" "$se_reset" "$1" "$p_dots" >&2
          case "$p_dots" in ...) p_dots=. ;; *) p_dots="$p_dots." ;; esac
          sleep 0.3 2>/dev/null || sleep 1
        done
      ) &
      progress_pid=$!
    elif [ -z "${CI:-}" ]; then
      printf -- '-> %s...\n' "$1" >&2
    fi
  }
  progress_stop() {
    [ -n "$progress_pid" ] || return 0
    kill "$progress_pid" 2>/dev/null || :
    wait "$progress_pid" 2>/dev/null || :
    progress_pid=''
    printf '\r\033[K' >&2
  }
  style_init

  default_origin="https://infraternal.com"
  origin="${INFRATERNAL_RELEASE_ORIGIN:-$default_origin}"
  [ "$root_install" = 0 ] || origin="$root_origin"

  usage() {
    printf 'usage: install.sh [--channel stable|edge] [--dir ABSOLUTE_PATH | --join HTTPS_ORIGIN [--root]]\n' >&2
    exit 2
  }

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --channel)
        [ "$#" -ge 2 ] || usage
        channel="$2"
        shift 2
        ;;
      --channel=*)
        channel="${1#--channel=}"
        shift
        ;;
      --join)
        [ "$#" -ge 2 ] && [ "$join" -eq 0 ] || usage
        join=1
        server="$2"
        shift 2
        ;;
      --root)
        root=1
        shift
        ;;
      --dir)
        [ "$#" -ge 2 ] || usage
        dir="$2"
        shift 2
        ;;
      --dir=*)
        dir="${1#--dir=}"
        shift
        ;;
      -h|--help)
        usage
        ;;
      *)
        printf 'unknown option: %s\n' "$1" >&2
        usage
        ;;
    esac
  done

  case "$channel" in
    stable|edge) ;;
    *)
      printf 'invalid channel "%s" (expected stable or edge)\n' "$channel" >&2
      exit 2
      ;;
  esac

  # Check the system tools before using them. A shell function is not a tool.
  require_tools() {
    for tool do
      tool_path="$(command -v "$tool" 2>/dev/null || true)"
      case "$tool_path" in
        /*) [ -x "$tool_path" ] && continue ;;
      esac
      fail "This system is missing a required tool: $tool" \
        "Install $tool with your package manager, then run the installer again"
    done
  }
  require_tools awk cat chmod cmp curl find fold mktemp mv rm sed ssh-keygen tr uname wc

  # The account trusted besides uid 0 to own the install folder and everything above it, and
  # the owner root's step gives the files. Tests point both at their own account, so the
  # root step runs without sudo; production is always root.
  root_uid=0 root_gid=0

  # path_state PATH: `missing`, or `UID MODE LINKS TYPE` of PATH itself (LINKS is its hard
  # link count); a link is never followed. path_fields splits that into c_uid, c_mode,
  # c_links and c_type.
  path_state() {
    if [ -e "$1" ] || [ -L "$1" ]; then
      stat -c '%u %a %h %F' -- "$1"
    else
      printf 'missing\n'
    fi
  }
  path_fields() {
    c_uid="${1%% *}" c_type="${1#* }"
    c_mode="${c_type%% *}" c_type="${c_type#* }"
    c_links="${c_type%% *}" c_type="${c_type#* }"
  }

  # check_install_dir: refuse an install folder that anyone but root could change, before
  # anything is downloaded. It is the rule `server init --system` holds the folder of the
  # program it installs to (trusted_program.rs): every folder from `/` down is a real folder
  # (no link) owned by root; the folders above the install folder's parent may be written
  # only by root, unless sticky like /tmp; the parent, the install folder and everything
  # inside it not by group or others at all, sticky or not, with no link or special file
  # inside. The parent is held to the strict rule because root works in it: the lock, the
  # staging folder, the old release and both renames of the switch happen there, and in a
  # folder others can write (even a sticky one such as /tmp) another account could put its
  # own folder at the install path between the renames. Missing folders are listed
  # in `dir_missing`, top first, for root's step to create; only the parts below the
  # deepest existing folder can be missing, so nobody else can create them first.
  check_install_dir() {
    dir_missing=''
    c_path='' c_rest="${dir#/}"
    c_next=/
    c_strict_parent="${dir%/*}"
    c_strict_parent="${c_strict_parent:-/}"
    while :; do
      c_state="$(path_state "$c_next")" ||
        fail "Could not inspect $c_next" "Run the installer again, or pass --dir with another folder"
      if [ "$c_state" = missing ]; then
        dir_missing="$dir_missing $c_next"
      else
        [ -z "$dir_missing" ] || fail "Could not inspect $c_next" "Run the installer again"
        path_fields "$c_state"
        if [ "$c_type" != directory ]; then
          fail "$c_next is not a folder (it is a $c_type), so the install folder is not one only root can change" \
            "Pass --dir with a folder only root can change, such as /opt/infraternal"
        fi
        c_open=$(( 0$c_mode & 022 ))
        if [ "$c_next" = "$dir" ] || [ "$c_next" = "$c_strict_parent" ]; then
          c_sticky=0
        else
          c_sticky=$(( 0$c_mode & 01000 ))
        fi
        if { [ "$c_uid" != 0 ] && [ "$c_uid" != "$root_uid" ]; } || { [ "$c_open" != 0 ] && [ "$c_sticky" = 0 ]; }; then
          fail "$c_next can be changed by an account other than root, so root must not run a program from it" \
            "Pass --dir with a folder only root can change, such as /opt/infraternal"
        fi
      fi
      [ -n "$c_rest" ] || break
      c_path="$c_path/${c_rest%%/*}"
      case "$c_rest" in */*) c_rest="${c_rest#*/}" ;; *) c_rest='' ;; esac
      c_next="$c_path"
    done
    [ -n "$dir_missing" ] || check_release_folder "$dir"
  }

  # The fixed ownership record this installer writes inside every release folder it publishes.
  # It is not a signed release name and never enters SHA256SUMS or the six-file check.
  release_marker=infraternal-install-owner
  # check_release_folder DIR [part]: refuse DIR unless it is a release folder this installer wrote:
  # DIR itself a real folder (not a link) owned by root and closed to writes by others, carrying
  # the ownership marker `$release_marker` as a plain root file, and in it only the release names
  # (the files `server init` seeds root's release folder from) plus that marker, each a plain file
  # (no folder, link or anything else) with one name only (a hard link to a root file elsewhere
  # would let that file be replaced or removed with the folder), owned by root and closed to
  # writes by others, and all six release names. With `part`, some release names may be missing
  # (what an interrupted removal leaves); c_complete says whether all six are there. Installing
  # replaces the whole folder, so anything else in it would be lost; an empty folder or a folder
  # without the marker is refused too, because a clean system folder such as /usr/local/bin is
  # empty and would become a release folder on PATH. Every inspection that fails refuses: a
  # folder this run cannot read holds nothing it can vouch for.
  check_release_folder() {
    c_next_action="Choose a folder that does not exist yet, such as /opt/infraternal; the installer creates it"
    c_state="$(path_state "$1")" || fail "Could not inspect $1" "$c_next_action"
    path_fields "$c_state"
    [ "$c_type" = directory ] || fail "$1 is not a folder (it is a $c_type)" "$c_next_action"
    if { [ "$c_uid" != 0 ] && [ "$c_uid" != "$root_uid" ]; } || [ "$(( 0$c_mode & 022 ))" != 0 ]; then
      fail "$1 can be changed by an account other than root" "$c_next_action"
    fi
    [ -r "$1" ] && [ -x "$1" ] || fail "Could not read $1" "$c_next_action"
    c_count=0 c_marker=0
    for c_entry in "$1"/* "$1"/.[!.]* "$1"/..?*; do
      [ -e "$c_entry" ] || [ -L "$c_entry" ] || continue
      c_release_file=1
      case "${c_entry##*/}" in
        SHA256SUMS|SHA256SUMS.sig|SHA256SUMS.csig|VERSION|infraternal-web.tar|infraternal) ;;
        "$release_marker") c_release_file=0 c_marker=1 ;;
        *) fail "$1 is not an infraternal release folder: it holds ${c_entry##*/}" "$c_next_action" ;;
      esac
      c_state="$(path_state "$c_entry")" || fail "Could not inspect $c_entry" "$c_next_action"
      path_fields "$c_state"
      if [ "$c_type" != 'regular file' ] && [ "$c_type" != 'regular empty file' ] || [ "$c_links" != 1 ] ||
         { [ "$c_uid" != 0 ] && [ "$c_uid" != "$root_uid" ]; } || [ "$(( 0$c_mode & 022 ))" != 0 ]; then
        fail "$c_entry is not a plain release file only root can change" "$c_next_action"
      fi
      if [ "$c_release_file" = 1 ]; then c_count=$((c_count + 1)); fi
    done
    if [ "$c_marker" != 1 ]; then
      fail "$1 was not installed by this installer (it has no $release_marker marker)" "$c_next_action"
    fi
    # Names in a folder are distinct, so six release names are the whole release.
    c_complete=0
    [ "$c_count" != 6 ] || c_complete=1
    if [ "$c_complete" = 0 ] && [ "${2:-}" != part ]; then
      fail "$1 already exists and holds no complete infraternal release ($c_count of its 6 files)" "$c_next_action"
    fi
  }

  # The file a root step writes into its own staging folder, so a later run knows the folder
  # is the installer's work and may remove it.
  stage_marker=infraternal-install-stage
  # is_stage DIR: true when DIR is a staging folder this installer made: a real folder (not
  # a link), owned by root and closed to group and others, holding the marker as a plain
  # file of root's. Nothing is followed and nothing is changed.
  is_stage() {
    c_state="$(path_state "$1")" || return 1
    path_fields "$c_state"
    [ "$c_type" = directory ] && { [ "$c_uid" = 0 ] || [ "$c_uid" = "$root_uid" ]; } &&
      [ "$(( 0$c_mode & 077 ))" = 0 ] || return 1
    c_state="$(path_state "$1/$stage_marker")" || return 1
    path_fields "$c_state"
    { [ "$c_type" = 'regular empty file' ] || [ "$c_type" = 'regular file' ]; } &&
      { [ "$c_uid" = 0 ] || [ "$c_uid" = "$root_uid" ]; }
  }

  # remove_stage DIR: remove a staging folder, its marker last, so a removal that stops part
  # way leaves a folder the next run still knows as the installer's and clears. Returns
  # false, with the marker still there, when anything inside could not be removed.
  remove_stage() {
    for c_part in "$1"/* "$1"/.[!.]* "$1"/..?*; do
      [ -e "$c_part" ] || [ -L "$c_part" ] || continue
      [ "$c_part" != "$1/$stage_marker" ] || continue
      rm -rf -- "$c_part" 2>/dev/null || return 1
    done
    rm -f -- "$1/$stage_marker" && rmdir -- "$1"
  }

  # remove_private_dir DIR: remove a non-root private work folder without following a link at DIR.
  # POSIX test only (Mac join reaches this, where stat has no GNU -c): DIR must be a real folder
  # owned by this account (mktemp under umask 077 made it 0700); then step into it with cd -P
  # and require pwd -P to be the canonical parent path before touching entries, so a swapped
  # symlink can never make the globs walk someone else's folder. Handles the /tmp work folder and
  # the Linux join folder under HOME. Returns false and removes nothing when DIR is not ours.
  remove_private_dir() {
    case "$1" in
      /tmp/infraternal-install.??????) c_parent=/tmp ;;
      */infraternal.??????) c_parent="${1%/*}" ;;
      *) return 1 ;;
    esac
    # shellcheck disable=SC3067 # -O is supported by dash, bash and BSD sh; the Mac join cannot use stat
    [ -d "$1" ] && [ ! -L "$1" ] && [ -O "$1" ] || return 1
    c_real_parent="$(cd -P -- "$c_parent" 2>/dev/null && pwd -P)" || return 1
    (
      cd -P -- "$1" 2>/dev/null || exit 1
      [ "$(pwd -P)" = "$c_real_parent/${1##*/}" ] || exit 1
      for c_part in * .[!.]* ..?*; do
        [ -e "$c_part" ] || [ -L "$c_part" ] || continue
        rm -rf -- "$c_part" 2>/dev/null || exit 1
      done
    ) || return 1
    rmdir -- "$1" 2>/dev/null
  }

  # Only a bare host and optional port may reach curl, the CLI or terminal output.
  # HTTP is only for the installer test mirror on IPv4 loopback.
  valid_origin() {
    printf '%s\n' "$1" | awk -v allow_loopback="$2" '
      NR == 1 {
        if ($0 ~ /^https:\/\//) {
          host = substr($0, 9)
        } else if (allow_loopback && $0 ~ /^http:\/\/127\.0\.0\.1:[0-9]+\/?$/) {
          host = substr($0, 8)
        } else {
          next
        }
        sub(/\/$/, "", host)
        if (host !~ /^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*\])(:[0-9]+)?$/) next
        if (match(host, /:[0-9]+$/)) {
          port = substr(host, RSTART + 1)
          if (length(port) > 5 || port + 0 < 1 || port + 0 > 65535) next
          host = substr(host, 1, RSTART - 1)
        }
        if (host !~ /^\[/) {
          sub(/\.$/, "", host)
          if (length(host) > 253) next
          count = split(host, labels, /\./)
          if (count == 0) next
          for (i = 1; i <= count; i++) {
            if (length(labels[i]) > 63 || labels[i] !~ /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$/) next
          }
        }
        valid = 1
      }
      END { exit(NR != 1 || !valid) }
    '
  }

  valid_origin "$origin" 1 || { printf 'invalid release origin\n' >&2; exit 2; }
  origin="${origin%/}"
  curl_proto="=https"
  case "$origin" in
    http://127.0.0.1:*) curl_proto="=http" ;;
  esac
  if [ "$origin" != "$default_origin" ] && [ "$root_install" = 0 ]; then
    printf 'Using release origin: %s\n' "$origin" >&2
  fi

  # Only a Mac join has a system mode (`--root`).
  [ "$root" -eq 0 ] || [ "$join" -eq 1 ] || usage
  os="$(uname -s)"
  arch="$(uname -m)"
  if [ "$join" -eq 1 ]; then
    [ -z "$dir" ] || usage
    if [ "$os" = Darwin ]; then
      # Rosetta reports x86_64 in a translated shell on Apple silicon.
      if [ "$arch" != arm64 ] &&
         [ "$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null || true)" != 1 ]; then
        printf 'Adding a Mac with this command requires Apple silicon.\n' >&2
        exit 1
      fi
      require_tools id shasum /usr/bin/ditto /usr/bin/codesign /usr/sbin/spctl
      [ "$(id -u)" != 0 ] || { printf 'Run this command as your Mac account without sudo.\n' >&2; exit 1; }
      valid_origin "$server" 0 || { printf 'Use an HTTPS server address without a path.\n' >&2; exit 2; }
      # An Apple team ID is ten capital letters or digits. Anything else would
      # change the signing requirement below, so stop before any download.
      # awk in the C locale, so a letter range never follows the user's collation.
      if ! printf '%s\n' "$apple_team" |
        LC_ALL=C awk 'length($0) == 10 && $0 !~ /[^A-Z0-9]/ { ok = 1 } END { exit(!ok) }'; then
        printf 'This installer cannot check who signed the Mac programs. Use the command from the Add devices screen.\n' >&2
        exit 1
      fi
      server="${server%/}"
      payload=infraternal-macos-arm64.zip
      web_payload=''
      hash_tool=shasum
    elif [ "$os" = Linux ]; then
      [ "$root" -eq 0 ] || usage
      case "$arch" in
        x86_64) payload=infraternal-x86_64-musl ;;
        aarch64|arm64) payload=infraternal-aarch64-musl ;;
        *) fail "Joining this Linux device needs x86_64 or aarch64, not $arch" \
             "Run the installer on an x86-64 or aarch64 Linux device" ;;
      esac
      require_tools id sha256sum stat
      [ "$(id -u)" != 0 ] || { printf 'Run this command as your Linux account without sudo.\n' >&2; exit 1; }
      valid_origin "$server" 0 || { printf 'Use an HTTPS server address without a path.\n' >&2; exit 2; }
      server="${server%/}"
      web_payload=''
      hash_tool=sha256sum
    else
      fail "Joining this device needs Linux or an Apple silicon Mac" \
        "Run the installer on the Linux device you want to join"
    fi
  else
    if [ "$os" != Linux ] || [ "$arch" != x86_64 ]; then
      # Only an x86-64 Linux server image is published; the other musl builds are payloads
      # for devices that join, not servers.
      fail "This device is $os $arch; the server runs only on Linux x86-64 (x86_64)" \
        "Run the installer on a Linux x86-64 device"
    fi
    require_tools id sha256sum stat
    dir="${dir:-/opt/infraternal}"
    # A plain absolute path of simple names: safe to print inside a command, to pass to
    # root's step and to quote nowhere. No `.` or `..` part, no hidden part, no doubled or
    # trailing slash, and not `/` itself.
    printf '%s\n' "$dir" | awk 'NR == 1 && length($0) <= 200 && /^(\/[A-Za-z0-9_][A-Za-z0-9._-]*)+$/ { ok = 1 } END { exit(NR != 1 || !ok) }' ||
      fail "The install folder must be an absolute path of plain names: $dir" \
        "Pass --dir with a path such as /opt/infraternal"
    check_install_dir
    payload=infraternal
    web_payload=infraternal-web.tar
    hash_tool=sha256sum
  fi
  # install_as_root: run the root step (the same program text with --root-install), as
  # this process when it already is root, else through sudo; then print the next steps
  # and exit. Root's own failures exit 3 after saying why, so they end here quietly.
  install_as_root() {
    root_status=0
    if [ "$(id -u)" = "$root_uid" ]; then
      as_root=''
      /bin/sh -c "$installer_program
main \"\$@\"" sh --root-install "$st_on" "$se_on" "$color_true" "$color_light" "${CI:+1}" "$channel" "$dir" "$origin" || root_status=$?
    else
      as_root='sudo '
      require_tools sudo
      say_next 2 "Installing into $dir needs root; sudo may ask for your password"
      sudo -- /bin/sh -c "$installer_program
main \"\$@\"" sh --root-install "$st_on" "$se_on" "$color_true" "$color_light" "${CI:+1}" "$channel" "$dir" "$origin" || root_status=$?
    fi
    case "$root_status" in
      0) ;;
      3) exit 1 ;;
      *) fail "Could not install into $dir as root" \
           "Run the installer again in a terminal where sudo can ask for your password, or as root" ;;
    esac
  # The next step: the `server init` line with every option a working server needs
  # today. The values only the person knows stay as <placeholders>; a pasted placeholder
  # is a shell syntax error, never a wrong setting. Why each option is there:
  #   --system             the unprivileged system service (D436), seeded from $dir
  #   --public-origin      the HTTPS address browsers and devices use (#1053)
  #   --tls-cert/--tls-key the server refuses to start without TLS or a trusted proxy
  #   --host-firewall-allow  sudo drops SSH_CONNECTION, so init cannot see the SSH
  #                        session and refuses without an explicit TCP rule for sshd
  # No --remote-listen: devices join and connect through the web port (Q15, #1053); a
  # direct device port is an optional speed-up the person adds on purpose.
  # No --listen: port 443 belongs to the edge (D537) and the server never binds it. The
  # server keeps its default local listener, 127.0.0.1:7443, and still ends TLS itself; a
  # reverse proxy in front passes TCP 443 through to it by name, without decrypting.
  # The SSH port comes from this session when there is one; sshd's usual 22 otherwise.
  ssh_port="$(printf '%s\n' "${SSH_CONNECTION:-}" | awk 'NR == 1 && NF == 4 && $4 ~ /^[0-9]+$/ && $4 + 0 > 0 && $4 + 0 < 65536 { p = $4 + 0 } END { print (p ? p : 22) }')"
  init_line="${as_root}$dir/infraternal server init --system \\
  --public-origin https://<domain> \\
  --tls-cert <certificate.pem> --tls-key <key.pem> \\
  --host-firewall-allow '*,*,tcp,$ssh_port' \\
  --host-firewall-allow '*,*,tcp,443'"

  printf '\n'
  style_pair 11 Program "$dir/infraternal" path
  style_pair 11 'Web app' "$dir/infraternal-web.tar" path
  style_pair 11 Checked "SHA256SUMS.sig, then each file against SHA256SUMS"
  style_pair 11 'Init checks' "SHA256SUMS.csig, before it uses this release"
  printf '\n'
  say_next 1 "Set up the server with this command. Replace each <...> with your own value,
and add --dry-run first to see the plan:"
  printf '\n'
  printf '%s\n' "$init_line" | while IFS= read -r init_part; do
    printf '    %s%s%s\n' "$st_bold" "$init_part" "$st_reset"
  done
  printf '\n'
  say_next 1 "The server listens on 127.0.0.1:7443. A reverse proxy in front must pass TCP
port 443 through to it by name, without decrypting; the second --host-firewall-allow
opens port 443 for it"
  say_next 1 "--host-firewall-allow keeps sshd's port $ssh_port open; change $ssh_port if sshd
listens on another port"
    exit 0
  }

  # Already root: go straight to the root step. The person's quick checks would download
  # the channel pointer into a folder under TMPDIR, which root inherits and another account
  # may control; root writing there could follow a link someone put in its place. As root
  # there is no password to ask for, so there is nothing to fail fast before, and the root
  # step does every check itself in its own staging.
  if [ "$join" -eq 0 ] && [ "$root_install" = 0 ] && [ "$(id -u)" = "$root_uid" ]; then
    install_as_root
  fi
  umask 077
  staging='' created_parents='' published=0 locked=0 switching=0 dir_validated='' dir_id=''
  # One fixed, root-owned lock for every server install: /run is a root-owned runtime folder on
  # Linux, not writable by others and cleared at reboot. A lock beside each target would let
  # nested targets such as outer and outer/child run at once and delete each other's release.
  lock=/run/infraternal-install.lock
  # shellcheck disable=SC2329 # run by the EXIT trap below
  cleanup() {
    progress_stop
    c_unresolved=0
    # Stopped between the two renames of the switch: put the old release back. If that move
    # fails, or the target is no longer free for it, the switch is unresolved: keep the marked
    # staging with old/ inside so the next run can restore it instead of deleting the only copy.
    if [ "$switching" = 1 ]; then
      if [ -e "$staging/old" ] || [ -L "$staging/old" ]; then
        if [ ! -e "$dir" ] && [ ! -L "$dir" ] && mv -- "$staging/old" "$dir"; then
          switching=0
        else
          c_unresolved=1
        fi
      elif [ ! -e "$dir" ] && [ ! -L "$dir" ]; then
        c_unresolved=1
      fi
    fi
    if [ "$c_unresolved" = 1 ]; then
      say_next 2 "Could not put the old release back in $dir; it is kept in $staging/old"
      say_next 2 "Run the installer again to restore it, or remove $staging (sudo rm -r $staging)"
    elif [ "$root_install" = 1 ]; then
      [ -z "$staging" ] || remove_stage "$staging" ||
        say_next 2 "Could not remove $staging; the next install removes it"
    else
      [ -z "$staging" ] || remove_private_dir "$staging" || say_next 2 "Could not remove $staging"
    fi
    if [ "$published" = 0 ] && [ "$c_unresolved" = 0 ]; then
      for c_created in $created_parents; do rmdir -- "$c_created" 2>/dev/null || :; done
    fi
    [ "$locked" = 0 ] || rmdir -- "$lock" 2>/dev/null || :
    if [ "$c_unresolved" = 1 ]; then exit "$fail_status"; fi
  }
  trap cleanup 0
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  if [ "$root_install" = 1 ]; then
    [ "$(id -u)" = "$root_uid" ] ||
      fail "The root step of the installer must run as root" "Run the installer without --root-install"
    # One install at a time across every target, taken before any parent folder is created and
    # held through cleanup. mkdir either makes the lock folder or fails, never both; the trap
    # removes it, and a run that was killed leaves it for the next run to report until someone
    # who knows no install is running removes it.
    c_lock_parent="${lock%/*}"
    [ -d "$c_lock_parent" ] && [ ! -L "$c_lock_parent" ] ||
      fail "The install lock folder $c_lock_parent is missing or is not a folder" \
        "Run the installer on a Linux system with a root-owned /run folder"
    if ! mkdir -m 0700 -- "$lock" 2>/dev/null; then
      if [ -d "$lock" ] && [ ! -L "$lock" ]; then
        fail "Another install is running, or one was stopped before it finished" \
          "If no installer is running, remove $lock (sudo rmdir $lock),
then run the installer again"
      fi
      fail "Could not create the install lock $lock" \
        "Remove whatever is at $lock, or check that its folder is writable, then run the installer again"
    fi
    locked=1
    # The folders above the install folder that do not exist yet, root's and open to
    # reading, the way /opt is. The install folder itself appears only when it is published.
    # A failed install removes them again, deepest first (see cleanup).
    for c_missing in $dir_missing; do
      [ "$c_missing" != "$dir" ] || continue
      if ! { mkdir -m 0755 -- "$c_missing" && chown -- "$root_uid:$root_gid" "$c_missing"; }; then
        fail "Could not create $c_missing" "Run the installer again, or pass --dir with another folder"
      fi
      created_parents="$c_missing $created_parents"
    done
    # The folder first, before anything is written beside it: the parent must be one only
    # root can change (see check_install_dir) for the staging and the switch.
    check_install_dir
    # Root's private staging: made by root, mode 0700, beside the install folder so the
    # finished release moves into place by rename, and never under TMPDIR, which the
    # person controls. Every downloaded file lands in `release/` inside it, and an old
    # release this run takes away goes to `old/`, so the trap removes it with the staging.
    # The marker file says the folder is this installer's work, for the sweep below.
    c_parent="${dir%/*}"
    stage_prefix="${c_parent:-}/.${dir##*/}.stage."
    staging="$(mktemp -d "${stage_prefix}XXXXXX")" ||
      fail "Could not make a private work folder beside $dir" "Run the installer again"
    : > "$staging/$stage_marker"
    # A killed run left its staging behind: under the lock nothing else uses one. Only a
    # folder this installer made is removed (a real folder, root's and closed to others,
    # holding the marker as a plain root file); anything else with a similar name is left.
    for c_stale in "$stage_prefix"*; do
      [ "$c_stale" != "$staging" ] || continue
      # Only this folder's own names: the prefix and the six letters or digits mktemp put
      # in place of XXXXXX. A folder named like this one plus more (the staging of an
      # install into $dir.stage.something, under its own lock) is not ours to touch.
      case "${c_stale#"$stage_prefix"}" in
        [A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9]) ;;
        *) continue ;;
      esac
      is_stage "$c_stale" || continue
      # A run killed between the two renames of the switch left the old release in its
      # staging as old/ and no $dir: put it back before clearing that staging. The old
      # release only ever sits inside the installer's own marked staging, so no folder
      # beside $dir (such as $dir.previous, which can be another install) is ever taken.
      if [ ! -e "$dir" ] && [ ! -L "$dir" ] && { [ -e "$c_stale/old" ] || [ -L "$c_stale/old" ]; }; then
        check_release_folder "$c_stale/old" part
        if [ "$c_complete" != 1 ]; then
          fail "$dir is missing and the release an install was switching from, in $c_stale/old, is not whole" \
            "Look at $c_stale, then remove it (sudo rm -r $c_stale) and run the installer again"
        fi
        mv -- "$c_stale/old" "$dir"
        say_next 2 "Restored $dir, which an install stopped while it switched releases"
      fi
      remove_stage "$c_stale" || say_next 2 "Could not remove $c_stale; the next install tries again"
    done
    # The folder again, under the lock: this is the state root acts on. Record whether it was
    # absent or a marked release so the switch can refuse any change made during the download.
    check_install_dir
    dir_validated=absent dir_id=''
    if [ -e "$dir" ] || [ -L "$dir" ]; then
      dir_validated=present
      dir_id="$(stat -c '%d %i' -- "$dir")" ||
        fail "Could not inspect $dir" "Run the installer again"
    fi
    release_dir="$staging/release"
    mkdir -- "$release_dir"
  else
    if [ "$join" -eq 1 ] && [ "$os" = Linux ]; then
      # up's trusted_image walks every folder from / down through pinned::walk_owned, and
      # pinned::checked_owned refuses a folder with group or other write bits (st_mode & 0o022)
      # or an owner other than root or this account. /tmp is mode 1777 even with the sticky bit,
      # so a program under /tmp would be refused. Resolve HOME and walk every folder up to /
      # before making the private folder or downloading anything, so neither a TOCTOU swap in a
      # shared parent nor a late refusal from up can happen. Linux-only branch: GNU stat -c is
      # never reached by macOS.
      [ -n "${HOME:-}" ] && [ -d "$HOME" ] && [ -w "$HOME" ] ||
        fail "Joining a Linux device needs a writable home folder for its private work folder" \
          "Run the installer as your account with HOME set to your home folder"
      home_nl='
'
      case "$HOME" in
        *"$home_nl"*)
          fail "HOME contains a line break, so the installer cannot use it safely" \
            "Set HOME to a plain folder path and run the installer again"
          ;;
      esac
      home_real="$(cd -P -- "$HOME" 2>/dev/null && pwd -P && printf x)" ||
        fail "Could not resolve your home folder: $HOME" \
          "Run the installer as your account with HOME set to your home folder"
      home_real="${home_real%?}"
      home_real="${home_real%"$home_nl"}"
      case "$home_real" in
        /*) ;;
        *)
          fail "Could not resolve your home folder to an absolute path: $HOME" \
            "Run the installer as your account with HOME set to your home folder"
          ;;
      esac
      case "$home_real" in
        *"$home_nl"*)
          fail "Your resolved home folder contains a line break, so the installer cannot use it safely" \
            "Set HOME to a plain folder path and run the installer again"
          ;;
      esac
      my_uid="$(id -u)" ||
        fail "Could not read your account id" "Run the installer again"
      walk="$home_real"
      while :; do
        w_info="$(stat -c '%u %a %F' -- "$walk" 2>/dev/null)" ||
          fail "Could not inspect $walk before downloading" "Run the installer again"
        w_uid="${w_info%% *}"
        w_rest="${w_info#* }"
        w_mode="${w_rest%% *}"
        w_type="${w_rest#* }"
        case "$w_uid" in
          ''|*[!0-9]*)
            fail "Could not inspect $walk before downloading" "Run the installer again"
            ;;
        esac
        case "$w_mode" in
          ''|*[!0-7]*)
            fail "Could not inspect $walk before downloading" "Run the installer again"
            ;;
        esac
        if [ "$w_type" != "directory" ]; then
          fail "$walk is not a folder, so the installer stops before it downloads anything" \
            "Set HOME to a private folder you own and run the installer again"
        fi
        if [ "$w_uid" != 0 ] && [ "$w_uid" != "$my_uid" ]; then
          fail "$walk is owned by another account, so the installer stops before it downloads anything" \
            "Set HOME under folders owned by root or your account and run the installer again"
        fi
        if [ $(( 0$w_mode & 022 )) -ne 0 ]; then
          fail "Another account can change $walk (mode $w_mode), so the installer stops before it downloads anything" \
            "Remove group and other write permissions on $walk (chmod go-w $walk) and run the installer again"
        fi
        [ "$walk" = / ] && break
        walk="${walk%/*}"
        [ -n "$walk" ] || walk=/
      done
      staging="$(mktemp -d "$home_real/infraternal.XXXXXX")" ||
        fail "Could not make a private work folder in $home_real" "Run the installer again"
    else
      # The person's preflight and the Mac join write only under /tmp when it is a writable sticky
      # folder root owns (the same check as the script text capture), never under the inherited
      # TMPDIR, where another account could replace the staging folder with a link.
      [ -w /tmp/ ] && [ "$(find /tmp/ -prune -type d -user 0 -perm -1000)" = /tmp/ ] || {
        fail "The installer needs /tmp to be a sticky folder owned by root." \
          "Run the installer on a system with a root-owned sticky /tmp"
      }
      staging="$(mktemp -d /tmp/infraternal-install.XXXXXX)" ||
        fail "Could not make a private work folder under /tmp" "Run the installer again"
    fi
    release_dir="$staging"
  fi

  # Embedded release signing public keys from release/allowed_signers (D184, D224). Written
  # with printf, not a here-document: a shell may put a here-document in a temporary file
  # under TMPDIR and read it back by name, where another account could swap the keys.
  printf '%s\n' \
    'release@infraternal.com namespaces="infraternal-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFuyvevVswnws0hN+Ch12peOKEEivKh/FBTN7+SN59HE release-key-1' \
    'release@infraternal.com namespaces="infraternal-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKaaLYxFOfvYIE4SOReWCtfFPuygJh58hbWQGgUVk5Wk release-key-2-spare' \
    > "$staging/allowed_signers"

  fetch_bounded() {
    url="$1"
    dest="$2"
    max_bytes="$3"
    allow_missing="${4:-0}"
    if [ "$#" -ge 4 ]; then shift 4; else shift 3; fi
    status="$(curl -q --silent --show-error --location --proto "$curl_proto" --proto-redir "$curl_proto" --tlsv1.2 \
      --connect-timeout 10 --max-time 180 --max-filesize "$max_bytes" "$@" -o "$dest" -w '%{http_code}' "$url")" ||
      fail "Could not download $url" "Check the network connection and run the installer again"
    if [ "$allow_missing" = "1" ] && [ "$status" = "404" ]; then
      return 44
    fi
    if [ "$status" != "200" ]; then
      fail "Could not download $url (HTTP $status)" "Run the installer again later"
    fi
    size="$(wc -c < "$dest" | tr -d '[:space:]')"
    if [ "$size" -gt "$max_bytes" ]; then
      fail "The download is larger than a release file can be: $url" \
        "Nothing was installed. Run the installer again later"
    fi
  }

  # 1. Fetch the channel pointer (stable never falls back to edge).
  pointer_rc=0
  fetch_bounded "$origin/releases/channels/$channel.json" "$staging/pointer.json" 65536 1 \
    --dump-header "$staging/pointer.headers" || pointer_rc=$?
  if [ "$pointer_rc" -eq 44 ]; then
    if [ "$channel" = "stable" ]; then
      fail "There is no stable release yet" "Run the installer again after the first stable release, or pass --channel edge"
    fi
    fail "There is no edge release yet" "Run the installer again later"
  elif [ "$pointer_rc" -ne 0 ]; then
    exit 1
  fi

  # Read one plain ASCII string field. Every value used here is also validated
  # before use. Legacy clients also read this JSON object.
  pointer_field() {
    awk -v field="$1" '
      { raw = raw $0 "\n" }
      END {
        sub(/^[ \t\r\n]+/, "", raw)
        if (substr(raw, 1, 1) != "{") exit 1
        start = "\"" field "\"[ \t\r\n]*:[ \t\r\n]*\""
        pattern = start "[A-Za-z0-9._+/=-]*\""
        count = 0
        while (match(raw, pattern)) {
          count++
          value = substr(raw, RSTART, RLENGTH)
          sub("^" start, "", value)
          sub(/"$/, "", value)
          raw = substr(raw, RSTART + RLENGTH)
        }
        if (count != 1) exit 1
        print value
      }
    ' "$staging/pointer.json"
  }

  # 2. Check the signed channel selection before downloading its manifest.
  version="$(pointer_field version)" || {
    fail "The release pointer could not be read" "Nothing was installed. Run the installer again later"
  }

  if [ "$channel" = "stable" ]; then
    printf '%s\n' "$version" | awk 'length($0) <= 64 && /^[0-9]+\.[0-9]+\.[0-9]+$/ { ok = 1 } END { exit(ok ? 0 : 1) }' || {
      fail "The release pointer belongs to another channel" "Nothing was installed. Run the installer again later"
    }
  else
    printf '%s\n' "$version" | awk '/^edge-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z$/ { ok = 1 } END { exit(ok ? 0 : 1) }' || {
      fail "The release pointer belongs to another channel" "Nothing was installed. Run the installer again later"
    }
  fi

  # Curl includes the headers from redirects. Read exactly one signature from
  # the final response and ignore every earlier block.
  pointer_signature() {
    awk '
      { sub(/\r$/, "") }
      /^HTTP\// { count = 0; value = ""; next }
      tolower($0) ~ /^x-infraternal-channel-signature:/ {
        count++
        value = $0
        sub(/^[^:]*:[ \t]*/, "", value)
        sub(/[ \t]*$/, "", value)
      }
      END {
        if (count != 1) exit 1
        print value
      }
    ' "$staging/pointer.headers"
  }

  verify_pointer() {
    [ "$(pointer_field channel)" = "$channel" ] || return 1
    [ "$(wc -c < "$staging/pointer.headers")" -le 65536 ] || return 1
    signature="$(pointer_signature)" || return 1
    printf '%s\n' "$signature" | awk 'length($0) >= 80 && length($0) <= 512 && /^[A-Za-z0-9+\/]+=?=?$/ { ok = 1 } END { exit(!ok) }' || return 1
    {
      printf '%s\n' '-----BEGIN SSH SIGNATURE-----'
      printf '%s\n' "$signature" | fold -w 70
      printf '%s\n' '-----END SSH SIGNATURE-----'
    } > "$staging/pointer.sig"
    sed 's/namespaces="infraternal-release"/namespaces="infraternal-channel"/' \
      "$staging/allowed_signers" > "$staging/channel_signers"
    printf '%s\n%s\n' "$channel" "$version" | ssh-keygen -Y verify \
      -f "$staging/channel_signers" -I release@infraternal.com -n infraternal-channel \
      -s "$staging/pointer.sig" >/dev/null 2>&1
  }
  if ! verify_pointer; then
    fail "The channel pointer signature could not be verified" \
      "Nothing was installed. Run the installer again later; if it keeps failing,
do not trust this release source"
  fi

  # These are floors for fresh installs. Keep integer comparison exact even
  # for a stable version component with more digits than awk can represent.
  meets_floor() {
    if [ "$channel" = "edge" ]; then
      printf '%s\n' "$version" | awk '$0 >= "edge-20261129T000000Z" { ok = 1 } END { exit(!ok) }'
    else
      printf '%s\n' "$version" | awk -v minimum=0.1.0 '
        {
          split($0, got, /\./)
          split(minimum, want, /\./)
          for (i = 1; i <= 3; i++) {
            sub(/^0+/, "", got[i])
            sub(/^0+/, "", want[i])
            if (length(got[i]) != length(want[i])) exit(length(got[i]) < length(want[i]))
            if (got[i] != want[i]) exit(("v" got[i]) < ("v" want[i]))
          }
          exit 0
        }
      '
    fi
  }
  if ! meets_floor; then
    fail "The release is older than the minimum this installer supports" "Nothing was installed. Run the installer again later"
  fi

  # A server install continues as root. The person's run has checked the folder and the
  # signed pointer only to fail fast, before sudo asks for a password; root trusts none of
  # it and repeats every check on its own downloads (see the header).
  if [ "$join" -eq 0 ] && [ "$root_install" = 0 ]; then
    # (The person's checks are done; nothing they downloaded reaches root.)
    : person-checks-done
    install_as_root
  fi

  # 3. Fetch signed metadata and verify the OpenSSH signature.
  base="$origin/releases/$version"
  fetch_bounded "$base/SHA256SUMS" "$release_dir/SHA256SUMS" 65536
  fetch_bounded "$base/SHA256SUMS.sig" "$release_dir/SHA256SUMS.sig" 1024
  fetch_bounded "$base/VERSION" "$release_dir/VERSION" 128

  if ! ssh-keygen -Y verify -f "$staging/allowed_signers" -I release@infraternal.com \
      -n infraternal-release -s "$release_dir/SHA256SUMS.sig" < "$release_dir/SHA256SUMS" >/dev/null 2>&1; then
    fail "The release signature could not be verified" \
      "Nothing was installed. Run the installer again later; if it keeps failing,
do not trust this release source"
  fi

  # Read the signed digests for VERSION and the selected platform payload.
  digests="$(awk -v payload="$payload" -v web="$web_payload" '
    {
      if (NF != 2 || length($1) != 64 || $1 ~ /[^0-9a-f]/) exit 1
      if ($2 !~ /^[A-Za-z0-9_.\/-]+$/ || index($2, "..") || substr($2, 1, 1) == "/") exit 1
      if (seen[$2]++) exit 1
      digest[$2] = $1
    }
    END {
      if (!seen["VERSION"] || !seen[payload] || (web != "" && !seen[web])) exit 1
      print digest["VERSION"] " " digest[payload] " " (web != "" ? digest[web] : "-")
    }
  ' "$release_dir/SHA256SUMS")" || {
    fail "This release has no signed download for this platform" "Nothing was installed. Run the installer again later"
  }

  version_sha="${digests%% *}"
  binary_sha="${digests#* }"
  web_sha="${binary_sha#* }"
  binary_sha="${binary_sha%% *}"

  # Use each platform's native hash tool. Hash stdin so TMPDIR paths never
  # enter the checksum parser.
  check_digest() {
    if [ "$hash_tool" = shasum ]; then
      actual="$(shasum -a 256 < "$2")" || return 1
    else
      actual="$(sha256sum < "$2")" || return 1
    fi
    [ "${actual%% *}" = "$1" ]
  }

  # 5. Verify signed VERSION digest and exact match against the pointer version.
  if ! check_digest "$version_sha" "$release_dir/VERSION"; then
    fail "The signed VERSION file's checksum does not match" "Nothing was installed. Run the installer again later"
  fi
  if ! printf '%s\n' "$version" | cmp -s - "$release_dir/VERSION"; then
    fail "The signed VERSION does not match the release pointer" "Nothing was installed. Run the installer again later"
  fi

  # Verify and run all three macOS components as one release set. Up owns
  # the enrollment, the account lock, the LaunchAgent and rollback.
  join_mac() {
    style_step "Downloading $version for macOS on Apple silicon…"
    fetch_bounded "$base/$payload" "$staging/mac.zip" 134217728
    check_digest "$binary_sha" "$staging/mac.zip" || {
      printf 'Mac bundle checksum mismatch.\n' >&2
      return 1
    }
    /usr/bin/ditto -x -k "$staging/mac.zip" "$staging/mac"
    set -- "$staging/mac/infraternal-macos-arm64-$version-"*
    [ "$#" -eq 1 ] && [ -d "$1" ] && [ ! -L "$1" ] || {
      printf 'The Mac bundle layout is invalid.\n' >&2
      return 1
    }
    cli="$1/infraternal"
    helper="$1/infraternal-desktop-helper"
    app="$1/InfraternalCaptureHelper.app"
    # A Developer ID Application certificate of the publisher's own team: any
    # other Apple developer can also sign and notarize. Apple issues online
    # tickets for the two executables and a stapled ticket for the capture app.
    requirement="=anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"$apple_team\""
    if ! /usr/bin/codesign --verify --strict --check-notarization -R "$requirement" "$cli" "$helper" >/dev/null 2>&1 ||
       ! /usr/bin/codesign --verify --strict -R "$requirement" "$app" >/dev/null 2>&1 ||
       ! /usr/sbin/spctl --assess --type execute "$app" >/dev/null 2>&1; then
      printf 'macOS could not verify the signed and notarized bundle.\n' >&2
      return 1
    fi
    style_done "Verified $version for macOS on Apple silicon"
    if [ "$root" -eq 1 ]; then
      service='System service, runs before anyone logs in'
      install_path='/Library/Application Support/infraternal'
      administrator='Needed to install the system service'
    else
      service="Runs while you're logged in"
      # shellcheck disable=SC2088 # shown to the person, not expanded
      install_path='~/Library/Application Support/infraternal'
      administrator='Needed once to install the mesh helper'
    fi
    # Said before the consent prompt: a root agent opens person logins only where systemd can prove a
    # revoked login is gone (D354), so this Mac gets the mesh and no shells (#799).
    shells='None. A Mac added as root stays on the mesh only'
    if [ "$st_on" = 1 ]; then
      # The approved terminal look: bold heading, indented pairs, labels in the label tone.
      printf '\n'
      style_heading_link 'Add this Mac to ' "$server"
      printf '\n'
      style_pair 13 Platform 'macOS on Apple silicon'
      style_pair 13 Service "$service"
      style_pair 13 Release "$version ($channel)" bold
      style_pair 13 'Install path' "$install_path" path
      style_pair 13 Administrator "$administrator"
      [ "$root" -eq 1 ] && style_pair 13 Shells "$shells"
      style_pair 13 Approval 'Open the terminal link and use your passkey'
    else
      printf '\nAdd this Mac to %s\n' "$server"
      printf 'Platform       macOS on Apple silicon\n'
      printf 'Service        %s\n' "$service"
      printf 'Release        %s (%s)\n' "$version" "$channel"
      printf 'Install path   %s\n' "$install_path"
      printf 'Administrator  %s\n' "$administrator"
      [ "$root" -eq 1 ] && printf 'Shells         %s\n' "$shells"
      printf 'Approval       Open the terminal link and use your passkey\n'
    fi

    # A pipeline supplies the script on stdin. Give consent and the join its
    # controlling terminal so sudo, cancellation and the CLI prompts work.
    if ! ( : < /dev/tty ) 2>/dev/null || [ ! -t 1 ]; then
      printf 'Run this command in Terminal to continue.\n' >&2
      return 1
    fi
    printf '\n'
    style_ask 'Continue?' 'y/N'
    IFS= read -r answer < /dev/tty || answer=
    case "$answer" in
      y|Y|yes|YES) ;;
      *) printf 'Install cancelled.\n'; return 0 ;;
    esac
    # up asks for the administrator password itself, so the installer never runs as root.
    if [ "$root" -eq 1 ]; then
      INFRATERNAL_INSTALLER_JOIN=1 "$cli" up --system -- "$server" < /dev/tty
    else
      INFRATERNAL_INSTALLER_JOIN=1 "$cli" up -- "$server" < /dev/tty
    fi
  }

  # Linux join: verify the Ed25519-signed release (SHA256SUMS.sig, VERSION and payload digest;
  # SHA256SUMS.csig is held to its fixed 3373-byte length only, as nothing on the join path
  # verifies the post-quantum composite signature), put the verified program in the private folder
  # under HOME, and run it as the person; up asks for sudo itself.
  join_linux() {
    style_step "Downloading $version for Linux $arch…"
    fetch_bounded "$base/SHA256SUMS.csig" "$release_dir/SHA256SUMS.csig" 3373
    fetch_bounded "$base/$payload" "$release_dir/infraternal" 134217728
    csig_bytes="$(wc -c < "$release_dir/SHA256SUMS.csig" | tr -d ' ')"
    [ "$csig_bytes" = 3373 ] ||
      fail "The release's composite signature (SHA256SUMS.csig) is $csig_bytes bytes, not 3373" \
        "Nothing was installed. Run the installer again later"
    check_digest "$binary_sha" "$release_dir/infraternal" ||
      fail "The program's checksum does not match the signed list" "Nothing was installed. Run the installer again later"
    chmod 0755 -- "$release_dir/infraternal"
    style_done "Verified infraternal $version ($channel) for Linux $arch"
    # Keep the controlling terminal when there is one, so approval prompts and sudo can read it
    # even when the installer itself came through a pipe. On failure, point back to the install
    # command because cleanup removes the temporary program folder before exit.
    up_rc=0
    if ( : < /dev/tty ) 2>/dev/null; then
      "$release_dir/infraternal" up "$server" < /dev/tty || up_rc=$?
    else
      "$release_dir/infraternal" up "$server" || up_rc=$?
    fi
    if [ "$up_rc" -ne 0 ]; then
      say_next 2 "Run the same install command again"
      return "$up_rc"
    fi
  }

  if [ "$join" -eq 1 ]; then
    if [ "$os" = Darwin ]; then
      join_mac
    else
      join_linux
    fi
    exit
  fi

  # 6. Root only, from here on: download the rest of the release into root's staging and
  # check it against the signed list checked above, all in files only root can change.
  # The composite signature (SHA256SUMS.csig) covers the same list; a shell cannot check
  # it, so the program checks it when `server init` seeds root's release folder from the
  # install folder (release_install.rs), and refuses to seed a release it does not pass.
  # Here it is held to its one fixed length, so a cut-off download never gets that far.
  progress_start "Downloading infraternal $version for Linux x86-64"
  fetch_bounded "$base/SHA256SUMS.csig" "$release_dir/SHA256SUMS.csig" 3373
  fetch_bounded "$base/infraternal" "$release_dir/infraternal" 134217728
  fetch_bounded "$base/infraternal-web.tar" "$release_dir/infraternal-web.tar" 67108864
  progress_stop
  csig_bytes="$(wc -c < "$release_dir/SHA256SUMS.csig" | tr -d ' ')"
  [ "$csig_bytes" = 3373 ] ||
    fail "The release's composite signature (SHA256SUMS.csig) is $csig_bytes bytes, not 3373" \
      "Nothing was installed. Run the installer again later"
  check_digest "$binary_sha" "$release_dir/infraternal" ||
    fail "The program's checksum does not match the signed list" "Nothing was installed. Run the installer again later"
  check_digest "$web_sha" "$release_dir/infraternal-web.tar" ||
    fail "The web app's checksum does not match the signed list" "Nothing was installed. Run the installer again later"
  say_done "Verified infraternal $version ($channel) for Linux x86-64"

  # 7. Publish. Every file is root's and closed to writes by others; only the program runs.
  # The fixed marker is this installer's ownership record, written after the signed files
  # are verified; SHA256SUMS never lists it and server init copies only the six allowlisted names.
  : > "$release_dir/$release_marker"
  for name in SHA256SUMS SHA256SUMS.sig SHA256SUMS.csig VERSION infraternal-web.tar infraternal "$release_marker"; do
    chown -- "$root_uid:$root_gid" "$release_dir/$name"
    chmod 0644 -- "$release_dir/$name"
  done
  chmod 0755 -- "$release_dir/infraternal"
  chmod 0755 -- "$release_dir"
  chown -- "$root_uid:$root_gid" "$release_dir"
  # The destination must still be what this run validated before it downloaded: absent, or the
  # same marked release folder. Anything that appeared or changed in the meantime is refused
  # and preserved instead of being moved away or overwritten.
  if [ "$dir_validated" = absent ]; then
    [ ! -e "$dir" ] && [ ! -L "$dir" ] ||
      fail "$dir appeared while the installer was running; nothing was replaced" \
        "Move it aside or pass --dir with another folder, then run the installer again"
  else
    check_install_dir
    [ -e "$dir" ] && [ ! -L "$dir" ] ||
      fail "$dir changed while the installer was running; nothing was replaced" \
        "Run the installer again, or pass --dir with another folder"
    [ "$(stat -c '%d %i' -- "$dir")" = "$dir_id" ] ||
      fail "$dir changed while the installer was running; nothing was replaced" \
        "Run the installer again, or pass --dir with another folder"
  fi
  # The switch: the whole verified folder replaces the old one in two renames, under the
  # lock, so a reader sees the old release or the new one, never a mix. The old release
  # moves into this run's marked staging as old/, which the trap removes with the staging.
  # If anything stops the run between the renames, the trap renames it back; a run killed
  # outright leaves it in that staging, where the next run finds it and puts it back.
  # mv -T refuses to move the new folder inside a directory that appeared at the target.
  if [ "$dir_validated" = present ]; then
    switching=1
    mv -- "$dir" "$staging/old"
  fi
  # (The only moment $dir is missing.)
  : between-switch-renames
  mv -T -- "$release_dir" "$dir"
  switching=0 published=1
  # Check what landed: the folder and everything in it must now be root's and closed.
  check_install_dir
  [ -z "$dir_missing" ] || fail "$dir was not created" "Run the installer again"
  for name in SHA256SUMS SHA256SUMS.sig SHA256SUMS.csig VERSION infraternal-web.tar infraternal "$release_marker"; do
    [ -f "$dir/$name" ] && [ ! -L "$dir/$name" ] ||
      fail "$dir/$name is missing after the install" "Run the installer again"
  done
  printf '\n'
  say_done "Installed infraternal $version in $dir"
}
INSTALLER
)" || exit 1
eval "$installer_program"
main "$@")