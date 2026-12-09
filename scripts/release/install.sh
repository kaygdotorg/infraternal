#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Installs the signed Linux x86-64 server or joins an Apple silicon Mac.
# Stable is the default release channel. Use --channel edge to opt into edge.
# Both paths check the signed channel pointer, version and payload checksum.
# Mac join also checks Apple signatures and notarization before it runs up.
#
# Usage:
#   curl -fsSL https://infraternal.com/install.sh | sh
#   curl -fsSL https://infraternal.com/install.sh | sh -s -- --channel edge
#   sh install.sh [--channel stable|edge] [--output PATH]
#   sh install.sh --join https://server.example [--channel stable|edge] [--root]
# --root adds the Mac as a system service that runs before anyone signs in. It keeps the Mac on
# the mesh but opens no shells there (D354); the web install wizard never passes it (#799).
# Treat the whole stream as one command. The final closing parenthesis must be the last byte.
(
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

  channel="stable"
  output=""
  server=""
  join=0
  root=0
  # The publisher's Apple team, which every Mac program must be signed by. The
  # site build writes it from its own configuration; the repository holds only
  # this placeholder, so a copy from the source tree cannot add a Mac.
  apple_team="@INFRATERNAL_APPLE_TEAM_ID@"
  # Terminal styling, the installer's one copy of docs/design/CLI-STYLE.md (#833). It
  # follows the CLI's detection order: stdout must be a terminal, TERM set and not dumb,
  # NO_COLOR empty and the locale UTF-8, or the output stays plain and byte-for-byte the
  # same as before. CI keeps 16 colors without truecolor. Everything is printf with fixed
  # escape strings; no value from the network is ever used as a format string.
  style_init() {
    st_on=0 st_true=0 st_links=0
    case "$style_locale" in *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) st_utf8=1 ;; *) st_utf8=0 ;; esac
    if [ -t 1 ] && [ -n "${TERM:-}" ] && [ "$TERM" != dumb ] && [ -z "${NO_COLOR:-}" ] && [ "$st_utf8" = 1 ]; then
      st_on=1
      if [ -z "${CI:-}" ]; then
        case "${COLORTERM:-}" in truecolor|24bit) st_true=1 ;; esac
        # OSC 8 has no capability query: the same conservative list as the CLI, and never
        # inside a multiplexer, where support depends on its configuration.
        case "${TERM_PROGRAM:-}" in Hyper|iTerm.app|terminology|WezTerm|vscode|Ghostty) st_links=1 ;; esac
        case "$TERM" in xterm-kitty|xterm-ghostty|xterm-wezterm) st_links=1 ;; esac
        case "${VTE_VERSION:-}" in ''|*[!0-9]*) ;; *) [ "$VTE_VERSION" -ge 5000 ] && st_links=1 ;; esac
        [ -n "${WT_SESSION:-}${DOMTERM:-}${KONSOLE_VERSION:-}" ] && st_links=1
        [ -n "${TMUX:-}${STY:-}${ZELLIJ:-}" ] && st_links=0
      fi
    fi
    if [ "$st_on" = 1 ]; then
      st_reset="$(printf '\033[0m')" st_bold="$(printf '\033[1m')"
      if [ "$st_true" = 1 ]; then
        st_label="$(printf '\033[38;2;118;118;118m')" st_good="$(printf '\033[38;2;34;136;42m')"
        st_wait="$(printf '\033[38;2;137;116;34m')" st_link="$(printf '\033[4;38;2;52;117;207m')"
        st_path="$(printf '\033[38;2;169;101;42m')"
      else
        st_label="$(printf '\033[2m')" st_good="$(printf '\033[92m')" st_wait="$(printf '\033[93m')"
        st_link="$(printf '\033[4;94m')" st_path="$(printf '\033[93m')"
      fi
    else
      st_reset='' st_bold='' st_label='' st_good='' st_wait='' st_link='' st_path=''
    fi
  }
  # style_heading TEXT: the bold line a block is about.
  style_heading() { printf '%s%s%s\n' "$st_bold" "$1" "$st_reset"; }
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
  style_init

  default_origin="https://infraternal.com"
  origin="${INFRATERNAL_RELEASE_ORIGIN:-$default_origin}"

  usage() {
    printf 'usage: install.sh [--channel stable|edge] [--output PATH | --join HTTPS_ORIGIN [--root]]\n' >&2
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
      --output)
        [ "$#" -ge 2 ] || usage
        output="$2"
        shift 2
        ;;
      --output=*)
        output="${1#--output=}"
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
      printf 'missing required tool: %s\n' "$tool" >&2
      exit 1
    done
  }
  require_tools awk cat cmp curl fold mktemp rm sed ssh-keygen tr uname wc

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
  if [ "$origin" != "$default_origin" ]; then
    printf 'Using release origin: %s\n' "$origin" >&2
  fi

  # Only a Mac join has a system mode (`up --system`).
  [ "$root" -eq 0 ] || [ "$join" -eq 1 ] || usage
  os="$(uname -s)"
  arch="$(uname -m)"
  if [ "$join" -eq 1 ]; then
    [ -z "$output" ] || usage
    # Rosetta reports x86_64 in a translated shell on Apple silicon.
    if [ "$os" != Darwin ] ||
       { [ "$arch" != arm64 ] && [ "$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null || true)" != 1 ]; }; then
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
      printf 'This installer cannot check who signed the Mac programs. Use the command from the Add hosts screen.\n' >&2
      exit 1
    fi
    server="${server%/}"
    payload=infraternal-macos-arm64.zip
    hash_tool=shasum
  else
    if [ "$os" != Linux ] || [ "$arch" != x86_64 ]; then
      printf 'The Infraternal server binary requires Linux x86-64.\n' >&2
      exit 1
    fi
    require_tools chmod dirname mv sha256sum
    output="${output:-./infraternal}"
    if [ -d "$output" ]; then
      printf 'output path is a directory: %s\n' "$output" >&2
      exit 1
    fi
    out_dir="$(dirname -- "$output")"
    if [ ! -d "$out_dir" ]; then
      printf 'output directory does not exist: %s\n' "$out_dir" >&2
      exit 1
    fi
    payload=infraternal
    hash_tool=sha256sum
  fi
  umask 077
  staging="$(mktemp -d "${TMPDIR:-/tmp}/infraternal-install.XXXXXX")"
  dest_tmp=""
  cleanup() {
    rm -rf -- "$staging"
    if [ -n "$dest_tmp" ]; then
      rm -f -- "$dest_tmp"
    fi
  }
  trap cleanup 0
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM

  # Embedded release signing public keys from release/allowed_signers (D184, D224).
  cat <<'EOF' > "$staging/allowed_signers"
release@infraternal.com namespaces="infraternal-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFuyvevVswnws0hN+Ch12peOKEEivKh/FBTN7+SN59HE release-key-1
release@infraternal.com namespaces="infraternal-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKaaLYxFOfvYIE4SOReWCtfFPuygJh58hbWQGgUVk5Wk release-key-2-spare
EOF

  fetch_bounded() {
    url="$1"
    dest="$2"
    max_bytes="$3"
    allow_missing="${4:-0}"
    if [ "$#" -ge 4 ]; then shift 4; else shift 3; fi
    status="$(curl -q --silent --show-error --location --proto "$curl_proto" --proto-redir "$curl_proto" \
      --connect-timeout 10 --max-time 180 --max-filesize "$max_bytes" "$@" -o "$dest" -w '%{http_code}' "$url")" || return 1
    if [ "$allow_missing" = "1" ] && [ "$status" = "404" ]; then
      return 44
    fi
    if [ "$status" != "200" ]; then
      printf 'download failed (%s): %s\n' "$status" "$url" >&2
      return 1
    fi
    size="$(wc -c < "$dest" | tr -d '[:space:]')"
    if [ "$size" -gt "$max_bytes" ]; then
      printf 'downloaded file exceeded size limit: %s\n' "$url" >&2
      return 1
    fi
  }

  # 1. Fetch the channel pointer (stable never falls back to edge).
  pointer_rc=0
  fetch_bounded "$origin/releases/channels/$channel.json" "$staging/pointer.json" 65536 1 \
    --dump-header "$staging/pointer.headers" || pointer_rc=$?
  if [ "$pointer_rc" -eq 44 ]; then
    if [ "$channel" = "stable" ]; then
      printf 'no stable release yet\n' >&2
    else
      printf 'no edge release yet\n' >&2
    fi
    exit 1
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
    printf 'invalid release pointer\n' >&2
    exit 1
  }

  if [ "$channel" = "stable" ]; then
    printf '%s\n' "$version" | awk 'length($0) <= 64 && /^[0-9]+\.[0-9]+\.[0-9]+$/ { ok = 1 } END { exit(ok ? 0 : 1) }' || {
      printf 'release pointer belongs to another channel\n' >&2
      exit 1
    }
  else
    printf '%s\n' "$version" | awk '/^edge-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z$/ { ok = 1 } END { exit(ok ? 0 : 1) }' || {
      printf 'release pointer belongs to another channel\n' >&2
      exit 1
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
    printf 'channel pointer signature could not be verified\n' >&2
    exit 1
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
    printf 'release pointer is older than the minimum supported version\n' >&2
    exit 1
  fi

  # 3. Fetch signed metadata and verify the OpenSSH signature.
  base="$origin/releases/$version"
  fetch_bounded "$base/SHA256SUMS" "$staging/SHA256SUMS" 65536
  fetch_bounded "$base/SHA256SUMS.sig" "$staging/SHA256SUMS.sig" 1024
  fetch_bounded "$base/VERSION" "$staging/VERSION" 128

  if ! ssh-keygen -Y verify -f "$staging/allowed_signers" -I release@infraternal.com \
      -n infraternal-release -s "$staging/SHA256SUMS.sig" < "$staging/SHA256SUMS" >/dev/null 2>&1; then
    printf 'release signature could not be verified\n' >&2
    exit 1
  fi

  # Read the signed digests for VERSION and the selected platform payload.
  digests="$(awk -v payload="$payload" '
    {
      if (NF != 2 || length($1) != 64 || $1 ~ /[^0-9a-f]/) exit 1
      if ($2 !~ /^[A-Za-z0-9_.\/-]+$/ || index($2, "..") || substr($2, 1, 1) == "/") exit 1
      if (seen[$2]++) exit 1
      digest[$2] = $1
    }
    END {
      if (!seen["VERSION"] || !seen[payload]) exit 1
      print digest["VERSION"] " " digest[payload]
    }
  ' "$staging/SHA256SUMS")" || {
    printf 'This release has no verified download for the selected platform.\n' >&2
    exit 1
  }

  version_sha="${digests%% *}"
  binary_sha="${digests#* }"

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
  if ! check_digest "$version_sha" "$staging/VERSION"; then
    printf 'signed VERSION checksum mismatch\n' >&2
    exit 1
  fi
  if ! printf '%s\n' "$version" | cmp -s - "$staging/VERSION"; then
    printf 'signed VERSION does not match the release pointer\n' >&2
    exit 1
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

  if [ "$join" -eq 1 ]; then
    join_mac
    exit
  fi

  # 6. Download the server image next to the destination, verify its signed SHA-256 digest, and rename atomically.
  if [ -d "$output" ]; then
    printf 'output path is a directory: %s\n' "$output" >&2
    exit 1
  fi
  dest_tmp="$(mktemp "$out_dir/.infraternal.XXXXXX")"
  style_step "Downloading $version for Linux x86-64…"
  fetch_bounded "$base/infraternal" "$dest_tmp" 134217728
  if ! check_digest "$binary_sha" "$dest_tmp"; then
    printf 'server binary checksum mismatch\n' >&2
    exit 1
  fi

  chmod 0755 "$dest_tmp"
  mv -f -- "$dest_tmp" "$output"
  dest_tmp=""
  if [ "$st_on" = 1 ]; then
    printf '%s✓%s Verified and saved infraternal %s%s%s to %s%s%s\n' "$st_good" "$st_reset" \
      "$st_bold" "$version" "$st_reset" "$st_path" "$output" "$st_reset"
    printf '\n%s→%s Run %s%s server init --dry-run%s\n' "$st_wait" "$st_reset" "$st_bold" "$output" "$st_reset"
  else
    printf 'Verified and saved infraternal %s to %s\n' "$version" "$output"
    printf 'Next: %s server init --dry-run\n' "$output"
  fi
}

main "$@")