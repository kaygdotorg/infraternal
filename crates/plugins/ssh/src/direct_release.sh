# Run inside the private setup journal before any downloaded file can execute.
command -v ssh-keygen >/dev/null 2>&1 || exit 83
command -v curl >/dev/null 2>&1 || exit 84
release_probe=$(ssh-keygen -Y verify </dev/null 2>&1) || :
case $release_probe in *"unknown option"*|*"illegal option"*|*"invalid option"*) exit 83;; esac
mkdir "$stage/cache"
release_dir="$stage/cache"
printf '%s' "$release_signers" > "$release_dir/signers"
# Count only bytes written to the staging file. The extra byte is read into
# the pipe sink, never written to disk. Old curl cannot enforce unknown sizes.
exec 3>&1
release_bytes=0
write_release_body() {
    remaining=$2
    file_bytes=0
    : > "$1"
    while [ "$remaining" -gt 0 ]; do
        block=65536
        [ "$remaining" -ge "$block" ] || block=$remaining
        timeout 30 dd bs="$block" count=1 of="$1" oflag=append conv=notrunc 2>/dev/null || return 84
        written=$(stat -c '%s' "$1") || return 1
        length=$((written - file_bytes))
        [ "$length" -gt 0 ] || return 0
        [ "$length" -le "$block" ] || return 1
        file_bytes=$written
        release_bytes=$((release_bytes + length))
        remaining=$((remaining - length))
        # Keep the existing journal lease alive while the target saves bytes.
        printf '%s\n' "$release_bytes" > "$stage/transfer-progress-next" || return 1
        mv -f "$stage/transfer-progress-next" "$stage/transfer-progress" || return 1
        printf 'PROGRESS %s\n' "$release_bytes" >&3 || return 1
    done
    extra=$(timeout 30 sh -c 'head -c 1 | wc -c') || return 84
    [ "$extra" -eq 0 ] || return 82
}
stop_release_download() {
    # Only the child still holding the write side may be signalled.
    if [ -n "${curl_pid:-}" ] && [ "/proc/$$/fd/5" -ef "/proc/$curl_pid/fd/1" ]; then
        kill "$curl_pid" 2>/dev/null || :
    fi
}
fetch_release_file() {
    mkfifo -m 600 "$stage/download-pipe"
    curl -qfsSL --no-buffer --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 30 "$release_base/$1" > "$stage/download-pipe" &
    curl_pid=$!
    exec 5< "$stage/download-pipe"
    rm "$stage/download-pipe"
    body_status=0
    write_release_body "$2" "$3" <&5 || body_status=$?
    [ "$body_status" -eq 0 ] || stop_release_download
    exec 5<&-
    curl_status=0
    wait "$curl_pid" || curl_status=$?
    curl_pid=
    case "$body_status" in
        0) :;;
        84) exit 84;;
        *) exit 82;;
    esac
    [ "$curl_status" = 0 ] || exit 84
}
fetch_release_file SHA256SUMS "$release_dir/list" 65536
fetch_release_file SHA256SUMS.sig "$release_dir/signature" 1024
timeout 30 ssh-keygen -Y verify -f "$release_dir/signers" -I release@infraternal.com -n infraternal-release -s "$release_dir/signature" < "$release_dir/list" >/dev/null 2>&1 || exit 82
release_digests=$(awk -v payload="$release_artifact" '
    NF != 2 || length($1) != 64 || $1 ~ /[^0-9a-f]/ || seen[$2]++ { exit 1 }
    { digest[$2]=$1 }
    END { if (!digest["VERSION"] || !digest[payload]) exit 1; print digest["VERSION"], digest[payload] }
' "$release_dir/list") || exit 82
fetch_release_file VERSION "$release_dir/version" 128
printf '%s\n' "$release_version" | cmp -s - "$release_dir/version" || exit 82
printf '%s  %s\n' "${release_digests%% *}" "$release_dir/version" | timeout 30 sha256sum -c - >/dev/null || exit 82
fetch_release_file "$release_artifact" "$stage/payload" 134217728
printf '%s  %s\n' "${release_digests#* }" "$stage/payload" | timeout 30 sha256sum -c - >/dev/null || exit 82
chmod 700 "$stage/payload"
rm -rf "$release_dir"
rm "$stage/transfer-progress"
