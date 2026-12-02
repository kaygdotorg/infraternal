# Run inside the private setup journal before any downloaded file can execute.
command -v ssh-keygen >/dev/null 2>&1 || exit 83
command -v curl >/dev/null 2>&1 || exit 84
release_probe=$(ssh-keygen -Y verify </dev/null 2>&1) || :
case $release_probe in *"unknown option"*|*"illegal option"*|*"invalid option"*) exit 83;; esac
mkdir "$stage/release"
release_dir="$stage/release"
printf '%s' "$release_signers" > "$release_dir/signers"
fetch_release_file() {
    curl -qfsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 90 --max-filesize "$3" --output "$2" "$release_base/$1" || exit 84
    [ "$(wc -c < "$2")" -le "$3" ] || exit 82
}
fetch_release_file SHA256SUMS "$release_dir/list" 65536
fetch_release_file SHA256SUMS.sig "$release_dir/signature" 1024
ssh-keygen -Y verify -f "$release_dir/signers" -I release@infraternal.com -n infraternal-release -s "$release_dir/signature" < "$release_dir/list" >/dev/null 2>&1 || exit 82
release_digests=$(awk -v payload="$release_artifact" '
    NF != 2 || length($1) != 64 || $1 ~ /[^0-9a-f]/ || seen[$2]++ { exit 1 }
    { digest[$2]=$1 }
    END { if (!digest["VERSION"] || !digest[payload]) exit 1; print digest["VERSION"], digest[payload] }
' "$release_dir/list") || exit 82
fetch_release_file VERSION "$release_dir/version" 128
printf '%s\n' "$release_version" | cmp -s - "$release_dir/version" || exit 82
printf '%s  %s\n' "${release_digests%% *}" "$release_dir/version" | sha256sum -c - >/dev/null || exit 82
fetch_release_file "$release_artifact" "$stage/payload" 134217728
printf '%s  %s\n' "${release_digests#* }" "$stage/payload" | sha256sum -c - >/dev/null || exit 82
chmod 700 "$stage/payload"
rm -rf "$release_dir"
