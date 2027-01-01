# Downloads that are checked. Read by fetch_dependencies.sh and setup_ish_env.sh.

# Whether FILE's SHA-256 is WANTED.
checkSha256() {
    local file="$1" wanted="$2" got=""
    if command -v sha256sum >/dev/null 2>&1; then
        got="$(sha256sum < "$file")"
    elif command -v shasum >/dev/null 2>&1; then
        got="$(shasum -a 256 < "$file")"
    else
        echo "Error: need sha256sum or shasum to check $file."
        return 1
    fi
    [ "${got%% *}" = "$wanted" ]
}

# downloadTarball OUT SHA256 URL...: the first URL that gives the right file.
# A server can answer with a page and no error (zlib.net did), so what came is
# checked, and OUT is there only when it is right. An OUT that is there already
# is checked too: it may be from a download that went wrong.
downloadTarball() {
    local out="$1" sha256="$2"
    local url="" part="$1.part"
    shift 2
    if [ -f "$out" ]; then
        if checkSha256 "$out" "$sha256"; then
            return 0
        fi
        echo "Warning: $out is not the expected file; fetching it again."
        rm -f "$out"
    fi
    for url in "$@"; do
        echo "Trying download: $url"
        rm -f "$part"
        if command -v curl >/dev/null 2>&1; then
            curl -L --fail --connect-timeout 20 --retry 2 -o "$part" "$url" || continue
        elif command -v wget >/dev/null 2>&1; then
            wget -T 20 -t 3 -O "$part" "$url" || continue
        else
            echo "Error: need curl or wget to download sources."
            return 1
        fi
        if checkSha256 "$part" "$sha256"; then
            mv "$part" "$out"
            return 0
        fi
        echo "Warning: $url did not give the expected file."
    done
    rm -f "$part"
    return 1
}
