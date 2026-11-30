#!/usr/bin/env bash
# select-artifact.sh — pick the credsd release artifact for this host, and optionally fetch it.
#
# A reference for installers that download credsd, to run as-is or re-implement. The rules
# are stated in docs/install.md ("Choosing an archive"); this script is one rendering of them.
#
# Usage:
#   ./scripts/select-artifact.sh              # print the platform, then the asset URLs
#   DOWNLOAD=1 ./scripts/select-artifact.sh   # also fetch into the current directory and verify
#
# Env: VERSION=v0.2.0          release tag [default: the latest release]
#      DOWNLOAD=1              fetch the asset, its signature, and SHA256SUMS, then verify both
#      CREDSD_RELEASES_URL=    releases base [https://github.com/aws/credential-daemon/releases]
#      CREDSD_KEYS_URL=        signing keys [https://raw.githubusercontent.com/aws/credential-daemon/main/KEYS]
#
# Requires: uname, curl; with DOWNLOAD=1 also gpg and sha256sum (or shasum).

set -euo pipefail

RELEASES=${CREDSD_RELEASES_URL:-https://github.com/aws/credential-daemon/releases}
KEYS_URL=${CREDSD_KEYS_URL:-https://raw.githubusercontent.com/aws/credential-daemon/main/KEYS}

die() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}
note() { printf '%s\n' "$1" >&2; }

# A -tpm daemon links the first four and does not start without them; tctildr dlopens the
# fifth when it opens the device. A TPM with any of them missing still takes the plain build.
TSS_LIBS=(libtss2-esys.so.0 libtss2-sys.so.1 libtss2-mu.so.0 libtss2-tctildr.so.0
    libtss2-tcti-device.so.0)

have_lib() {
    local cache
    cache=$( (ldconfig -p || /sbin/ldconfig -p) 2>/dev/null || true)
    if [[ -n $cache ]]; then
        grep -qF -- "$1" <<<"$cache"
        return
    fi
    compgen -G "/usr/lib*/$1" >/dev/null || compgen -G "/usr/lib/*-linux-gnu/$1" >/dev/null ||
        compgen -G "/lib*/$1" >/dev/null
}

os=$(uname -s)
arch=$(uname -m)

case "$os" in
    Darwin)
        [[ $arch == arm64 ]] || die "no macOS build for $arch: Apple silicon only"
        platform=macos-aarch64 ext=pkg
        ;;
    Linux)
        case "$arch" in
            x86_64) cpu=x64 ;;
            aarch64 | arm64) cpu=aarch64 ;;
            *) die "no Linux build for $arch" ;;
        esac
        if ldd --version 2>&1 | grep -qi musl; then
            die "musl libc detected: the Linux builds need glibc 2.17 or later"
        fi
        platform=linux-$cpu ext=tar.gz
        if [[ -e /dev/tpmrm0 ]]; then
            missing=()
            for lib in "${TSS_LIBS[@]}"; do have_lib "$lib" || missing+=("$lib"); done
            if ((${#missing[@]} == 0)); then
                platform=linux-$cpu-tpm
            else
                note "TPM found, but tpm2-tss is incomplete (missing: ${missing[*]})."
                note "Taking the plain build. Install tpm2-tss and re-run for the -tpm one."
            fi
        fi
        ;;
    *) die "no build for $os" ;;
esac

if [[ -n ${VERSION:-} ]]; then base=$RELEASES/download/$VERSION; else base=$RELEASES/latest/download; fi
asset=credsd-$platform.$ext
files=("$asset" "$asset.sig" SHA256SUMS SHA256SUMS.sig)

echo "$platform"
for f in "${files[@]}"; do echo "$base/$f"; done

[[ ${DOWNLOAD:-} == 1 ]] || exit 0

command -v gpg >/dev/null || die "gpg is required to verify the download"
for f in "${files[@]}"; do curl -fsSLO "$base/$f"; done

# A throwaway keyring, so verification trusts only KEYS and leaves the caller's keyring alone.
GNUPGHOME=$(mktemp -d)
export GNUPGHOME
trap 'rm -rf "$GNUPGHOME"' EXIT
curl -fsSL "$KEYS_URL" | gpg --quiet --import 2>/dev/null
gpg --quiet --verify "$asset.sig" "$asset"
gpg --quiet --verify SHA256SUMS.sig SHA256SUMS

if command -v sha256sum >/dev/null; then sum=(sha256sum); else sum=(shasum -a 256); fi
grep -F -- "  $asset" SHA256SUMS | "${sum[@]}" -c -
