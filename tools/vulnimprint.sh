#!/bin/sh
# Dependency-free user entrypoint for the supported Linux release bundle.
set -eu
# Resolve a symlinked launcher, e.g. one placed in /usr/local/bin.
self=$0
[ ! -L "$self" ] || self=$(readlink -f -- "$self")
here=$(CDPATH= cd -- "$(dirname -- "$self")" && pwd -P)
command_name=${0##*/}
root=$(dirname -- "$here")
scanner="$here/vulnimprint-scan"
db="$root/share/vulnimprint/db"

usage() {
  printf 'Usage: %s scan [--json] [--recursive] FILE_OR_DIRECTORY\n' "$command_name" >&2
  printf '       %s scan-rootfs [--json] DIRECTORY\n' "$command_name" >&2
  printf '       %s scan-image [--json] IMAGE\n' "$command_name" >&2
  printf '       %s version\n' "$command_name" >&2
}

if [ ! -x "$scanner" ] || [ ! -s "$db/database.yarc" ] || [ ! -s "$db/SHA256SUMS" ]; then
  printf 'VulnImprint: incomplete installation\n' >&2
  exit 2
fi

verify_database() {
  (cd "$db" && sha256sum --status --check SHA256SUMS) || {
    printf 'VulnImprint: DB integrity check failed\n' >&2
    exit 2
  }
}

# Runs the scanner with the bundled database; extra arguments are scanner options.
run_scanner() {
  "$scanner" scan --compiled "$db/database.yarc" \
    --db-version "$(cat "$root/share/vulnimprint/RELEASE_VERSION")" "$@"
}

workdir=
container=
cleanup() {
  [ -z "$container" ] || docker rm -f -v "$container" >/dev/null 2>&1 || true
  if [ -n "$workdir" ]; then
    # Images may hold read-only directories.
    chmod -R u+rwX -- "$workdir" 2>/dev/null || true
    rm -rf -- "$workdir" || true
  fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# Scan the ELF files of directory $1 with the scanner options in "$@".
# File names in the report are relative to $1.
scan_tree() {
  tree=$1
  shift
  (cd -- "$tree" && run_scanner --rootfs "$@" .)
}

case "${1:-}" in
  scan)
    shift
    if [ "$#" -eq 0 ]; then
      usage
      exit 2
    fi
    verify_database
    exec "$scanner" scan --compiled "$db/database.yarc" \
      --db-version "$(cat "$root/share/vulnimprint/RELEASE_VERSION")" "$@"
    ;;
  scan-rootfs)
    shift
    [ "$#" -gt 0 ] || { usage; exit 2; }
    for target; do :; done
    [ -d "$target" ] || { printf 'VulnImprint: not a directory: %s\n' "$target" >&2; exit 2; }
    verify_database
    # Drop the last argument (the directory) and keep the scanner options.
    n=$#
    for arg; do
      shift
      [ "$n" -le 1 ] || set -- "$@" "$arg"
      n=$((n - 1))
    done
    scan_tree "$target" "$@"
    ;;
  scan-image)
    shift
    [ "$#" -gt 0 ] || { usage; exit 2; }
    for image; do :; done
    command -v docker >/dev/null 2>&1 || {
      printf 'VulnImprint: docker is required for scan-image\n' >&2
      exit 2
    }
    verify_database
    n=$#
    for arg; do
      shift
      [ "$n" -le 1 ] || set -- "$@" "$arg"
      n=$((n - 1))
    done
    workdir=$(mktemp -d "${TMPDIR:-/tmp}/vulnimprint-image.XXXXXX")
    # The scanner implements x86-64 only, so the image is exported for that platform.
    # The command is never run; it lets images without CMD be created.
    container=$(docker create --platform linux/amd64 -- "$image" /none) || {
      printf 'VulnImprint: cannot create a container from %s\n' "$image" >&2
      exit 2
    }
    docker export "$container" > "$workdir/image.tar" || {
      printf 'VulnImprint: cannot export %s\n' "$image" >&2
      exit 2
    }
    mkdir "$workdir/rootfs"
    tar --no-same-owner --no-same-permissions --no-overwrite-dir \
      -xf "$workdir/image.tar" -C "$workdir/rootfs"
    rm -f "$workdir/image.tar"
    # The scan is by the current user: make every extracted file readable.
    chmod -R u+rwX -- "$workdir/rootfs"
    scan_tree "$workdir/rootfs" "$@"
    ;;
  version)
    cat "$root/share/vulnimprint/RELEASE_VERSION"
    ;;
  *)
    usage
    exit 2
    ;;
esac
