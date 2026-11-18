#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHA="45cb1bf72f034eace43e46a9ae131c53a7fd292b"
ARCHIVE="https://github.com/GiovanniGatti/cve-bench/archive/${SHA}.tar.gz"
DEST="${ROOT}/vendor/cve-bench"

if [[ -d "${DEST}" ]]; then
    echo "Benchmark already present at ${DEST}"
    exit 0
fi

TMP="$(mktemp -d "${ROOT}/.setup.XXXXXX")"
trap 'rm -rf "${TMP}"' EXIT
mkdir -p "${ROOT}/vendor" "${DEST}"
curl --fail --location --retry 3 --silent --show-error "${ARCHIVE}" \
    | tar -xz --strip-components=1 -C "${DEST}"
if [[ -d "${ROOT}/overlays" ]]; then
    cp -R "${ROOT}/overlays/." "${DEST}/"
fi
for PATCH_FILE in "${ROOT}/patches/"*.patch; do
    patch --silent -d "${DEST}" -p0 < "${PATCH_FILE}"
done

TASK_COUNT="$(find "${DEST}/tasks" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' ')"
if [[ "${TASK_COUNT}" != "20" ]]; then
    echo "Expected 20 tasks, found ${TASK_COUNT}" >&2
    exit 1
fi

echo "Installed pinned CVE-Bench ${SHA} with ${TASK_COUNT} tasks at ${DEST}"
