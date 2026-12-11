#!/usr/bin/env bash

# Copyright 2026 Chainguard, Inc.
# SPDX-License-Identifier: Apache-2.0

# Replays the provider-selection test fixtures in
# pkg/apk/apk/repo_provider_selection_test.go against apk-tools, and prints
# what apko and apk-tools install for each case side by side.
#
# Usage: hack/apk-provider-selection.sh [image]
#
# The image must have apk-tools. It defaults to a wolfi-base pinned by digest
# (apk-tools 2.14.13), so the recorded differences in the test file stay in
# step with the apk-tools that produced them; pass another image to compare
# against a different apk-tools. Requires go and docker.
#
# If a test fails, its fixtures are still written, so the comparison still
# prints and the script then exits with the test's status.

set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." &>/dev/null && pwd)"
# apk-tools 2.14.13
default_image="cgr.dev/chainguard/wolfi-base@sha256:2e22ccbdda930c47e6b315a6a41a7480c595fc0a0ddfadda0fad58b1edb86e54"
image="${1:-${default_image}}"
out="${repo_root}/_output/provider-selection"

rm -rf "${out}"
mkdir -p "${out}"

test_status=0
APKO_PROVIDER_FIXTURE_DIR="${out}" go test -C "${repo_root}" ./pkg/apk/apk/ \
	-run 'TestProviderSelectionMelangeShapes|TestVersionedConstraintOnUnversionedProvide' \
	-count=1 >&2 || test_status=$?

cat >"${out}/replay.sh" <<'EOF'
#!/bin/sh
set -eu
apk --version > /work/apk.version
arch="$(apk --print-arch)"
for dir in /work/*/; do
	name="$(basename "${dir}")"
	tmp="/tmp/${name}"
	mkdir -p "${tmp}/repo/${arch}" "${tmp}/root"
	cp "${dir}/APKINDEX.tar.gz" "${tmp}/repo/${arch}/"
	# --simulate does not create the database, so initialize it first.
	apk add --quiet --initdb --root "${tmp}/root" --arch "${arch}" \
		--repositories-file /dev/null
	# shellcheck disable=SC2046 # world entries are whitespace free
	if apk add --simulate --allow-untrusted --no-cache --no-scripts \
		--root "${tmp}/root" --arch "${arch}" \
		--repositories-file /dev/null --repository "${tmp}/repo" \
		$(cat "${dir}/world") >"${tmp}/log" 2>&1; then
		sed -n 's/^([0-9]*\/[0-9]*) Installing \([^ ]*\) .*/\1/p' "${tmp}/log" | sort >"${dir}/apk.result"
	else
		# apk's own messages already start with "ERROR: ".
		{ grep -v '^fetch\|^WARNING' "${tmp}/log" | tr '\n' ' '; echo; } >"${dir}/apk.result"
	fi
	cp "${tmp}/log" "${dir}/apk.log"
done
EOF

docker run --rm -v "${out}":/work "${image}" sh /work/replay.sh

printf 'apk-tools: %s\n\n' "$(cat "${out}/apk.version")"
for dir in "${out}"/*/; do
	name="$(basename "${dir}")"
	apko_result="$(tr '\n' ' ' <"${dir}/apko.result")"
	apk_result="$(tr '\n' ' ' <"${dir}/apk.result")"
	marker="same"
	if [[ "${apko_result}" == ERROR:* && "${apk_result}" == ERROR:* ]]; then
		marker="both fail"
	elif [[ "${apko_result}" != "${apk_result}" ]]; then
		marker="DIFFERENT"
	fi
	printf '%s [%s]\n  world: %s\n  apko:  %s\n  apk:   %s\n\n' \
		"${name}" "${marker}" "$(tr '\n' ' ' <"${dir}/world")" "${apko_result}" "${apk_result}"
done

exit "${test_status}"
