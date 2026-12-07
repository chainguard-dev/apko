#!/usr/bin/env bash

# Copyright 2026 Chainguard, Inc.
# SPDX-License-Identifier: Apache-2.0

set -o errexit
set -o nounset
set -o pipefail

# Regenerate only the JSON schema: `go generate ./...` would also rerun the
# busybox generator, whose output embeds a timestamp and never comes out clean.
go generate ./internal/gen-jsonschema
