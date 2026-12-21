// Copyright 2026 Chainguard, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"github.com/chainguard-dev/clog"
	charmlog "github.com/charmbracelet/log"
	"github.com/stretchr/testify/require"

	"chainguard.dev/apko/pkg/apk/apk"
)

func signatureIndexRepo(t *testing.T, name string) string {
	t.Helper()
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644}))
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())

	repo := t.TempDir()
	path := apk.IndexURL(repo, "x86_64")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, archive.Bytes(), 0o600))
	return repo
}

func TestIndexSignatureErrorEscapesMalformedFilename(t *testing.T) {
	repo := signatureIndexRepo(t, ".SIGN.RSA256.invalid\x1b[31m\r")
	_, err := apk.GetRepositoryIndexes(t.Context(), []string{repo}, map[string][]byte{"other": nil}, "x86_64")
	require.ErrorContains(t, err, `failed to find key name in signature file name: ".SIGN.RSA256.invalid\x1b[31m\r"`)
	require.NotContains(t, err.Error(), "\x1b")
	require.NotContains(t, err.Error(), "\r")
}

func TestIndexSignatureWarningEscapesFilename(t *testing.T) {
	repo := signatureIndexRepo(t, ".SIGN.RSA256.unknown\x1b[31m\r.rsa.pub")

	var buf bytes.Buffer
	handler := charmlog.NewWithOptions(&buf, charmlog.Options{ReportTimestamp: true})
	ctx := clog.WithLogger(t.Context(), clog.New(handler))
	_, err := apk.GetRepositoryIndexes(ctx, []string{repo}, map[string][]byte{"other": nil}, "x86_64")
	require.ErrorContains(t, err, "no signature with known key")
	require.Contains(t, buf.String(), `unknown\x1b[31m\r.rsa.pub`)
	require.NotContains(t, buf.String(), "\x1b[31m")
	require.NotContains(t, buf.String(), "\r")
}
