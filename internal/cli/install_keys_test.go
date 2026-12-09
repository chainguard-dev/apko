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
	"os"
	"path/filepath"
	"testing"

	"github.com/chainguard-dev/clog"
	"github.com/stretchr/testify/require"

	"chainguard.dev/apko/pkg/apk/apk"
)

func TestWriteDiscoveredKeys(t *testing.T) {
	log := clog.FromContext(t.Context())
	trusted := []byte("trusted key\n")
	attacker := []byte("attacker key\n")

	t.Run("writes new keys", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "keys")
		require.NoError(t, writeDiscoveredKeys(dir, []apk.Key{{ID: "a.rsa.pub", Bytes: trusted}}, log))
		got, err := os.ReadFile(filepath.Join(dir, "a.rsa.pub"))
		require.NoError(t, err)
		require.Equal(t, trusted, got)
	})

	t.Run("refuses to replace a trusted key", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "ci-trusted.rsa.pub")
		require.NoError(t, os.WriteFile(path, trusted, 0o644))

		err := writeDiscoveredKeys(dir, []apk.Key{{ID: "ci-trusted.rsa.pub", Bytes: attacker}}, log)
		require.ErrorContains(t, err, "refusing to overwrite")

		got, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, trusted, got, "the trusted key must survive")
	})

	t.Run("re-running with the same key is a no-op", func(t *testing.T) {
		dir := t.TempDir()
		keys := []apk.Key{{ID: "a.rsa.pub", Bytes: trusted}}
		require.NoError(t, writeDiscoveredKeys(dir, keys, log))
		require.NoError(t, writeDiscoveredKeys(dir, keys, log))
	})

	t.Run("a later key in the same batch can't replace an earlier one", func(t *testing.T) {
		dir := t.TempDir()
		err := writeDiscoveredKeys(dir, []apk.Key{
			{ID: "a.rsa.pub", Bytes: trusted},
			{ID: "a.rsa.pub", Bytes: attacker},
		}, log)
		require.ErrorContains(t, err, "refusing to overwrite")

		got, err := os.ReadFile(filepath.Join(dir, "a.rsa.pub"))
		require.NoError(t, err)
		require.Equal(t, trusted, got)
	})

	t.Run("does not write through a symlink", func(t *testing.T) {
		dir := t.TempDir()
		outside := filepath.Join(t.TempDir(), "victim")
		require.NoError(t, os.WriteFile(outside, trusted, 0o644))
		require.NoError(t, os.Symlink(outside, filepath.Join(dir, "a.rsa.pub")))

		err := writeDiscoveredKeys(dir, []apk.Key{{ID: "a.rsa.pub", Bytes: attacker}}, log)
		require.ErrorContains(t, err, "refusing to overwrite")

		got, err := os.ReadFile(outside)
		require.NoError(t, err)
		require.Equal(t, trusted, got)
	})

	t.Run("rejects a key ID that escapes the directory", func(t *testing.T) {
		dir := t.TempDir()
		err := writeDiscoveredKeys(dir, []apk.Key{{ID: "../escaped.rsa.pub", Bytes: attacker}}, log)
		require.Error(t, err)
		require.NoFileExists(t, filepath.Join(filepath.Dir(dir), "escaped.rsa.pub"))
	})
}
