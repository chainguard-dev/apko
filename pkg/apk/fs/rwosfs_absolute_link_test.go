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

package fs

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// In a live root, a symlink such as /usr/lib/liblmdb.so.0 -> /usr/lib/liblmdb.so.0.0.0
// has an absolute target that means "inside this root". os.Root rejects any
// absolute target as an escape, so the final component has to be resolved
// against the root by hand.
func TestDirFSFollowsAbsoluteFinalSymlinkInsideRoot(t *testing.T) {
	root := t.TempDir()
	// Something at the same path on the host must never be what we read.
	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, "real"), []byte("host"), 0o644))

	require.NoError(t, os.MkdirAll(filepath.Join(root, "usr/lib"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "usr/lib/real.so.1.0"), []byte("inside"), 0o644))
	require.NoError(t, os.Symlink("/usr/lib/real.so.1.0", filepath.Join(root, "usr/lib/real.so.1")))       // absolute
	require.NoError(t, os.Symlink("/usr/lib/real.so.1", filepath.Join(root, "usr/lib/real.so")))           // absolute chain
	require.NoError(t, os.Symlink("real.so.1.0", filepath.Join(root, "usr/lib/rel.so")))                   // relative
	require.NoError(t, os.Symlink(filepath.Join(outside, "real"), filepath.Join(root, "usr/lib/host.so"))) // absolute, nothing in root

	fsys := DirFS(t.Context(), root)
	require.NotNil(t, fsys)

	for _, name := range []string{"usr/lib/real.so.1", "usr/lib/real.so", "usr/lib/rel.so"} {
		fi, err := fsys.Stat(name)
		require.NoError(t, err, name)
		require.True(t, fi.Mode().IsRegular(), name)
		require.EqualValues(t, len("inside"), fi.Size(), name)

		f, err := fsys.Open(name)
		require.NoError(t, err, name)
		b, err := io.ReadAll(f)
		require.NoError(t, err)
		require.NoError(t, f.Close())
		require.Equal(t, "inside", string(b), name)
	}

	// Lstat still describes the link itself.
	fi, err := fsys.Lstat("usr/lib/real.so.1")
	require.NoError(t, err)
	require.NotZero(t, fi.Mode()&os.ModeSymlink)

	// An absolute target is relative to the root, so a host path that does not
	// exist inside the root is a dangling link, not a read of the host file.
	_, err = fsys.Stat("usr/lib/host.so")
	require.Error(t, err)
	f, err := fsys.Open("usr/lib/host.so")
	if err == nil {
		b, _ := io.ReadAll(f)
		f.Close()
		require.NotEqual(t, "host", string(b), "read through to the host filesystem")
	}
}

func TestDirFSAbsoluteSymlinkLoopTerminates(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Symlink("/b", filepath.Join(root, "a")))
	require.NoError(t, os.Symlink("/a", filepath.Join(root, "b")))
	fsys := DirFS(t.Context(), root)
	require.NotNil(t, fsys)
	_, err := fsys.Stat("a")
	require.Error(t, err)
}
