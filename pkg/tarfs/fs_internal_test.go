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

package tarfs

import (
	"archive/tar"
	"crypto/sha1" //nolint:gosec // apk checksums are SHA-1
	"encoding/hex"
	"io/fs"
	"testing"

	"github.com/stretchr/testify/require"

	"chainguard.dev/apko/pkg/apk/apk"
)

// TestWriteHeaderKeepsXattrsOffExistingSymlink writes a regular file over a
// symlink that its package replaces. The file's content is the link's target
// path, so their checksums are equal. The link node takes none of the file's
// xattrs. The test reads the node because ListXattrs resolves the link.
func TestWriteHeaderKeepsXattrsOffExistingSymlink(t *testing.T) {
	const target = "tool"
	sum := sha1.Sum([]byte(target)) //nolint:gosec // apk checksums are SHA-1
	checksum := hex.EncodeToString(sum[:])

	m := New()
	require.NoError(t, m.MkdirAll("usr/bin", 0o755))

	installed, err := m.WriteHeader(tar.Header{
		Name:       "usr/bin/alias",
		Typeflag:   tar.TypeSymlink,
		Linkname:   target,
		Mode:       0o777,
		PAXRecords: map[string]string{"APK-TOOLS.checksum.SHA1": checksum},
	}, nil, &apk.Package{Name: "tool", Origin: "tool"})
	require.NoError(t, err)
	require.True(t, installed)

	installed, err = m.WriteHeader(tar.Header{
		Name:     "usr/bin/alias",
		Typeflag: tar.TypeReg,
		Mode:     0o755,
		Size:     int64(len(target)),
		PAXRecords: map[string]string{
			"APK-TOOLS.checksum.SHA1":          checksum,
			"SCHILY.xattr.security.capability": "caps",
		},
	}, nil, &apk.Package{Name: "other", Origin: "other", Replaces: []string{"tool"}})
	require.NoError(t, err)
	require.False(t, installed)

	dir, err := m.getNode("usr/bin")
	require.NoError(t, err)
	link := dir.children["alias"]
	require.NotNil(t, link)
	require.Equal(t, fs.ModeSymlink, link.mode.Type())
	require.Empty(t, link.xattrs)
}
