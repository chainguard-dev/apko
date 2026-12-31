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

package build

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha1" //nolint:gosec // apk checksums are SHA-1
	"encoding/hex"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"chainguard.dev/apko/pkg/apk/apk"
	"chainguard.dev/apko/pkg/apk/expandapk"
	"chainguard.dev/apko/pkg/build/types"
	"chainguard.dev/apko/pkg/tarfs"
)

// packageWithTool returns the expanded contents of an unsigned apk that ships
// usr/bin/tool. The content is the same for every package.
func packageWithTool(t *testing.T, pkginfo string, xattrs map[string]string) apk.PackageContents {
	t.Helper()

	content := []byte("same bytes")
	sum := sha1.Sum(content) //nolint:gosec // apk checksums are SHA-1
	pax := map[string]string{"APK-TOOLS.checksum.SHA1": hex.EncodeToString(sum[:])}
	for k, v := range xattrs {
		pax["SCHILY.xattr."+k] = v
	}

	var out bytes.Buffer
	section := func(write func(*tar.Writer), finish func(*tar.Writer) error) {
		zw := gzip.NewWriter(&out)
		tw := tar.NewWriter(zw)
		write(tw)
		require.NoError(t, finish(tw))
		require.NoError(t, zw.Close())
	}
	// The control section carries no end-of-archive marker, because the data
	// section continues the same tar stream.
	section(func(tw *tar.Writer) {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: ".PKGINFO", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(pkginfo))}))
		_, err := io.WriteString(tw, pkginfo)
		require.NoError(t, err)
	}, (*tar.Writer).Flush)
	section(func(tw *tar.Writer) {
		for _, dir := range []string{"usr", "usr/bin"} {
			require.NoError(t, tw.WriteHeader(&tar.Header{Name: dir, Typeflag: tar.TypeDir, Mode: 0o755}))
		}
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name:       "usr/bin/tool",
			Typeflag:   tar.TypeReg,
			Mode:       0o755,
			Size:       int64(len(content)),
			PAXRecords: pax,
		}))
		_, err := tw.Write(content)
		require.NoError(t, err)
	}, (*tar.Writer).Close)

	exp, err := expandapk.ExpandApk(t.Context(), &out, t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, exp.Close()) })
	return apk.ExpandedContents(exp)
}

// TestBuildLayerKeepsCapabilityOfReplacingPackage builds a layer from a package
// and an overlay that replaces it. The overlay ships the same binary with a file
// capability. The layer carries the capability, and the installed database keeps
// recording the binary under the first package.
func TestBuildLayerKeepsCapabilityOfReplacingPackage(t *testing.T) {
	// A VFS_CAP_REVISION_2 value that grants CAP_NET_BIND_SERVICE.
	capability := string([]byte{1, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})

	bc, err := New(t.Context(), tarfs.New(),
		// A build needs a repository, but pre-resolved packages never read it.
		WithImageConfiguration(types.ImageConfiguration{Contents: types.ImageContents{
			Repositories: []string{"/nonexistent/repository"},
		}}),
		WithArch(types.ParseArchitecture("amd64")),
		WithPreResolvedPackages([]apk.PackageContents{
			packageWithTool(t, "pkgname = tool\npkgver = 1.0.0-r0\narch = x86_64\norigin = tool\n", nil),
			packageWithTool(t, "pkgname = tool-privileged\npkgver = 1.0.0-r0\narch = x86_64\norigin = tool\nreplaces = tool\n",
				map[string]string{"security.capability": capability}),
		}),
	)
	require.NoError(t, err)

	_, layer, err := bc.BuildLayer(t.Context())
	require.NoError(t, err)
	contents, err := layer.Uncompressed()
	require.NoError(t, err)
	defer contents.Close()

	var tool *tar.Header
	for tr := tar.NewReader(contents); ; {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		if hdr.Name == "usr/bin/tool" {
			tool = hdr
		}
	}
	require.NotNil(t, tool, "the layer has no usr/bin/tool")
	require.Equal(t, capability, tool.PAXRecords["SCHILY.xattr.security.capability"])

	installed, err := bc.APK().GetInstalled()
	require.NoError(t, err)
	owners := []string{}
	for _, pkg := range installed {
		for _, file := range pkg.Files {
			if file.Name == "usr/bin/tool" {
				owners = append(owners, pkg.Name)
			}
		}
	}
	require.Equal(t, []string{"tool"}, owners)
}
