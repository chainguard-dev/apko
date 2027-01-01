// Copyright 2027 Chainguard, Inc.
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
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	erofs "github.com/erofs/go-erofs"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/stretchr/testify/require"

	"chainguard.dev/apko/pkg/apk/apk"
	apkfs "chainguard.dev/apko/pkg/apk/fs"
	"chainguard.dev/apko/pkg/build/types"
)

// The root hashes, and the digests of all that follows the data, are from
// `veritysetup format --salt=- --uuid=<the superblock's>`.
func TestAppendVerity(t *testing.T) {
	for _, tc := range []struct {
		name     string
		blocks   int
		root     string
		hashArea string
	}{
		{
			name: "no tree", blocks: 1,
			root:     "f0c500e2401e1aee33d11ae25ae14e574820fbdb1731670af1888f88f3c17794",
			hashArea: "627a36d1a146cdceb6e49a854f0de428c5e0f637822d79812426f24b40574439",
		}, {
			name: "one full level", blocks: 128,
			root:     "4ebb3b2ea45e66346db20667bd78b89c8a3ce1ad322473f7fdf51f0883072271",
			hashArea: "ba034f1f6133a81d23c80375ee9380d40078d6b51fe3205cff8e56a82576105a",
		}, {
			name: "two levels", blocks: 129,
			root:     "f7f75bae2f1a8515b0f7d995c2348aa4d9451e1f3760ecbff5799902de015f4c",
			hashArea: "9c21f80ac88f8c220341ecd8cccce8ada954532da820dbd2e24b31ae2c4022f9",
		}, {
			name: "three levels", blocks: 128*128 + 1,
			root:     "df4ea135a9ed3028eea8bfcd4d1cb489700e52afb40c95a351157cdc8080f68b",
			hashArea: "c2b9d431421607b31d357a52d45afcdf76af68f713710b18e45ce563ab75708f",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, tc.blocks*verityBlockSize)
			// No two blocks are the same, so that a hash of the wrong one shows.
			for i := range tc.blocks {
				binary.LittleEndian.PutUint64(data[i*verityBlockSize:], uint64(i+1))
			}
			path := filepath.Join(t.TempDir(), "image")
			require.NoError(t, os.WriteFile(path, data, 0o600))

			anns, err := appendVerity(path)
			require.NoError(t, err)
			require.Equal(t, map[string]string{
				types.ErofsVerityHashOffsetAnnotation: strconv.Itoa(len(data)),
				types.ErofsVerityRootDigestAnnotation: "sha256:" + tc.root,
			}, anns)

			got, err := os.ReadFile(path)
			require.NoError(t, err)
			require.True(t, bytes.Equal(data, got[:len(data)]), "the data changed")
			sum := sha256.Sum256(got[len(data):])
			require.Equal(t, tc.hashArea, hex.EncodeToString(sum[:]))
		})
	}
}

func TestAppendVerity_RejectsPartialBlocks(t *testing.T) {
	for _, size := range []int{0, 1, verityBlockSize + 1} {
		path := filepath.Join(t.TempDir(), "image")
		require.NoError(t, os.WriteFile(path, make([]byte, size), 0o600))
		_, err := appendVerity(path)
		require.Error(t, err, "%d bytes", size)
	}
}

// buildVerityLayers builds testdata/layering.yaml as EROFS, in one layer unless
// layered.
func buildVerityLayers(t *testing.T, layered bool) []v1.Layer {
	t.Helper()
	_, ic, err := NewOptions(WithConfig("layering.yaml", []string{"testdata"}), WithFormat("erofs"))
	require.NoError(t, err)
	if !layered {
		ic.Layering = nil
	}
	bc, err := New(t.Context(), apkfs.NewMemFS(), WithImageConfiguration(*ic),
		WithTempDir(t.TempDir()), WithCache(t.TempDir(), false, apk.NewCache(false)))
	require.NoError(t, err)
	layers, err := bc.BuildLayers(t.Context())
	require.NoError(t, err)
	return layers
}

func TestBuildLayers_DMVerity(t *testing.T) {
	veritysetup, err := exec.LookPath("veritysetup")
	if err != nil {
		t.Log("veritysetup not on PATH; skipping the cryptsetup cross-check")
	}
	for _, tc := range []struct {
		name    string
		layered bool
		roles   []string
	}{
		{name: "single layer", roles: []string{""}},
		{name: "layered", layered: true, roles: []string{types.ErofsRoleOverlayLower, ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			layers, again := buildVerityLayers(t, tc.layered), buildVerityLayers(t, tc.layered)
			require.Len(t, layers, len(tc.roles))
			for i, l := range layers {
				digest, err := l.Digest()
				require.NoError(t, err)
				digestAgain, err := again[i].Digest()
				require.NoError(t, err)
				require.Equal(t, digest, digestAgain, "layer[%d] is not reproducible", i)

				erl := l.(*erofsLayer)
				anns := erl.LayerAnnotations()
				require.Equal(t, tc.roles[i], anns[types.ErofsRoleAnnotation], "layer[%d]", i)

				offset := anns[types.ErofsVerityHashOffsetAnnotation]
				at, err := strconv.Atoi(offset)
				require.NoError(t, err, "layer[%d]", i)
				blob, err := os.ReadFile(erl.path)
				require.NoError(t, err)
				require.Zero(t, at%verityBlockSize, "layer[%d]: hash offset %d", i, at)
				require.True(t, at > 0 && at < len(blob), "layer[%d]: hash offset %d of %d bytes", i, at, len(blob))
				require.True(t, bytes.HasPrefix(blob[at:], []byte("verity\x00\x00")), "layer[%d]: no superblock at %d", i, at)
				_, err = erofs.Open(bytes.NewReader(blob))
				require.NoError(t, err, "layer[%d]", i)

				if veritysetup != "" {
					root := strings.TrimPrefix(anns[types.ErofsVerityRootDigestAnnotation], "sha256:")
					out, err := exec.Command(veritysetup, "verify", "--hash-offset="+offset, erl.path, erl.path, root).CombinedOutput()
					require.NoError(t, err, "veritysetup rejected layer[%d]:\n%s", i, out)
				}
			}
		})
	}
}
