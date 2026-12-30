// Copyright 2023 Chainguard, Inc.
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

package cli_test

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/validate"
	"github.com/stretchr/testify/require"

	"chainguard.dev/apko/internal/cli"
	"chainguard.dev/apko/pkg/build"
	"chainguard.dev/apko/pkg/build/types"
	"chainguard.dev/apko/pkg/sbom/generator/spdx"
)

func TestBuild(t *testing.T) {
	unsetSourceDateEpoch(t)

	ctx := t.Context()
	tmp := t.TempDir()

	golden := filepath.Join("testdata", "golden")
	goldenSboms := filepath.Join(golden, "sboms")
	config := filepath.Join("testdata", "apko.yaml")

	archs := types.ParseArchitectures([]string{"amd64", "arm64"})
	opts := []build.Option{
		build.WithConfig(config, []string{}),
		build.WithSBOMGenerators(spdx.New()),
		build.WithTags("golden:latest"),
		build.WithAnnotations(map[string]string{
			"org.opencontainers.image.vendor": "Vendor",
			"org.opencontainers.image.title":  "Title",
		}),
	}

	sbomPath := filepath.Join(tmp, "sboms")
	err := os.MkdirAll(sbomPath, 0o750)
	require.NoError(t, err)

	err = cli.BuildCmd(ctx, "golden:latest", tmp, archs, []string{}, true, sbomPath, withIsolatedDirs(t, opts...)...)
	require.NoError(t, err)

	root, err := layout.ImageIndexFromPath(tmp)
	require.NoError(t, err)

	gold, err := layout.ImageIndexFromPath(golden)
	require.NoError(t, err)

	// Not strictly necessary, but this will validate that the index is well-formed.
	require.NoError(t, validate.Index(root))
	require.NoError(t, validate.Index(gold))

	// TODO: We should diff manifests and layer contents.
	got, err := root.Digest()
	require.NoError(t, err)

	want, err := gold.Digest()
	require.NoError(t, err)

	require.Equal(t, want, got)

	// Check that the sbomPath is not empty.
	sboms, err := os.ReadDir(goldenSboms)
	require.NoError(t, err)
	require.NotEmpty(t, sboms)

	for _, s := range sboms {
		goldSbom := filepath.Join(goldenSboms, s.Name())
		sbom := filepath.Join(sbomPath, s.Name())

		want, err := os.ReadFile(goldSbom)
		require.NoError(t, err)

		got, err := os.ReadFile(sbom)
		require.NoError(t, err)

		if bytes.Equal(want, got) {
			continue
		}

		// https://github.com/google/go-cmp/issues/224#issuecomment-650429859
		transformJSON := cmp.FilterValues(func(x, y []byte) bool {
			return json.Valid(x) && json.Valid(y)
		}, cmp.Transformer("ParseJSON", func(in []byte) (out any) {
			if err := json.Unmarshal(in, &out); err != nil {
				panic(err) // should never occur given previous filter to ensure valid JSON
			}
			return out
		}))

		if diff := cmp.Diff(want, got, transformJSON); diff != "" {
			t.Errorf("Mismatched SBOMs (-%q +%q):\n%s", goldSbom, sbom, diff)
		}
	}
}

func TestBuildWithBase(t *testing.T) {
	unsetSourceDateEpoch(t)

	// top_image golden file can be regenerated using ./internal/cli/testdata/regenerate_golden_top_image.sh script.

	// TODO(sfc-gh-mhazy) Check sboms after base image support is reflected in them.

	ctx := t.Context()
	tmp := t.TempDir()
	apkoTempDir := t.TempDir()

	golden := filepath.Join("testdata", "top_image")
	config := filepath.Join("testdata", "image_on_top.apko.yaml")
	lockfile := filepath.Join("testdata", "image_on_top.apko.lock.json")

	archs := types.ParseArchitectures([]string{"amd64", "arm64"})
	opts := []build.Option{build.WithConfig(config, []string{}), build.WithSBOMGenerators(spdx.New()), build.WithTags("golden_top:latest"), build.WithLockFile(lockfile), build.WithTempDir(apkoTempDir)}

	sbomPath := filepath.Join(tmp, "sboms")
	err := os.MkdirAll(sbomPath, 0o750)
	require.NoError(t, err)

	err = cli.BuildCmd(ctx, "golden_top:latest", tmp, archs, []string{}, true, sbomPath, withIsolatedDirs(t, opts...)...)
	require.NoError(t, err)

	root, err := layout.ImageIndexFromPath(tmp)
	require.NoError(t, err)

	gold, err := layout.ImageIndexFromPath(golden)
	require.NoError(t, err)

	// Not strictly necessary, but this will validate that the index is well-formed.
	require.NoError(t, validate.Index(root))
	require.NoError(t, validate.Index(gold))

	// TODO: We should diff manifests and layer contents.
	got, err := root.Digest()
	require.NoError(t, err)

	want, err := gold.Digest()
	require.NoError(t, err)

	require.Equal(t, want, got)
}

func TestBuildKeepsVCSUrl(t *testing.T) {
	config := filepath.Join(t.TempDir(), "apko.yaml")
	require.NoError(t, os.WriteFile(config, []byte(`contents:
  keyring:
    - ./testdata/melange.rsa.pub
  repositories:
    - ./testdata/packages
  packages:
    - replayout
vcs-url: https://github.com/example/images.git@0123abc
`), 0o600))

	out, sbomPath := t.TempDir(), t.TempDir()
	archs := types.ParseArchitectures([]string{"amd64", "arm64"})
	opts := []build.Option{build.WithConfig(config, []string{}), build.WithSBOMGenerators(spdx.New())}
	require.NoError(t, cli.BuildCmd(t.Context(), "vcs:latest", out, archs, []string{}, true, sbomPath, withIsolatedDirs(t, opts...)...))

	root, err := layout.ImageIndexFromPath(out)
	require.NoError(t, err)
	index, err := root.IndexManifest()
	require.NoError(t, err)
	require.Len(t, index.Manifests, 2)

	for _, desc := range index.Manifests {
		img, err := root.Image(desc.Digest)
		require.NoError(t, err)
		manifest, err := img.Manifest()
		require.NoError(t, err)
		require.Equal(t, "https://github.com/example/images.git", manifest.Annotations["org.opencontainers.image.source"])
		require.Equal(t, "0123abc", manifest.Annotations["org.opencontainers.image.revision"])

		config := readImageFile(t, img, "etc/apko.json")
		require.Contains(t, string(config), "replayout")
		var fields map[string]any
		require.NoError(t, json.Unmarshal(config, &fields))
		require.NotContains(t, fields, "vcs-url")
	}

	for _, sbom := range []string{"sbom-x86_64.spdx.json", "sbom-aarch64.spdx.json"} {
		got, err := os.ReadFile(filepath.Join(sbomPath, sbom))
		require.NoError(t, err)
		var doc spdx.Document
		require.NoError(t, json.Unmarshal(got, &doc))
		i := slices.IndexFunc(doc.Packages, func(p spdx.Package) bool { return p.PrimaryPurpose == "SOURCE" })
		require.GreaterOrEqual(t, i, 0, "%s has no source package", sbom)
		require.Equal(t, "https://github.com/example/images.git@0123abc", doc.Packages[i].DownloadLocation, sbom)
		require.Equal(t, "0123abc", doc.Packages[i].Version, sbom)
	}
}

func readImageFile(t *testing.T, img v1.Image, path string) []byte {
	t.Helper()

	rc := mutate.Extract(img)
	defer rc.Close()
	tr := tar.NewReader(rc)
	for {
		hdr, err := tr.Next()
		require.NoError(t, err, "finding %s", path)
		if hdr.Name == path {
			content, err := io.ReadAll(tr)
			require.NoError(t, err)
			return content
		}
	}
}

// The commit in vcs-url reaches the annotations and SBOMs, but not the layers:
// a new commit alone must not change what is installed.
func TestBuildVCSUrlKeepsLayers(t *testing.T) {
	layers := func(commit string) []string {
		config := filepath.Join(t.TempDir(), "apko.yaml")
		require.NoError(t, os.WriteFile(config, []byte(`contents:
  keyring:
    - ./testdata/melange.rsa.pub
  repositories:
    - ./testdata/packages
  packages:
    - replayout
vcs-url: https://github.com/example/images.git@`+commit+"\n"), 0o600))

		out := t.TempDir()
		archs := types.ParseArchitectures([]string{"amd64", "arm64"})
		opts := []build.Option{build.WithConfig(config, []string{})}
		require.NoError(t, cli.BuildCmd(t.Context(), "vcs:latest", out, archs, []string{}, false, "", withIsolatedDirs(t, opts...)...))

		root, err := layout.ImageIndexFromPath(out)
		require.NoError(t, err)
		index, err := root.IndexManifest()
		require.NoError(t, err)
		require.Len(t, index.Manifests, 2)

		var digests []string
		for _, desc := range index.Manifests {
			img, err := root.Image(desc.Digest)
			require.NoError(t, err)
			manifest, err := img.Manifest()
			require.NoError(t, err)
			for _, layer := range manifest.Layers {
				digests = append(digests, layer.Digest.String())
			}
		}
		return digests
	}

	require.Equal(t, layers("0123abc"), layers("4567def"))
}

func TestBuildFromLockFileMatchesConfig(t *testing.T) {
	unsetSourceDateEpoch(t)

	// Each package depends on the next: package-y, package-x,
	// pretend-baselayout. They install in the reverse of that order, which is
	// not alphabetical.
	config := filepath.Join(t.TempDir(), "apko.yaml")
	require.NoError(t, os.WriteFile(config, []byte(`contents:
  keyring:
    - ./testdata/melange.rsa.pub
    - ./testdata/private_packages/private_pkg_key.rsa.pub
  repositories:
    - ./testdata/packages
    - ./testdata/private_packages/packages
  packages:
    - package-y
    - "!custom-ca-certs-1"
`), 0o600))
	archs := types.ParseArchitectures([]string{"amd64", "arm64"})

	lockfile := filepath.Join(t.TempDir(), "apko.lock.json")
	require.NoError(t, cli.LockCmd(t.Context(), lockfile, archs, withIsolatedDirs(t, build.WithConfig(config, []string{}))))

	buildIndex := func(opts ...build.Option) v1.ImageIndex {
		out := t.TempDir()
		opts = append(opts, build.WithConfig(config, []string{}))
		require.NoError(t, cli.BuildCmd(t.Context(), "lock:latest", out, archs, []string{}, false, "", withIsolatedDirs(t, opts...)...))
		root, err := layout.ImageIndexFromPath(out)
		require.NoError(t, err)
		return root
	}
	packages := func(root v1.ImageIndex) map[string][]string {
		index, err := root.IndexManifest()
		require.NoError(t, err)
		require.Len(t, index.Manifests, len(archs))
		got := make(map[string][]string, len(index.Manifests))
		for _, desc := range index.Manifests {
			img, err := root.Image(desc.Digest)
			require.NoError(t, err)
			var ic types.ImageConfiguration
			require.NoError(t, json.Unmarshal(readImageFile(t, img, "etc/apko.json"), &ic))
			got[desc.Platform.Architecture] = ic.Contents.Packages
		}
		return got
	}

	fromConfig, fromLock := buildIndex(), buildIndex(build.WithLockFile(lockfile))
	if diff := cmp.Diff(packages(fromConfig), packages(fromLock)); diff != "" {
		t.Errorf("packages in etc/apko.json (-config, +lock file):\n%s", diff)
	}

	want, err := fromConfig.Digest()
	require.NoError(t, err)
	got, err := fromLock.Digest()
	require.NoError(t, err)
	require.Equal(t, want, got)
}
