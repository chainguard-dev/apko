// Copyright 2022, 2023 Chainguard, Inc.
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

package build_test

import (
	"archive/tar"
	"context"
	"crypto/sha1" //nolint:gosec // apk's per-file checksum is SHA-1
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"

	"chainguard.dev/apko/pkg/apk/apk"
	"chainguard.dev/apko/pkg/apk/auth"
	"chainguard.dev/apko/pkg/apk/fs"
	apktypes "chainguard.dev/apko/pkg/apk/types"
	"chainguard.dev/apko/pkg/build"
	"chainguard.dev/apko/pkg/build/types"
	"chainguard.dev/apko/pkg/elfmeta"
	"chainguard.dev/apko/pkg/tarfs"
)

// withIsolatedDirs puts a build's disk cache and scratch files in per-test
// directories, ahead of opts so a test can still override them. Left to the
// defaults, the build reads and writes the user's real cache directory and
// creates an apko-temp-* directory under $TMPDIR that nothing removes.
func withIsolatedDirs(t *testing.T, opts ...build.Option) []build.Option {
	t.Helper()

	return append([]build.Option{
		build.WithCache(t.TempDir(), false, apk.NewCache(false)),
		build.WithTempDir(t.TempDir()),
	}, opts...)
}

func TestBuildLayers(t *testing.T) {
	ctx := context.Background()

	opts := []build.Option{
		build.WithConfig("layering.yaml", []string{"testdata"}),
	}

	bc, err := build.New(ctx, fs.NewMemFS(), withIsolatedDirs(t, opts...)...)
	if err != nil {
		t.Fatal(err)
	}

	layers, err := bc.BuildLayers(ctx)
	if err != nil {
		t.Fatal(err)
	}

	require.Len(t, layers, 2)
}

func TestBuildLayersWithEmptyLayering(t *testing.T) {
	ctx := context.Background()

	// Use the empty-layering.yaml file we created in testdata
	opts := []build.Option{
		build.WithConfig("empty-layering.yaml", []string{"testdata"}),
	}

	bc, err := build.New(ctx, fs.NewMemFS(), withIsolatedDirs(t, opts...)...)
	if err != nil {
		t.Fatal(err)
	}

	// Should build successfully and return a single layer
	layers, err := bc.BuildLayers(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Should fall back to the legacy single-layer approach with empty layering
	require.Len(t, layers, 1)

	// BuildLayer should also work with empty layering
	_, _, err = bc.BuildLayer(ctx)
	require.NoError(t, err, "BuildLayer should not fail with empty layering")
}

func TestBuildLayerWithLayeringStrategy(t *testing.T) {
	ctx := context.Background()

	// Use a config with a non-empty layering strategy
	opts := []build.Option{
		build.WithConfig("layering.yaml", []string{"testdata"}),
	}

	bc, err := build.New(ctx, fs.NewMemFS(), withIsolatedDirs(t, opts...)...)
	if err != nil {
		t.Fatal(err)
	}

	// Should return an error when trying to use BuildLayer with a layering strategy
	_, _, err = bc.BuildLayer(ctx)
	require.Error(t, err)
	require.Contains(t, err.Error(), "cannot use BuildLayer with a layering strategy")
}

func TestBuildImage(t *testing.T) {
	ctx := context.Background()

	opts := []build.Option{
		build.WithConfig("apko.yaml", []string{"testdata"}),
	}

	bc, err := build.New(ctx, fs.NewMemFS(), withIsolatedDirs(t, opts...)...)
	if err != nil {
		t.Fatal(err)
	}

	if err := bc.BuildImage(ctx); err != nil {
		t.Fatal(err)
	}

	installed, err := bc.InstalledPackages()
	if err != nil {
		t.Fatal(err)
	}

	require.Len(t, installed, 2)
	require.Equal(t, installed[0].Name, "pretend-baselayout")
	require.Equal(t, installed[0].Version, "1.0.0-r0")
	require.Equal(t, installed[1].Name, "replayout")
	require.Equal(t, installed[1].Version, "1.0.0-r0")
}

// TestStripElfmetaStamps checks that stamps populate ld.so.cache and are
// retained in layers unless stripping is enabled, while other xattrs remain.
func TestStripElfmetaStamps(t *testing.T) {
	const lib, conf = "usr/lib/libstamped.so.1", "/usr/lib\n"
	stamp := string(elfmeta.Info{Dyn: true, Machine: elf.EM_X86_64, Sonames: []string{"libstamped.so.1"}}.Encode())
	reg := func(name, content string, pax map[string]string) tar.Header {
		sum := sha1.Sum([]byte(content)) //nolint:gosec
		pax["APK-TOOLS.checksum.SHA1"] = hex.EncodeToString(sum[:])
		return tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: int64(len(content)), PAXRecords: pax}
	}
	dir := func(name string) tar.Header { return tar.Header{Typeflag: tar.TypeDir, Name: name, Mode: 0o755} }
	// The library is not ELF, so only its stamp can put it in ld.so.cache.
	pkg := fakePackage{
		info: &apktypes.PackageInfo{Name: "stamped", Origin: "stamped", Version: "1", Size: 100},
		entries: []tar.Header{
			dir("etc"), dir("usr"), dir("usr/lib"),
			reg("etc/ld.so.conf", conf, map[string]string{}),
			reg(lib, "not an ELF", map[string]string{"SCHILY.xattr." + elfmeta.Xattr: stamp, "SCHILY.xattr.user.other": "kept"}),
		},
		files: fstest.MapFS{
			"etc/ld.so.conf": {Data: []byte(conf), Mode: 0o644},
			lib:              {Data: []byte("not an ELF"), Mode: 0o644},
		},
		report: reportSHA256,
	}

	for _, strip := range []bool{false, true} {
		bc, err := build.New(t.Context(), tarfs.New(), withIsolatedDirs(t,
			build.WithImageConfiguration(types.ImageConfiguration{Contents: types.ImageContents{Repositories: []string{unusedRepository}}}),
			build.WithArch(types.ParseArchitecture("x86_64")),
			build.WithSourceDateEpoch(time.Unix(1700000000, 0).UTC()),
			build.WithPreResolvedPackages([]apk.PackageContents{pkg}),
			build.WithStripElfmetaStamps(strip),
		)...)
		require.NoError(t, err)
		layers, err := bc.BuildLayers(t.Context())
		require.NoError(t, err)
		require.Len(t, layers, 1)
		rc, err := layers[0].Uncompressed()
		require.NoError(t, err)
		defer rc.Close()

		var pax map[string]string
		var cache []byte
		tr := tar.NewReader(rc)
		for {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			require.NoError(t, err)
			switch hdr.Name {
			case lib:
				pax = hdr.PAXRecords
			case "etc/ld.so.cache":
				cache, err = io.ReadAll(tr)
				require.NoError(t, err)
			}
		}

		require.Contains(t, string(cache), "libstamped.so.1", "strip=%t", strip)
		require.Equal(t, "kept", pax["SCHILY.xattr.user.other"], "strip=%t", strip)
		if strip {
			require.NotContains(t, pax, "SCHILY.xattr."+elfmeta.Xattr)
		} else {
			require.Equal(t, stamp, pax["SCHILY.xattr."+elfmeta.Xattr])
		}
	}
}

func TestLockImageConfigurationWithoutDiskCache(t *testing.T) {
	cacheDir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cacheDir)

	srv := httptest.NewServer(http.FileServer(http.Dir("testdata/packages")))
	defer srv.Close()

	ic := types.ImageConfiguration{
		Contents: types.ImageContents{
			Repositories: []string{srv.URL},
			Keyring:      []string{srv.URL + "/melange.rsa.pub"},
			Packages:     []string{"pretend-baselayout"},
		},
		Archs: []types.Architecture{types.ParseArchitecture("amd64")},
	}

	_, _, err := build.LockImageConfiguration(t.Context(), ic, build.WithoutDiskCache())
	require.NoError(t, err)

	entries, err := os.ReadDir(cacheDir)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestLockImageConfigurationOfflineWithoutDiskCache(t *testing.T) {
	t.Run("local repository", func(t *testing.T) {
		repository, err := filepath.Abs("testdata/packages")
		require.NoError(t, err)

		ic := types.ImageConfiguration{
			Contents: types.ImageContents{
				Repositories: []string{repository},
				Keyring:      []string{filepath.Join(repository, "melange.rsa.pub")},
				Packages:     []string{"pretend-baselayout"},
			},
			Archs: []types.Architecture{types.ParseArchitecture("amd64")},
		}

		_, _, err = build.LockImageConfiguration(t.Context(), ic,
			build.WithOffline(true),
			build.WithoutDiskCache(),
		)
		require.NoError(t, err)
	})

	t.Run("remote repository", func(t *testing.T) {
		var requests atomic.Int64
		files := http.FileServer(http.Dir("testdata/packages"))
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			files.ServeHTTP(w, r)
		}))
		defer srv.Close()

		ic := types.ImageConfiguration{
			Contents: types.ImageContents{
				Repositories: []string{srv.URL},
				Keyring:      []string{srv.URL + "/melange.rsa.pub"},
				Packages:     []string{"pretend-baselayout"},
			},
			Archs: []types.Architecture{types.ParseArchitecture("amd64")},
		}

		_, _, err := build.LockImageConfiguration(t.Context(), ic,
			build.WithCache(t.TempDir(), true, apk.NewCache(false)),
			build.WithoutDiskCache(),
		)
		var got *apk.OfflineNetworkError
		require.ErrorAs(t, err, &got)
		require.Equal(t, &apk.OfflineNetworkError{
			Method: http.MethodGet,
			URL:    srv.URL + "/melange.rsa.pub",
		}, got)
		require.Equal(t, int64(0), requests.Load())
	})
}

func TestDiskCacheOptions(t *testing.T) {
	sharedCache := apk.NewCache(false)

	tests := []struct {
		name        string
		options     []build.Option
		wantEnabled bool
	}{
		{
			name:        "default",
			wantEnabled: true,
		},
		{
			name:    "disabled",
			options: []build.Option{build.WithoutDiskCache()},
		},
		{
			name: "empty directory enables automatic location",
			options: []build.Option{
				build.WithoutDiskCache(),
				build.WithCache("", false, sharedCache),
			},
			wantEnabled: true,
		},
		{
			name: "last option disables",
			options: []build.Option{
				build.WithCache("custom", false, sharedCache),
				build.WithoutDiskCache(),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _, err := build.NewOptions(tt.options...)
			require.NoError(t, err)
			require.Equal(t, tt.wantEnabled, got.DiskCacheEnabled)
		})
	}
}

func TestBuildImageWithCertPackages(t *testing.T) {
	ctx := context.Background()

	opts := []build.Option{
		build.WithConfig("apko-certs.yaml", []string{"testdata"}),
	}

	fsys := fs.NewMemFS()

	// Pre-create the CA bundle file (in a real image, the ca-certificates
	// package provides this). installCertificates only appends to existing
	// bundles.
	require.NoError(t, fsys.MkdirAll("etc/ssl/certs", 0o755))
	require.NoError(t, fsys.WriteFile("etc/ssl/certs/ca-certificates.crt", []byte{}, 0o644))

	bc, err := build.New(ctx, fsys, withIsolatedDirs(t, opts...)...)
	if err != nil {
		t.Fatal(err)
	}

	if err := bc.BuildImage(ctx); err != nil {
		t.Fatal(err)
	}

	installed, err := bc.InstalledPackages()
	if err != nil {
		t.Fatal(err)
	}

	// Should have pretend-baselayout + custom-ca-certs-1 + custom-ca-certs-2.
	require.Len(t, installed, 3)

	// Verify the CA bundle contains all 4 certificates.
	bundlePath := "etc/ssl/certs/ca-certificates.crt"
	bundleData, err := fsys.ReadFile(bundlePath)
	require.NoError(t, err, "CA bundle should exist at %s", bundlePath)

	bundle := string(bundleData)
	require.Contains(t, bundle, "-----BEGIN CERTIFICATE-----")

	// Count the number of certificates in the bundle.
	certCount := strings.Count(bundle, "-----BEGIN CERTIFICATE-----")
	require.Equal(t, 4, certCount, "expected 4 certificates in the CA bundle, got %d", certCount)

	// Verify individual cert files exist in the filesystem (installed by packages).
	certPaths := []string{
		"usr/local/share/ca-certificates/cert-a.crt",
		"usr/local/share/ca-certificates/cert-b.crt",
		"usr/local/share/ca-certificates/cert-c.crt",
		"usr/local/share/ca-certificates/cert-d.crt",
	}
	for _, p := range certPaths {
		_, err := fsys.Stat(p)
		require.NoError(t, err, "cert file %s should exist", p)
	}

	// A sha256 sidecar should be written next to the bundle, in sha256sum -c
	// format, matching the final (post-append) contents of the bundle.
	sidecarPath := "etc/ssl/certs/.ca-certificates.crt.sha256"
	sidecarData, err := fsys.ReadFile(sidecarPath)
	require.NoError(t, err, "CA bundle checksum sidecar should exist at %s", sidecarPath)

	sum := sha256.Sum256(bundleData)
	require.Equal(t,
		fmt.Sprintf("%s  ca-certificates.crt\n", hex.EncodeToString(sum[:])),
		string(sidecarData),
		"sidecar must record the sha256 of the updated bundle")
}

func TestBuildImageFromLockFile(t *testing.T) {
	ctx := context.Background()

	opts := []build.Option{
		build.WithConfig(filepath.Join("testdata", "apko.yaml"), []string{}),
		build.WithLockFile(filepath.Join("testdata", "apko.lock.json")),
	}

	bc, err := build.New(ctx, fs.NewMemFS(), withIsolatedDirs(t, opts...)...)
	if err != nil {
		t.Fatal(err)
	}

	if err := bc.BuildImage(ctx); err != nil {
		t.Fatal(err)
	}

	installed, err := bc.InstalledPackages()
	if err != nil {
		t.Fatal(err)
	}

	require.Len(t, installed, 2)
	require.Equal(t, installed[0].Name, "pretend-baselayout")
	require.Equal(t, installed[0].Version, "1.0.0-r0")
	require.Equal(t, installed[1].Name, "replayout")
	require.Equal(t, installed[1].Version, "1.0.0-r0")
}

func TestBuildImageFromTooOldResolvedFile(t *testing.T) {
	ctx := context.Background()

	opts := []build.Option{
		build.WithConfig(filepath.Join("testdata", "apko.yaml"), []string{}),
		build.WithLockFile(filepath.Join("testdata", "apko.pre-0.13.lock.json")),
	}

	bc, err := build.New(ctx, fs.NewMemFS(), withIsolatedDirs(t, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	err = bc.BuildImage(ctx)
	require.Equal(t, "failed getting packages for install from lockfile testdata/apko.pre-0.13.lock.json: "+
		"locked package pretend-baselayout has missing checksum (please regenerate the lock file with Apko >=0.13)",
		err.Error())
}

// TestBuildImageOnExcludingBase checks that an image built on a base whose
// package list has a !name entry keeps the base's exclusion, with its own
// exclusions, in a single .apko-excluded record.
func TestBuildImageOnExcludingBase(t *testing.T) {
	ctx := t.Context()
	arch := types.ParseArchitecture("amd64")
	contents := types.ImageContents{
		Keyring:      []string{filepath.Join("testdata", "melange.rsa.pub")},
		Repositories: []string{filepath.Join("testdata", "packages")},
	}

	// Build the base with !custom-ca-certs-1 and keep its installed
	// database as the base image's APKINDEX.
	baseContents := contents
	baseContents.Packages = []string{"pretend-baselayout", "!custom-ca-certs-1"}
	baseFS := fs.NewMemFS()
	base, err := build.New(ctx, baseFS, withIsolatedDirs(t,
		build.WithImageConfiguration(types.ImageConfiguration{Contents: baseContents}),
		build.WithArch(arch))...)
	require.NoError(t, err)
	require.NoError(t, base.BuildImage(ctx))
	installed, err := baseFS.ReadFile("usr/lib/apk/db/installed")
	require.NoError(t, err)
	apkIndex := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(apkIndex, arch.ToAPK()), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(apkIndex, arch.ToAPK(), "APKINDEX"), installed, 0o644))

	for _, tt := range []struct {
		name     string
		packages []string
		want     []string
	}{{
		name:     "own exclusion",
		packages: []string{"replayout", "!custom-ca-certs-2"},
		want:     []string{"!custom-ca-certs-1", "!custom-ca-certs-2"},
	}, {
		name:     "no exclusion",
		packages: []string{"replayout"},
		want:     []string{"!custom-ca-certs-1"},
	}, {
		name:     "same exclusion",
		packages: []string{"replayout", "!custom-ca-certs-1"},
		want:     []string{"!custom-ca-certs-1"},
	}} {
		for mode, lockfile := range map[string]string{
			"resolved": "",
			// The lockfile holds replayout only, as apko lock leaves out
			// the packages of the base.
			"lockfile": filepath.Join("testdata", "image_on_top.apko.lock.json"),
		} {
			t.Run(tt.name+"/"+mode, func(t *testing.T) {
				ctx := t.Context()
				topContents := contents
				topContents.Packages = tt.packages
				topContents.BaseImage = &types.BaseImageDescriptor{
					Image:    filepath.Join("testdata", "base_image"),
					APKIndex: apkIndex,
				}
				opts := []build.Option{
					build.WithImageConfiguration(types.ImageConfiguration{Contents: topContents}),
					build.WithArch(arch),
				}
				if lockfile != "" {
					opts = append(opts, build.WithLockFile(lockfile))
				}
				fsys := fs.NewMemFS()
				bc, err := build.New(ctx, fsys, withIsolatedDirs(t, opts...)...)
				require.NoError(t, err)
				require.NoError(t, bc.BuildImage(ctx))

				installed, err := bc.InstalledPackages()
				require.NoError(t, err)
				var records [][]string
				for _, pkg := range installed {
					if pkg.Name == ".apko-excluded" {
						records = append(records, pkg.Dependencies)
					}
				}
				require.Equal(t, [][]string{tt.want}, records)

				world, err := fsys.ReadFile("etc/apk/world")
				require.NoError(t, err)
				entries := strings.Fields(string(world))
				require.Equal(t, 1, strings.Count(string(world), ".apko-excluded=0-r0\n"), "world:\n%s", world)
				for _, w := range tt.want {
					require.Contains(t, entries, w)
				}
			})
		}
	}
}

func TestAuth_good(t *testing.T) {
	called := false
	testUser, testPass := "user", "pass"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "234")
		if r.Method == http.MethodHead {
			return
		}

		called = true
		if gotuser, gotpass, ok := r.BasicAuth(); !ok || gotuser != testUser || gotpass != testPass {
			t.Logf("got user: %q, pass: %q", gotuser, gotpass)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		http.FileServer(http.Dir("testdata/packages")).ServeHTTP(w, r)
	}))
	defer s.Close()
	host := strings.TrimPrefix(s.URL, "http://")

	ctx := context.Background()
	bc, err := build.New(ctx, fs.NewMemFS(), withIsolatedDirs(t,
		build.WithImageConfiguration(types.ImageConfiguration{
			Contents: types.ImageContents{
				Repositories: []string{s.URL},
				Keyring:      []string{s.URL + "/melange.rsa.pub"},
				Packages:     []string{"pretend-baselayout"},
			},
			Archs: types.ParseArchitectures([]string{"amd64", "arm64"}),
		}),
		build.WithAuthenticator(auth.StaticAuth(host, testUser, testPass)))...)
	if err != nil {
		t.Fatal(err)
	}
	err = bc.BuildImage(ctx)
	require.NoError(t, err, "build image failed")
	require.True(t, called)
}

func TestAuth_bad(t *testing.T) {
	called := false
	testUser, testPass := "user", "pass"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "345")
		if r.Method == http.MethodHead {
			return
		}

		called = true
		if gotuser, gotpass, ok := r.BasicAuth(); !ok || gotuser != testUser || gotpass != testPass {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		http.FileServer(http.Dir("testdata/packages")).ServeHTTP(w, r)
	}))
	defer s.Close()
	host := strings.TrimPrefix(s.URL, "http://")

	ctx := context.Background()
	_, err := build.New(ctx, fs.NewMemFS(), withIsolatedDirs(t,
		build.WithImageConfiguration(types.ImageConfiguration{
			Contents: types.ImageContents{
				Keyring: []string{s.URL + "/melange.rsa.pub"},
				// We don't even need to specify repository or packages, since keyring init will fail without auth.
			},
			Archs: types.ParseArchitectures([]string{"amd64", "arm64"}),
		}),
		build.WithAuthenticator(auth.StaticAuth(host, "baduser", "badpass")),
	)...)
	require.Error(t, err, "build should have failed to init keyring")
	require.True(t, called)
}

func TestRepositoryOrderPreserved(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/z/"):
			r.URL.Path = strings.TrimPrefix(r.URL.Path, "/z")
		case strings.HasPrefix(r.URL.Path, "/a/"):
			r.URL.Path = strings.TrimPrefix(r.URL.Path, "/a")
		case strings.HasPrefix(r.URL.Path, "/extra/"):
			r.URL.Path = strings.TrimPrefix(r.URL.Path, "/extra")
		}
		http.FileServer(http.Dir("testdata/packages")).ServeHTTP(w, r)
	}))
	defer srv.Close()

	repoZ := srv.URL + "/z"
	repoA := srv.URL + "/a"
	repoExtra := srv.URL + "/extra"

	ic := types.ImageConfiguration{
		Contents: types.ImageContents{
			BuildRepositories:       []string{repoZ, repoA, repoZ},
			Repositories:            []string{repoZ, repoA, repoZ},
			RuntimeOnlyRepositories: []string{repoExtra, repoA},
			Keyring:                 []string{srv.URL + "/melange.rsa.pub"},
			Packages:                []string{"pretend-baselayout"},
		},
		Archs: []types.Architecture{types.ParseArchitecture("amd64")},
	}

	ics, _, resolvedPkgs, err := build.LockImageConfigurationWithPackages(t.Context(), ic,
		build.WithoutDiskCache(),
		build.WithExtraBuildRepos([]string{repoExtra, repoZ}),
		build.WithExtraRepos([]string{repoExtra, repoZ}),
	)
	require.NoError(t, err)
	require.Equal(t, []string{repoZ, repoA, repoExtra}, ics["index"].Contents.BuildRepositories)
	require.Equal(t, []string{repoZ, repoA, repoExtra}, ics["index"].Contents.Repositories)

	archPkgs := resolvedPkgs[types.ParseArchitecture("amd64")]
	require.NotEmpty(t, archPkgs)
	found := false
	for _, p := range archPkgs {
		if p.Name == "pretend-baselayout" {
			found = true
			require.True(t, strings.HasPrefix(p.URL(), repoZ+"/"), "expected package from first repository %s, got %s", repoZ, p.URL())
		}
	}
	require.True(t, found, "expected pretend-baselayout in resolved packages")

	fsys := fs.NewMemFS()
	bc, err := build.New(t.Context(), fsys, withIsolatedDirs(t,
		build.WithImageConfiguration(ic),
		build.WithArch(types.ParseArchitecture("amd64")),
		build.WithExtraRepos([]string{repoExtra, repoZ}),
	)...)
	require.NoError(t, err)
	require.NoError(t, bc.BuildImage(t.Context()))

	reposData, err := fsys.ReadFile("etc/apk/repositories")
	require.NoError(t, err)
	require.Equal(t, strings.Join([]string{repoZ, repoA, repoExtra}, "\n")+"\n", string(reposData))
}
