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

package apk

import (
	"archive/tar"
	"bytes"
	"crypto/sha1" //nolint:gosec // apk's Q1 file checksum format
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	apkfs "chainguard.dev/apko/pkg/apk/fs"
)

// liveEntry is one tar entry for installLive.
type liveEntry struct {
	name, content, link string
}

func liveTar(t *testing.T, entries ...liveEntry) *bytes.Reader {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: 0o644}
		switch {
		case e.link != "":
			h.Typeflag, h.Linkname, h.Mode = tar.TypeSymlink, e.link, 0o777
		case e.content == "" && e.name[len(e.name)-1] == '/':
			h.Typeflag, h.Mode = tar.TypeDir, 0o755
		default:
			h.Typeflag, h.Size = tar.TypeReg, int64(len(e.content))
		}
		require.NoError(t, tw.WriteHeader(h))
		if h.Typeflag == tar.TypeReg {
			_, err := tw.Write([]byte(e.content))
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	return bytes.NewReader(buf.Bytes())
}

// liveDirs remembers each test APK's root so fixtures written after New can be
// picked up: dirFS keeps its own view of the tree, and the real tool opens the
// root only after it is populated.
var liveDirs = map[*APK]string{}

func reopen(t *testing.T, a *APK) {
	t.Helper()
	a.fs = apkfs.DirFS(t.Context(), liveDirs[a])
	require.NotNil(t, a.fs)
}

// liveAPK returns an APK over a real directory, in live-root mode or not.
func liveAPK(t *testing.T, live bool) (*APK, string) {
	t.Helper()
	dir := t.TempDir()
	fsys := apkfs.DirFS(t.Context(), dir)
	require.NotNil(t, fsys)
	a, err := New(t.Context(), WithFS(fsys), WithIgnoreMknodErrors(true), WithLiveRoot(live))
	require.NoError(t, err)
	liveDirs[a] = dir
	return a, dir
}

func put(t *testing.T, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
	require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
}

func read(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	require.NoError(t, err)
	return string(b)
}

func recorded(headers []tar.Header, name string) bool {
	for _, h := range headers {
		if h.Name == name {
			return true
		}
	}
	return false
}

func installLive(t *testing.T, a *APK, pkg *Package, entries ...liveEntry) ([]tar.Header, error) {
	t.Helper()
	reopen(t, a)
	return a.installAPKFiles(t.Context(), liveTar(t, entries...), pkg)
}

func TestLiveRootReplacesUnownedFile(t *testing.T) {
	pkg := &Package{Name: "p", Origin: "p"}

	live, dir := liveAPK(t, true)
	put(t, dir, "usr/bin/x", "old")
	headers, err := installLive(t, live, pkg, liveEntry{name: "usr/bin/x", content: "new"})
	require.NoError(t, err)
	require.Equal(t, "new", read(t, dir, "usr/bin/x"))
	require.True(t, recorded(headers, "usr/bin/x"))

	// An image build must keep refusing: there, an unowned file is a bug.
	strict, dir := liveAPK(t, false)
	put(t, dir, "usr/bin/x", "old")
	_, err = installLive(t, strict, pkg, liveEntry{name: "usr/bin/x", content: "new"})
	require.Error(t, err)
	require.Equal(t, "old", read(t, dir, "usr/bin/x"))
}

// An upgrade forgets the old record before installing the new one, so every
// file whose content did not change is "existing, identical, unowned". It must
// still be recorded or the package would lose ownership of its own files.
func TestLiveRootClaimsIdenticalUnownedFile(t *testing.T) {
	pkg := &Package{Name: "p", Origin: "p"}

	live, dir := liveAPK(t, true)
	put(t, dir, "usr/bin/x", "same")
	headers, err := installLive(t, live, pkg, liveEntry{name: "usr/bin/x", content: "same"})
	require.NoError(t, err)
	require.True(t, recorded(headers, "usr/bin/x"), "identical unowned file must be recorded")
	require.Equal(t, pkg, live.installedFiles["usr/bin/x"])
	require.Equal(t, "Q1"+base64.StdEncoding.EncodeToString(sum("same")), headerSum(t, headers, "usr/bin/x"))

	// Image builds keep the existing behaviour: nothing is claimed and no
	// checksum is computed for the existing file.
	strict, dir := liveAPK(t, false)
	put(t, dir, "usr/bin/x", "same")
	headers, err = installLive(t, strict, pkg, liveEntry{name: "usr/bin/x", content: "same"})
	require.NoError(t, err)
	require.NotContains(t, strict.installedFiles, "usr/bin/x")
	require.Empty(t, headerSumOrEmpty(headers, "usr/bin/x"))
}

func TestLiveRootClaimsIdenticalUnownedSymlink(t *testing.T) {
	pkg := &Package{Name: "p", Origin: "p"}

	live, dir := liveAPK(t, true)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "usr/lib"), 0o755))
	require.NoError(t, os.Symlink("libx.so.1", filepath.Join(dir, "usr/lib/libx.so")))
	headers, err := installLive(t, live, pkg, liveEntry{name: "usr/lib/libx.so", link: "libx.so.1"})
	require.NoError(t, err)
	require.True(t, recorded(headers, "usr/lib/libx.so"))

	// A symlink another package owns is not claimed a second time.
	other := &Package{Name: "q", Origin: "q"}
	live.installedFiles["usr/lib/libx.so"] = other
	headers, err = installLive(t, live, pkg, liveEntry{name: "usr/lib/libx.so", link: "libx.so.1"})
	require.NoError(t, err)
	require.False(t, recorded(headers, "usr/lib/libx.so"))
	require.Equal(t, other, live.installedFiles["usr/lib/libx.so"])

	strict, dir := liveAPK(t, false)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "usr/lib"), 0o755))
	require.NoError(t, os.Symlink("libx.so.1", filepath.Join(dir, "usr/lib/libx.so")))
	headers, err = installLive(t, strict, pkg, liveEntry{name: "usr/lib/libx.so", link: "libx.so.1"})
	require.NoError(t, err)
	require.False(t, recorded(headers, "usr/lib/libx.so"))
}

func TestLiveRootReplacesDifferentSymlink(t *testing.T) {
	live, dir := liveAPK(t, true)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "usr/lib"), 0o755))
	// Absolute and dangling: Stat-based checks would miss it or leave the root.
	require.NoError(t, os.Symlink("/nonexistent/target", filepath.Join(dir, "usr/lib/libx.so")))
	_, err := installLive(t, live, &Package{Name: "p", Origin: "p"}, liveEntry{name: "usr/lib/libx.so", link: "libx.so.2"})
	require.NoError(t, err)
	got, err := os.Readlink(filepath.Join(dir, "usr/lib/libx.so"))
	require.NoError(t, err)
	require.Equal(t, "libx.so.2", got)
}

func TestLiveRootReplacesDanglingSymlinkWithFile(t *testing.T) {
	live, dir := liveAPK(t, true)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "usr/bin"), 0o755))
	require.NoError(t, os.Symlink("/nonexistent/busybox", filepath.Join(dir, "usr/bin/clear")))
	_, err := installLive(t, live, &Package{Name: "p", Origin: "p"}, liveEntry{name: "usr/bin/clear", content: "real"})
	require.NoError(t, err)
	fi, err := os.Lstat(filepath.Join(dir, "usr/bin/clear"))
	require.NoError(t, err)
	require.True(t, fi.Mode().IsRegular())
	require.Equal(t, "real", read(t, dir, "usr/bin/clear"))
}

func TestLiveRootOwnership(t *testing.T) {
	owner := &Package{Name: "a", Origin: "a"}
	for name, tc := range map[string]struct {
		pkg     *Package
		wantErr bool
	}{
		"different origin conflicts":  {&Package{Name: "b", Origin: "b"}, true},
		"same origin may overwrite":   {&Package{Name: "b", Origin: "a"}, false},
		"explicit replaces":           {&Package{Name: "b", Origin: "b", Replaces: []string{"a"}}, false},
		"owner is replaced by others": {&Package{Name: "b", Origin: "b"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			a, dir := liveAPK(t, true)
			put(t, dir, "usr/bin/x", "from a")
			a.installedFiles["usr/bin/x"] = owner
			_, err := installLive(t, a, tc.pkg, liveEntry{name: "usr/bin/x", content: "from b"})
			if tc.wantErr {
				var conflict FileConflictError
				require.True(t, errors.As(err, &conflict), "got %v", err)
				require.Equal(t, "from a", read(t, dir, "usr/bin/x"))
				return
			}
			require.NoError(t, err)
			require.Equal(t, "from b", read(t, dir, "usr/bin/x"))
		})
	}
}

func TestLiveRootKeepsProtectedConfig(t *testing.T) {
	pkg := &Package{Name: "p", Origin: "p"}

	a, dir := liveAPK(t, true)
	put(t, dir, "etc/app.conf", "mine")
	headers, err := installLive(t, a, pkg, liveEntry{name: "etc/app.conf", content: "theirs"})
	require.NoError(t, err)
	require.Equal(t, "mine", read(t, dir, "etc/app.conf"), "an existing config file must survive")
	require.Equal(t, "theirs", read(t, dir, "etc/app.conf.apk-new"))
	require.True(t, recorded(headers, "etc/app.conf"))
	// apk records the package's checksum, not the user's file's.
	require.Equal(t, "Q1"+base64.StdEncoding.EncodeToString(sum("theirs")), headerSum(t, headers, "etc/app.conf"))

	// Identical content needs no .apk-new.
	a, dir = liveAPK(t, true)
	put(t, dir, "etc/app.conf", "theirs")
	_, err = installLive(t, a, pkg, liveEntry{name: "etc/app.conf", content: "theirs"})
	require.NoError(t, err)
	require.NoFileExists(t, filepath.Join(dir, "etc/app.conf.apk-new"))

	// Outside etc/ nothing is protected.
	a, dir = liveAPK(t, true)
	put(t, dir, "usr/share/app.conf", "mine")
	_, err = installLive(t, a, pkg, liveEntry{name: "usr/share/app.conf", content: "theirs"})
	require.NoError(t, err)
	require.Equal(t, "theirs", read(t, dir, "usr/share/app.conf"))
	require.NoFileExists(t, filepath.Join(dir, "usr/share/app.conf.apk-new"))
}

func TestProtectedPathsConfig(t *testing.T) {
	for name, tc := range map[string]struct {
		rules string
		path  string
		want  bool
	}{
		"default etc":           {"", "etc/passwd", true},
		"default outside etc":   {"", "usr/share/x", false},
		"unprotect a file":      {"-etc/app.conf\n", "etc/app.conf", false},
		"unprotect leaves rest": {"-etc/app.conf\n", "etc/other", false},
		"protect elsewhere":     {"+usr/share/conf\n", "usr/share/conf/x", true},
		"bang unprotects":       {"+etc\n!etc/app.d\n", "etc/app.d/x", false},
		"comments ignored":      {"# note\n+var/lib/x\n", "var/lib/x", true},
		"later rule wins":       {"+etc/x\n-etc/x\n", "etc/x", false},
	} {
		t.Run(name, func(t *testing.T) {
			a, dir := liveAPK(t, true)
			if tc.rules != "" {
				put(t, dir, "etc/apk/protected_paths.d/test.list", tc.rules)
			}
			reopen(t, a)
			require.Equal(t, tc.want, a.isProtectedPath(tc.path))
		})
	}
}

func TestLiveRootUnprotectedConfigIsReplaced(t *testing.T) {
	a, dir := liveAPK(t, true)
	put(t, dir, "etc/apk/protected_paths.d/test.list", "-etc/app.conf\n")
	put(t, dir, "etc/app.conf", "mine")
	_, err := installLive(t, a, &Package{Name: "p", Origin: "p"}, liveEntry{name: "etc/app.conf", content: "theirs"})
	require.NoError(t, err)
	require.Equal(t, "theirs", read(t, dir, "etc/app.conf"))
	require.NoFileExists(t, filepath.Join(dir, "etc/app.conf.apk-new"))
}

func TestLoadInstalledOwners(t *testing.T) {
	a, dir := liveAPK(t, true)
	put(t, dir, "usr/lib/apk/db/installed", "C:Q1aaaaaaaaaaaaaaaaaaaaaaaaaaa=\nP:one\nV:1.0-r0\nA:x86_64\nF:usr\nF:usr/bin\nR:one\nZ:Q1bbbbbbbbbbbbbbbbbbbbbbbbbbb=\n\n"+
		"C:Q1ccccccccccccccccccccccccccc=\nP:two\nV:2.0-r0\nA:x86_64\nF:etc\nR:two.conf\nZ:Q1ddddddddddddddddddddddddddd=\n\n")
	reopen(t, a)
	require.NoError(t, a.LoadInstalledOwners())
	require.Equal(t, "one", a.installedFiles["usr/bin/one"].Name)
	require.Equal(t, "two", a.installedFiles["etc/two.conf"].Name)
	require.NotContains(t, a.installedFiles, "usr/bin", "directories are not owned files")
	require.NotContains(t, a.installedFiles, "usr/bin/missing")
}

func sum(s string) []byte {
	h := sha1.Sum([]byte(s)) //nolint:gosec
	return h[:]
}

func headerSum(t *testing.T, headers []tar.Header, name string) string {
	t.Helper()
	for _, h := range headers {
		if h.Name == name {
			return h.PAXRecords[paxRecordsChecksumKey]
		}
	}
	t.Fatalf("no header for %s", name)
	return ""
}

func headerSumOrEmpty(headers []tar.Header, name string) string {
	for _, h := range headers {
		if h.Name == name {
			return h.PAXRecords[paxRecordsChecksumKey]
		}
	}
	return ""
}
