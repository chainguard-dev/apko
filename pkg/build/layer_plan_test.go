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

package build_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1" //nolint:gosec // APK per-file checksums are SHA-1
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/go-cmp/cmp"

	"chainguard.dev/apko/pkg/apk/apk"
	apktypes "chainguard.dev/apko/pkg/apk/types"
	"chainguard.dev/apko/pkg/build"
	"chainguard.dev/apko/pkg/build/types"
	"chainguard.dev/apko/pkg/tarfs"
)

// fakePackage holds package metadata, tar headers, and file data.
type fakePackage struct {
	info    *apktypes.PackageInfo
	entries []tar.Header
	files   fstest.MapFS
	report  func(name string, data []byte) string
}

func (p fakePackage) PkgInfo() (*apktypes.PackageInfo, error) { return p.info, nil }
func (p fakePackage) ControlSection() ([]byte, error)         { return []byte("control " + p.info.Name), nil }
func (p fakePackage) ControlData() ([]byte, error)            { return nil, nil }
func (p fakePackage) Size() int64                             { return int64(p.info.Size) }
func (p fakePackage) Entries() ([]tar.Header, error)          { return p.entries, nil }
func (p fakePackage) FS() fs.FS                               { return digestingFS{p.files, p.report} }

// digestingFS implements apk.ContentDigester for package contents.
// It uses report to return digests without reading files.
type digestingFS struct {
	fstest.MapFS
	report func(name string, data []byte) string
}

func (d digestingFS) ContentDigest(name string) (string, bool) {
	f, ok := d.MapFS[name]
	if !ok {
		return "", false
	}
	return d.report(name, f.Data), true
}

// sha256Of returns a digest in the format used when planning hashes content.
func sha256Of(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

func reportSHA256(_ string, data []byte) string { return sha256Of(data) }

// fakePackages returns three packages from two origins with xattrs, a
// symlink, a hard link, an empty file, and etc/passwd for the build to
// rewrite.
func fakePackages(report func(name string, data []byte) string) []apk.PackageContents {
	at := func(sec int64) time.Time { return time.Unix(sec, 0).UTC() }
	pkg := func(name, origin string, size uint64, hdrs ...any) apk.PackageContents {
		p := fakePackage{
			info:   &apktypes.PackageInfo{Name: name, Origin: origin, Version: "1", Size: size},
			files:  fstest.MapFS{},
			report: report,
		}
		for i := 0; i < len(hdrs); i++ {
			hdr := hdrs[i].(tar.Header)
			if hdr.Typeflag == tar.TypeReg {
				i++
				p.files[hdr.Name] = &fstest.MapFile{Data: []byte(hdrs[i].(string)), Mode: 0o644}
			}
			p.entries = append(p.entries, hdr)
		}
		return p
	}
	reg := func(name, content string, mtime int64, pax map[string]string) (tar.Header, string) {
		sum := sha1.Sum([]byte(content)) //nolint:gosec
		records := map[string]string{"APK-TOOLS.checksum.SHA1": hex.EncodeToString(sum[:])}
		maps.Copy(records, pax)
		return tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: int64(len(content)), ModTime: at(mtime), PAXRecords: records}, content
	}
	dir := func(name string, mtime int64) tar.Header {
		return tar.Header{Typeflag: tar.TypeDir, Name: name, Mode: 0o755, ModTime: at(mtime)}
	}

	aBin, aBinData := reg("usr/bin/a", "a binary\n", 100, map[string]string{"SCHILY.xattr.security.capability": "\x01\x00\x00\x02"})
	aConf, aConfData := reg("etc/a.conf", "a=1\n", 120, nil)
	aPasswd, aPasswdData := reg("etc/passwd", "root:x:0:0:root:/root:/bin/sh\n", 125, nil)
	aEmpty, aEmptyData := reg("usr/share/a/empty", "", 130, nil)
	bBin, bBinData := reg("usr/bin/b", "b binary, a bit longer than a's\n", 200, nil)
	bShare, bShareData := reg("usr/share/b/data", "b data", 210, nil)
	bInc, bIncData := reg("usr/include/b.h", "#define B 1\n", 300, nil)
	return []apk.PackageContents{
		pkg("a", "a", 3000,
			dir("etc", 10), dir("usr", 11), dir("usr/bin", 12), dir("usr/share", 14), dir("usr/share/a", 15),
			aBin, aBinData, aConf, aConfData, aPasswd, aPasswdData, aEmpty, aEmptyData,
			tar.Header{Typeflag: tar.TypeSymlink, Name: "usr/bin/a-link", Linkname: "a", ModTime: at(101), PAXRecords: map[string]string{"APK-TOOLS.checksum.SHA1": hex.EncodeToString(make([]byte, 20))}},
			tar.Header{Typeflag: tar.TypeLink, Name: "usr/bin/a-alias", Linkname: "usr/bin/a", ModTime: at(100)},
		),
		pkg("b", "b", 2000, dir("usr", 21), dir("usr/bin", 22), dir("usr/share", 23), dir("usr/share/b", 24), bBin, bBinData, bShare, bShareData),
		pkg("b-dev", "b", 100, dir("usr", 31), dir("usr/include", 32), bInc, bIncData),
	}
}

// unusedRepository names a repository that builds with pre-resolved
// packages do not read.
const unusedRepository = "/nonexistent/layer-plans"

// newContext configures a layered build of fakePackages that adds a user,
// rewrites etc/passwd, and changes the ownership of usr/share/b/data.
func newContext(t *testing.T, report func(name string, data []byte) string, opts ...build.Option) *build.Context {
	t.Helper()
	uid, gid := uint32(65532), uint32(65532)
	ic := types.ImageConfiguration{
		Contents: types.ImageContents{Repositories: []string{unusedRepository}},
		Accounts: types.ImageAccounts{
			Users:  []types.User{{UserName: "nonroot", UID: uid, GID: &gid, HomeDir: "/home/nonroot"}},
			Groups: []types.Group{{GroupName: "nonroot", GID: gid}},
		},
		Paths:    []types.PathMutation{{Path: "usr/share/b/data", Type: "permissions", UID: &uid, GID: &gid, Permissions: 0o644}},
		Layering: &types.Layering{Strategy: "origin", Budget: 2},
	}
	bc, err := build.New(t.Context(), tarfs.New(), withIsolatedDirs(t, append([]build.Option{
		build.WithImageConfiguration(ic),
		build.WithArch(types.ParseArchitecture("x86_64")),
		build.WithSourceDateEpoch(time.Unix(1700000000, 0).UTC()),
		build.WithPreResolvedPackages(fakePackages(report)),
	}, opts...)...)...)
	if err != nil {
		t.Fatal(err)
	}
	return bc
}

func planLayers(t *testing.T, bc *build.Context) ([]*build.LayerPlan, *build.LayerContent) {
	t.Helper()
	plans, content, err := bc.PlanLayers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return plans, content
}

func render(t *testing.T, p *build.LayerPlan, content *build.LayerContent) ([]byte, *build.LayerDigests) {
	t.Helper()
	var buf bytes.Buffer
	d, err := p.Render(t.Context(), content, &buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), d
}

// TestRenderMatchesBuildLayers checks that Render matches BuildLayers'
// compressed bytes and digests with both gzip and plain tar storage.
func TestRenderMatchesBuildLayers(t *testing.T) {
	for _, compressed := range []bool{false, true} {
		t.Run(fmt.Sprintf("compressed=%v", compressed), func(t *testing.T) {
			want, err := newContext(t, reportSHA256, build.WithCompressedLayerFile(compressed)).BuildLayers(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			plans, content := planLayers(t, newContext(t, reportSHA256))
			if len(plans) != len(want) {
				t.Fatalf("planned %d layers, BuildLayers wrote %d", len(plans), len(want))
			}
			for i := range want {
				rc, err := want[i].Compressed()
				if err != nil {
					t.Fatal(err)
				}
				wantBytes, err := io.ReadAll(rc)
				rc.Close()
				if err != nil {
					t.Fatal(err)
				}
				wantDiffID, err := want[i].DiffID()
				if err != nil {
					t.Fatal(err)
				}
				wantDigest, err := want[i].Digest()
				if err != nil {
					t.Fatal(err)
				}

				got, d := render(t, plans[i], content)
				if d.DiffID != wantDiffID {
					t.Errorf("layer %d: Render diffid = %s, want %s", i, d.DiffID, wantDiffID)
				}
				if d.Digest != wantDigest || d.Size != int64(len(wantBytes)) || !bytes.Equal(got, wantBytes) {
					t.Errorf("layer %d: Render digest = %s (%d bytes), want %s (%d bytes)", i, d.Digest, d.Size, wantDigest, len(wantBytes))
				}
			}
		})
	}
}

type writtenEntry struct {
	Header  tar.Header
	Content string
}

// readLayer reads every entry of a gzipped layer.
func readLayer(t *testing.T, b []byte) []writtenEntry {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	var out []writtenEntry
	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		c, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, writtenEntry{Header: *hdr, Content: string(c)})
	}
}

func hasContent(hdr *tar.Header) bool { return hdr.Typeflag == tar.TypeReg && hdr.Size > 0 }

// TestLayerPlanEntries checks header order, header values, and content
// digests against the rendered layer. Only non-empty regular files have
// digests.
func TestLayerPlanEntries(t *testing.T) {
	plans, content := planLayers(t, newContext(t, reportSHA256))
	for i, p := range plans {
		b, _ := render(t, p, content)
		written := readLayer(t, b)

		// Round trip the planned headers through archive/tar to compare
		// them with the rendered headers.
		var tw bytes.Buffer
		w := tar.NewWriter(&tw)
		entries := p.Entries()
		digests := make([]string, 0, len(entries))
		for _, e := range entries {
			if err := w.WriteHeader(&e.Header); err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(make([]byte, e.Header.Size)); err != nil {
				t.Fatal(err)
			}
			digests = append(digests, e.Digest)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		gz := new(bytes.Buffer)
		zw := gzip.NewWriter(gz)
		if _, err := zw.Write(tw.Bytes()); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		planned := readLayer(t, gz.Bytes())
		if len(planned) != len(written) {
			t.Fatalf("layer %d: %d entries planned, %d written", i, len(planned), len(written))
		}
		for j := range written {
			if diff := cmp.Diff(written[j].Header, planned[j].Header); diff != "" {
				t.Errorf("layer %d: %s: header differs from what Render writes (-written +planned):\n%s", i, written[j].Header.Name, diff)
			}
			want := ""
			if hasContent(&written[j].Header) {
				want = sha256Of([]byte(written[j].Content))
			}
			if digests[j] != want {
				t.Errorf("layer %d: %s: digest %q, want %q", i, written[j].Header.Name, digests[j], want)
			}
		}
	}
}

// TestLayerPlanReportedDigests checks that planning preserves reported
// digests regardless of algorithm and Render writes the content. Files
// written by the build get SHA-256 digests.
func TestLayerPlanReportedDigests(t *testing.T) {
	plans, content := planLayers(t, newContext(t, func(name string, _ []byte) string { return "test:" + name }))
	got := map[string]string{}
	written := map[string]string{}
	for _, p := range plans {
		for _, e := range p.Entries() {
			got[e.Header.Name] = e.Digest
		}
		b, _ := render(t, p, content)
		for _, e := range readLayer(t, b) {
			written[e.Header.Name] = e.Content
		}
	}
	for name, want := range map[string]string{
		"usr/bin/a":         "test:usr/bin/a",
		"usr/bin/b":         "test:usr/bin/b",
		"usr/share/b/data":  "test:usr/share/b/data", // chown keeps the content
		"etc/passwd":        sha256Of([]byte(written["etc/passwd"])),
		"usr/bin/a-alias":   "", // a hard link
		"usr/share/a/empty": "",
	} {
		if got[name] != want {
			t.Errorf("%s: digest %q, want %q", name, got[name], want)
		}
	}
	if written["usr/bin/b"] != "b binary, a bit longer than a's\n" {
		t.Errorf("usr/bin/b rendered as %q", written["usr/bin/b"])
	}
	if written["etc/passwd"] == "root:x:0:0:root:/root:/bin/sh\n" {
		t.Error("etc/passwd: the build did not rewrite it")
	}
}

// TestRenderReadsEachPath checks that Render reads each file from its own
// path. Every package file reports the same digest, so the digest alone
// cannot tell the files apart, and Render still matches BuildLayers.
func TestRenderReadsEachPath(t *testing.T) {
	same := func(string, []byte) string { return "test:same" }
	want, err := newContext(t, same).BuildLayers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	plans, content := planLayers(t, newContext(t, same))
	if len(plans) != len(want) {
		t.Fatalf("planned %d layers, BuildLayers wrote %d", len(plans), len(want))
	}
	for i, p := range plans {
		wantDigest, err := want[i].Digest()
		if err != nil {
			t.Fatal(err)
		}
		if _, d := render(t, p, content); d.Digest != wantDigest {
			t.Errorf("layer %d: Render digest = %s, want %s", i, d.Digest, wantDigest)
		}
	}
}

func planDigests(t *testing.T, plans []*build.LayerPlan) [][sha256.Size]byte {
	t.Helper()
	out := make([][sha256.Size]byte, 0, len(plans))
	for _, p := range plans {
		d, err := p.Digest()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

// TestLayerPlanDigest checks that the same build produces the same plan
// digests, that a different content digest changes the affected plan's
// digest, and that changing returned entries does not.
func TestLayerPlanDigest(t *testing.T) {
	plans, _ := planLayers(t, newContext(t, reportSHA256))
	base := planDigests(t, plans)
	again, _ := planLayers(t, newContext(t, reportSHA256))
	if diff := cmp.Diff(base, planDigests(t, again)); diff != "" {
		t.Errorf("the same build planned different digests (-first +second):\n%s", diff)
	}

	// A different digest for usr/bin/a changes a's layer and leaves b's
	// alone.
	changed, _ := planLayers(t, newContext(t, func(name string, data []byte) string {
		if name == "usr/bin/a" {
			return "test:changed"
		}
		return sha256Of(data)
	}))
	got := planDigests(t, changed)
	if got[0] == base[0] {
		t.Error("layer 0: the same digest with different usr/bin/a content")
	}
	if got[1] != base[1] {
		t.Error("layer 1: digest changed with no change to its content")
	}

	for _, e := range plans[0].Entries() {
		if e.Header.PAXRecords != nil {
			e.Header.PAXRecords["SCHILY.xattr.user.changed"] = "1"
		}
		e.Header.Name = "changed"
	}
	if d, err := plans[0].Digest(); err != nil || d != base[0] {
		t.Errorf("layer 0 digest after changing its Entries = %x, %v; want %x", d, err, base[0])
	}
}

// TestPlanLayersNeedsLayeredTar checks that PlanLayers rejects unlayered
// builds and EROFS output.
func TestPlanLayersNeedsLayeredTar(t *testing.T) {
	ctx := t.Context()
	unlayered, err := build.New(ctx, tarfs.New(), withIsolatedDirs(t,
		build.WithImageConfiguration(types.ImageConfiguration{Contents: types.ImageContents{BuildRepositories: []string{unusedRepository}}}),
		build.WithArch(types.ParseArchitecture("x86_64")),
		build.WithPreResolvedPackages(fakePackages(reportSHA256)),
	)...)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := unlayered.PlanLayers(ctx); err == nil {
		t.Error("unlayered build: got = nil, wanted an error")
	}

	if _, _, err := newContext(t, reportSHA256, build.WithFormat("erofs")).PlanLayers(ctx); err == nil {
		t.Error("erofs build: got = nil, wanted an error")
	}
}

// failAfterWriter succeeds until limit bytes have been written, then returns err.
type failAfterWriter struct {
	limit   int
	written int
	err     error
}

func (f *failAfterWriter) Write(p []byte) (int, error) {
	if f.written >= f.limit {
		return 0, f.err
	}
	rem := f.limit - f.written
	if len(p) <= rem {
		f.written += len(p)
		return len(p), nil
	}
	f.written += rem
	return rem, f.err
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return len(p) - 1, nil
}

// cancelAfterBytesWriter forwards writes to w and calls cancel synchronously
// once at least threshold bytes have been written.
type cancelAfterBytesWriter struct {
	w         io.Writer
	threshold int
	written   int
	cancel    context.CancelFunc
	cancelled bool
}

func (c *cancelAfterBytesWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.written += n
	if !c.cancelled && c.written >= c.threshold {
		c.cancelled = true
		c.cancel()
	}
	return n, err
}

// TestRenderWithTarTee checks that WithTarTee receives the exact uncompressed
// tar bytes (including trailing EOF blocks and matching DiffID) while leaving
// the compressed output and digests identical to calling Render with no options.
func TestRenderWithTarTee(t *testing.T) {
	plans, content := planLayers(t, newContext(t, reportSHA256))
	eofBlocks := make([]byte, 1024)

	for i, p := range plans {
		wantCompressed, wantDigests := render(t, p, content)

		var gotCompressed, gotTar bytes.Buffer
		gotDigests, err := p.Render(t.Context(), content, &gotCompressed, build.WithTarTee(&gotTar))
		if err != nil {
			t.Fatalf("layer %d: Render with tar tee: %v", i, err)
		}
		if *gotDigests != *wantDigests {
			t.Errorf("layer %d: digests = %+v, want %+v", i, *gotDigests, *wantDigests)
		}
		if !bytes.Equal(gotCompressed.Bytes(), wantCompressed) {
			t.Errorf("layer %d: compressed bytes differed with WithTarTee", i)
		}

		zr, err := gzip.NewReader(bytes.NewReader(gotCompressed.Bytes()))
		if err != nil {
			t.Fatalf("layer %d: gzip.NewReader: %v", i, err)
		}
		wantTar, err := io.ReadAll(zr)
		if closeErr := zr.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			t.Fatalf("layer %d: gunzipping layer: %v", i, err)
		}
		if !bytes.Equal(gotTar.Bytes(), wantTar) {
			t.Errorf("layer %d: tee tar bytes (%d bytes) differ from gunzipped output (%d bytes)", i, gotTar.Len(), len(wantTar))
		}
		if gotTar.Len() < len(eofBlocks) || gotTar.Len()%512 != 0 || !bytes.Equal(gotTar.Bytes()[gotTar.Len()-len(eofBlocks):], eofBlocks) {
			t.Errorf("layer %d: tee tar (%d bytes) missing trailing 1024-byte EOF zero blocks", i, gotTar.Len())
		}
		if gotDiffID := sha256Of(gotTar.Bytes()); gotDiffID != gotDigests.DiffID.String() {
			t.Errorf("layer %d: sha256(tee) = %s, want DiffID %s", i, gotDiffID, gotDigests.DiffID)
		}

		// WithTarTee(nil) and nil RenderOption are no-ops.
		var nilTeeCompressed bytes.Buffer
		nilTeeDigests, err := p.Render(t.Context(), content, &nilTeeCompressed, nil, build.WithTarTee(nil))
		if err != nil {
			t.Fatalf("layer %d: Render with nil tar tee: %v", i, err)
		}
		if *nilTeeDigests != *wantDigests || !bytes.Equal(nilTeeCompressed.Bytes(), wantCompressed) {
			t.Errorf("layer %d: Render with nil tar tee differed from default", i)
		}

		// Repeated WithTarTee: last non-nil writer wins.
		var firstTee, secondTee bytes.Buffer
		if _, err := p.Render(t.Context(), content, io.Discard, build.WithTarTee(&firstTee), build.WithTarTee(&secondTee)); err != nil {
			t.Fatalf("layer %d: Render with repeated tar tee: %v", i, err)
		}
		if firstTee.Len() != 0 {
			t.Errorf("layer %d: superseded tee writer received %d bytes, want 0", i, firstTee.Len())
		}
		if !bytes.Equal(secondTee.Bytes(), wantTar) {
			t.Errorf("layer %d: winning tee writer received %d bytes, want %d", i, secondTee.Len(), len(wantTar))
		}

		// A trailing WithTarTee(nil) is a no-op and keeps the earlier writer.
		var keptTee bytes.Buffer
		if _, err := p.Render(t.Context(), content, io.Discard, build.WithTarTee(&keptTee), build.WithTarTee(nil)); err != nil {
			t.Fatalf("layer %d: Render with trailing nil tar tee: %v", i, err)
		}
		if !bytes.Equal(keptTee.Bytes(), wantTar) {
			t.Errorf("layer %d: kept tee writer received %d bytes, want %d", i, keptTee.Len(), len(wantTar))
		}
	}
}

// TestRenderWithTarTeeErrors checks that errors returned by the tee writer,
// compressed output writer, or context cancellation fail Render cleanly
// without writing trailing tar EOF blocks or hanging.
func TestRenderWithTarTeeErrors(t *testing.T) {
	plans, content := planLayers(t, newContext(t, reportSHA256))
	p := plans[0]

	var fullTar bytes.Buffer
	if _, err := p.Render(t.Context(), content, io.Discard, build.WithTarTee(&fullTar)); err != nil {
		t.Fatal(err)
	}
	if fullTar.Len() <= 1024 {
		t.Fatalf("expected layer tar larger than 1024 bytes, got %d", fullTar.Len())
	}

	errTee := errors.New("tee write failed")

	t.Run("during write", func(t *testing.T) {
		fw := &failAfterWriter{limit: 512, err: errTee}
		_, err := p.Render(t.Context(), content, io.Discard, build.WithTarTee(fw))
		if !errors.Is(err, errTee) {
			t.Errorf("Render error = %v, want %v", err, errTee)
		}
	})

	t.Run("during close", func(t *testing.T) {
		// Allow every entry header and payload through; fail during tar.Writer.Close
		// when the trailing EOF zero blocks are written.
		fw := &failAfterWriter{limit: fullTar.Len() - 512, err: errTee}
		_, err := p.Render(t.Context(), content, io.Discard, build.WithTarTee(fw))
		if !errors.Is(err, errTee) {
			t.Errorf("Render error = %v, want %v", err, errTee)
		}
	})

	t.Run("short write", func(t *testing.T) {
		_, err := p.Render(t.Context(), content, io.Discard, build.WithTarTee(shortWriter{}))
		if !errors.Is(err, io.ErrShortWrite) {
			t.Errorf("Render error = %v, want %v", err, io.ErrShortWrite)
		}
	})

	t.Run("compressed output error", func(t *testing.T) {
		errOut := errors.New("compressed output failed")
		var tee bytes.Buffer
		fw := &failAfterWriter{limit: 10, err: errOut}
		_, err := p.Render(t.Context(), content, fw, build.WithTarTee(&tee))
		if !errors.Is(err, errOut) {
			t.Errorf("Render error = %v, want %v", err, errOut)
		}
	})

	t.Run("streaming pipe", func(t *testing.T) {
		pr, pw := io.Pipe()
		type result struct {
			entries int
			err     error
		}
		ch := make(chan result, 1)
		go func() {
			defer pr.Close()
			tr := tar.NewReader(pr)
			n := 0
			for {
				_, err := tr.Next()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					ch <- result{err: err}
					return
				}
				n++
			}
			// Drain to pipe EOF; archive/tar.Reader already consumed both EOF blocks.
			_, err := io.Copy(io.Discard, pr)
			ch <- result{entries: n, err: err}
		}()

		_, err := p.Render(t.Context(), content, io.Discard, build.WithTarTee(pw))
		pw.Close()
		res := <-ch
		if err != nil {
			t.Fatalf("Render error: %v", err)
		}
		if res.err != nil {
			t.Fatalf("reader error: %v", res.err)
		}
		if res.entries != len(p.Entries()) {
			t.Errorf("read %d entries from pipe, want %d", res.entries, len(p.Entries()))
		}
	})

	t.Run("streaming pipe early abort", func(t *testing.T) {
		pr, pw := io.Pipe()
		errAbort := errors.New("verification failed")
		done := make(chan struct{})
		go func() {
			defer close(done)
			tr := tar.NewReader(pr)
			_, _ = tr.Next()
			pr.CloseWithError(errAbort)
		}()

		_, err := p.Render(t.Context(), content, io.Discard, build.WithTarTee(pw))
		pw.Close()
		<-done
		if !errors.Is(err, errAbort) {
			t.Errorf("Render error = %v, want %v", err, errAbort)
		}
	})

	t.Run("context canceled mid-render", func(t *testing.T) {
		entries := p.Entries()
		if len(entries) < 2 || entries[0].Header.Size != 0 {
			t.Fatalf("need at least 2 entries with a non-content first entry")
		}
		var firstEntry bytes.Buffer
		if err := tar.NewWriter(&firstEntry).WriteHeader(&entries[0].Header); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		pr, pw := io.Pipe()
		renderDone := make(chan struct{})
		consumerErr := make(chan error, 1)
		go func() {
			defer pr.Close()
			tr := tar.NewReader(pr)
			if _, err := tr.Next(); err != nil {
				consumerErr <- err
				return
			}
			// Stop reading on cancel; unblock pw on timeout so a regression fails fast.
			<-ctx.Done()
			select {
			case <-renderDone:
			case <-time.After(5 * time.Second):
				pr.CloseWithError(errors.New("Render blocked writing after context cancellation"))
				<-renderDone
			}
			_, err := tr.Next()
			consumerErr <- err
		}()

		var recorded bytes.Buffer
		tee := &cancelAfterBytesWriter{
			w:         io.MultiWriter(&recorded, pw),
			threshold: firstEntry.Len(),
			cancel:    cancel,
		}
		_, err := p.Render(ctx, content, io.Discard, build.WithTarTee(tee))
		pw.CloseWithError(err)
		close(renderDone)
		cerr := <-consumerErr

		if !errors.Is(err, context.Canceled) {
			t.Errorf("Render error = %v, want %v", err, context.Canceled)
		}
		if !bytes.Equal(recorded.Bytes(), firstEntry.Bytes()) {
			t.Errorf("tee received %d bytes, want %d bytes (first entry only, no trailing EOF blocks)", recorded.Len(), firstEntry.Len())
		}
		if !errors.Is(cerr, context.Canceled) {
			t.Errorf("consumer error = %v, want %v (must not see clean tar EOF)", cerr, context.Canceled)
		}
	})
}
