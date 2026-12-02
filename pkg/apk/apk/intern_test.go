package apk

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"weak"
)

func internTestIndexBody(t *testing.T, nPkgs int) []byte {
	t.Helper()
	idx := &APKIndex{Description: "intern-test"}
	for i := range nPkgs {
		idx.Packages = append(idx.Packages, &Package{
			Name:    fmt.Sprintf("pkg-%d", i),
			Version: "1.0.0-r0",
			Arch:    "x86_64",
			// A fat payload so sharing dominates the heap measurements.
			Description:  strings.Repeat(fmt.Sprintf("synthetic package %d ", i), 50),
			Checksum:     fmt.Appendf(nil, "checksum-of-pkg-%05d", i),
			Dependencies: []string{fmt.Sprintf("pkg-%d", min(i+1, 20))},
			Provides:     []string{fmt.Sprintf("cmd:tool-%d=1.0.0-r0", i)},
			BuildTime:    time.Unix(1700000000, 0).UTC(),
		})
	}
	archive, err := ArchiveFromIndex(idx)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(archive)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func internTestServer(t *testing.T, body []byte) *httptest.Server {
	t.Helper()
	var etag atomic.Value
	etag.Store("gen-0")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", fmt.Sprintf("%q", r.URL.Query().Get("gen")+"gen"))
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Indexes at different URLs carrying the same packages must share the parsed
// Package payloads.
func TestInterningSharesPackagesAcrossIndexes(t *testing.T) {
	ctx := t.Context()
	body := internTestIndexBody(t, 100)
	srv := internTestServer(t, body)

	fetch := func(repo string) NamedIndex {
		indexes, err := GetRepositoryIndexes(ctx, []string{repo}, nil, "x86_64",
			WithIgnoreSignatures(true), WithHTTPClient(srv.Client()))
		if err != nil {
			t.Fatal(err)
		}
		return indexes[0]
	}

	a := fetch(srv.URL + "/repo-a")
	b := fetch(srv.URL + "/repo-b")

	for i, pkg := range a.Packages() {
		if pkg.Package != b.Packages()[i].Package {
			t.Fatalf("package %d not shared across indexes", i)
		}
	}
}

// Records that differ in any byte must not be conflated, even when they share
// a name and control hash: a crafted index must not be able to donate its
// dependencies to another repository's package.
func TestInterningRejectsMismatchedRecords(t *testing.T) {
	a := []byte("C:Q1aW50ZXJuLW1pc21hdGNoLXRlc3Q=\nP:pkg\nV:1.0.0-r0\nD:honest-dep\n")
	b := []byte("C:Q1aW50ZXJuLW1pc21hdGNoLXRlc3Q=\nP:pkg\nV:1.0.0-r0\nD:honest-dep evil-dep\n")

	canonical, err := internedIndexRecord(a)
	if err != nil {
		t.Fatal(err)
	}
	again, err := internedIndexRecord(a)
	if err != nil {
		t.Fatal(err)
	}
	if again != canonical {
		t.Fatal("identical records were not shared")
	}
	other, err := internedIndexRecord(b)
	if err != nil {
		t.Fatal(err)
	}
	if other == canonical {
		t.Fatal("record differing only in dependencies was conflated")
	}
	if !slices.Equal(other.Dependencies, []string{"honest-dep", "evil-dep"}) {
		t.Fatalf("got dependencies %q", other.Dependencies)
	}
	runtime.KeepAlive(canonical)
}

// The intern table holds packages weakly, so an interned package must be
// collectable once no live index references it, and its entry must then
// leave the table.
func TestInterningDoesNotPinPackages(t *testing.T) {
	record := []byte("P:collectable\nV:1.0.0-r0\nC:Q1aW50ZXJuLWNvbGxlY3QtdGVzdA==\n")
	var observer weak.Pointer[Package]
	func() {
		pkg, err := internedIndexRecord(record)
		if err != nil {
			t.Fatal(err)
		}
		observer = weak.Make(pkg)
	}()

	inTable := func() bool {
		packageInterner.Lock()
		defer packageInterner.Unlock()
		_, ok := packageInterner.m[string(record)]
		return ok
	}
	deadline := time.Now().Add(10 * time.Second)
	for observer.Value() != nil || inTable() {
		if time.Now().After(deadline) {
			t.Fatalf("interned package collected: %v, entry removed: %v", observer.Value() == nil, !inTable())
		}
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
}

// Loading identical indexes from distinct URLs must share package objects, not
// duplicate them: the union of every index's package pointers is one index's
// worth, not one per index.
func TestInterningDeduplicatesAcrossURLs(t *testing.T) {
	const nPkgs = 1000
	const copies = 4

	ctx := t.Context()
	body := internTestIndexBody(t, nPkgs)
	srv := internTestServer(t, body)

	seen := map[*Package]struct{}{}
	for i := range copies {
		got, err := GetRepositoryIndexes(ctx, []string{fmt.Sprintf("%s/repo-%d", srv.URL, i)}, nil, "x86_64",
			WithIgnoreSignatures(true), WithHTTPClient(srv.Client()))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range got[0].Packages() {
			seen[p.Package] = struct{}{}
		}
	}

	if len(seen) != nPkgs {
		t.Errorf("saw %d distinct package objects across %d identical indexes, want %d", len(seen), copies, nPkgs)
	}
}
