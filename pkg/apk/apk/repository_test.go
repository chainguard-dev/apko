package apk

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewRepositoryFromComponentsBuildsCorrectUri(t *testing.T) {
	repo := NewRepositoryFromComponents(
		"https://dl-cdn.alpinelinux.org/alpine",
		"edge",
		"main",
		"x86_64",
	)

	assert.Equal(t, "https://dl-cdn.alpinelinux.org/alpine/edge/main/x86_64", repo.URI)
}

func TestRepositoryPackageReturnsCorrectUrl(t *testing.T) {
	pkg := RepositoryPackage{
		Package: &Package{
			Name:    "test-package",
			Version: "1.2.3-r0",
		},
		repository: &RepositoryWithIndex{
			Repository: &Repository{
				URI: "https://dl-cdn.alpinelinux.org/alpine/edge/main/x86_64",
			},
		},
	}

	assert.Equal(t, "https://dl-cdn.alpinelinux.org/alpine/edge/main/x86_64/test-package-1.2.3-r0.apk", pkg.URL())
}

func TestRepositoryWithIndex(t *testing.T) {
	repo := Repository{URI: "https://example.com/repo/x86_64"}

	empty := repo.WithIndex(&APKIndex{})
	require.Equal(t, 0, empty.Count())
	require.Empty(t, empty.Packages())

	pkgs := []*Package{
		{Name: "alpha", Version: "1.0-r0"},
		{Name: "beta", Version: "2.0-r1"},
	}

	rwi := repo.WithIndex(&APKIndex{
		Description: "test index",
		Signature:   []byte("sig"),
		Packages:    pkgs,
	})

	require.Equal(t, len(pkgs), rwi.Count())
	got := rwi.Packages()
	require.Len(t, got, len(pkgs))
	for i, want := range pkgs {
		assert.Same(t, want, got[i].Package)
		assert.Same(t, rwi, got[i].Repository())
		assert.Equal(t, fmt.Sprintf("%s/%s-%s.apk", repo.URI, want.Name, want.Version), got[i].URL())
	}
}

func BenchmarkRepositoryWithIndex(b *testing.B) {
	const n = 10000
	pkgs := make([]*Package, n)
	for i := range pkgs {
		pkgs[i] = &Package{Name: fmt.Sprintf("pkg-%d", i), Version: "1.0.0-r0"}
	}
	repo := Repository{URI: "https://example.com/repo/x86_64"}
	idx := &APKIndex{Packages: pkgs}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = repo.WithIndex(idx)
	}
}
