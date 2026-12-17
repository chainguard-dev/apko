package apk

import (
	"fmt"
	"net/url"
	"strings"
)

type Repository struct {
	URI string
}

// NewRepositoryFromComponents creates a new Repository with the uri constructed
// from the individual components
func NewRepositoryFromComponents(baseURI, release, repo, arch string) Repository {
	return Repository{
		URI: fmt.Sprintf("%s/%s/%s/%s", baseURI, release, repo, arch),
	}
}

// WithIndex returns a RepositoryWithIndex containing the packages from index.
func (r *Repository) WithIndex(index *APKIndex) *RepositoryWithIndex {
	rwi := &RepositoryWithIndex{
		Repository: r,
	}
	// Store all RepositoryPackage wrappers in one contiguous slice so wrapping
	// an index allocates a single backing array instead of one object per
	// package.
	backing := make([]RepositoryPackage, len(index.Packages))
	pkgs := make([]*RepositoryPackage, len(index.Packages))
	for i, pkg := range index.Packages {
		backing[i] = RepositoryPackage{
			Package:    pkg,
			repository: rwi,
		}
		pkgs[i] = &backing[i]
	}

	rwi.pkgs = pkgs

	return rwi
}

// IndexURI returns the uri of the APKINDEX for this repository
func (r *Repository) IndexURI() string {
	return fmt.Sprintf("%s/APKINDEX.tar.gz", r.URI)
}

// IsRemote returns whether the repository is considered remote and needs to be
// fetched over http(s)
func (r *Repository) IsRemote() bool {
	return !strings.HasPrefix(r.URI, "/")
}

// RepositoryWithIndex represents a repository with the index read and parsed
type RepositoryWithIndex struct {
	*Repository
	pkgs []*RepositoryPackage
}

// Packages returns a list of RepositoryPackage in this repository
func (r *RepositoryWithIndex) Packages() []*RepositoryPackage {
	return r.pkgs
}

// Count returns the amount of packages that are available in this repository
func (r *RepositoryWithIndex) Count() int {
	return len(r.pkgs)
}

// RepoAbbr returns a short name of this repository consisting of the repo name
// and the architecture.
func (r *RepositoryWithIndex) RepoAbbr() string {
	parts := strings.Split(r.URI, "/")
	return strings.Join(parts[len(parts)-2:], "/")
}

type RepositoryPackage struct {
	*Package
	repository *RepositoryWithIndex
}

func NewRepositoryPackage(pkg *Package, repo *RepositoryWithIndex) *RepositoryPackage {
	return &RepositoryPackage{
		Package:    pkg,
		repository: repo,
	}
}

func (rp *RepositoryPackage) URL() string {
	return fmt.Sprintf("%s/%s", rp.repository.URI, url.QueryEscape(rp.Filename()))
}

func (rp *RepositoryPackage) Repository() *RepositoryWithIndex {
	return rp.repository
}
