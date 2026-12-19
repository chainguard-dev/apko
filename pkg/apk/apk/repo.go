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

package apk

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"go.opentelemetry.io/otel"

	"github.com/chainguard-dev/clog"
)

var (
	parsedVersions    sync.Map // map[string]Version
	parsedConstraints sync.Map // map[string]ParsedConstraint
)

// NamedIndex an index that contains all of its packages,
// as well as having an optional name and source. The name and source
// need not be unique.
type NamedIndex interface {
	Name() string
	Packages() []*RepositoryPackage
	Source() string
	Count() int
}

func indexNames(indexes []NamedIndex) []string {
	names := make([]string, len(indexes))
	for i, idx := range indexes {
		names[i] = idx.Source()
	}
	return names
}

type namedRepositoryWithIndex struct {
	name string
	repo *RepositoryWithIndex

	// gen is the generation of the index file that the index cache parsed
	// this index from. It is zero for indexes built by callers.
	gen cacheKey
}

func NewNamedRepositoryWithIndex(name string, repo *RepositoryWithIndex) NamedIndex {
	return &namedRepositoryWithIndex{
		name: name,
		repo: repo,
	}
}

func (n *namedRepositoryWithIndex) Name() string {
	return n.name
}

func (n *namedRepositoryWithIndex) Count() int {
	if n.repo == nil {
		return 0
	}
	return n.repo.Count()
}

func (n *namedRepositoryWithIndex) Packages() []*RepositoryPackage {
	if n.repo == nil {
		return nil
	}
	return n.repo.Packages()
}
func (n *namedRepositoryWithIndex) Source() string {
	if n.repo == nil || n.repo.IndexURI() == "" {
		return ""
	}

	return n.repo.IndexURI()
}

// supersededBy reports whether n was parsed from a generation of gen's index
// file other than gen.
func (n *namedRepositoryWithIndex) supersededBy(gen cacheKey) bool {
	return n.gen.url == gen.url && n.gen != gen
}

// repositoryPackage is a package that is part of a repository.
// it is nearly identical to RepositoryPackage, but it includes the pinned name of the repository.
type repositoryPackage struct {
	*RepositoryPackage
	pinnedName string
}

// SetRepositories sets the repositories this APK resolves against and writes
// them to /etc/apk/repositories.
// The base directory of /etc/apk must already exist, i.e. this only works on an initialized APK database.
func (a *APK) SetRepositories(ctx context.Context, repos []string) error {
	ctx, span := otel.Tracer("go-apk").Start(ctx, "SetRepositories")
	defer span.End()

	clog.DebugContextf(ctx, "setting apk repositories: %v", redactRepositories(repos))

	if err := a.writeRepositories(repos); err != nil {
		return err
	}

	a.reposMu.Lock()
	defer a.reposMu.Unlock()
	a.repos = slices.Clone(repos)

	return nil
}

// WriteRuntimeRepositories writes repos to /etc/apk/repositories for the final
// image, without changing the repositories this APK resolves against. Sibling
// arches in ByArch may still be resolving against them.
func (a *APK) WriteRuntimeRepositories(ctx context.Context, repos []string) error {
	ctx, span := otel.Tracer("go-apk").Start(ctx, "WriteRuntimeRepositories")
	defer span.End()

	clog.DebugContextf(ctx, "writing runtime apk repositories: %v", redactRepositories(repos))
	return a.writeRepositories(repos)
}

func (a *APK) writeRepositories(repos []string) error {
	if len(repos) == 0 {
		return fmt.Errorf("must provide at least one repository")
	}

	data := strings.Join(repos, "\n") + "\n"

	// #nosec G306 -- apk repositories must be publicly readable
	if err := a.fs.WriteFile(filepath.Join("etc", "apk", "repositories"),
		[]byte(data), 0o644); err != nil {
		return fmt.Errorf("failed to write apk repositories list: %w", err)
	}

	return nil
}

// GetRepositories returns the repositories this APK resolves against: the ones
// set by SetRepositories, or the contents of /etc/apk/repositories if it wasn't
// called, e.g. when operating on an existing root.
func (a *APK) GetRepositories() (repos []string, err error) {
	a.reposMu.RLock()
	repos = slices.Clone(a.repos)
	a.reposMu.RUnlock()
	if repos != nil {
		return repos, nil
	}

	// get the repository URLs
	reposFile, err := a.fs.Open(reposFilePath)
	if err != nil {
		return nil, fmt.Errorf("could not open repositories file in %s at %s: %w", a.fs, reposFilePath, err)
	}
	defer reposFile.Close()
	scanner := bufio.NewScanner(reposFile)
	for scanner.Scan() {
		repos = append(repos, scanner.Text())
	}
	return
}

// GetRepositoryIndexes returns the indexes for the repositories in the specified root.
// The signatures for each index are verified unless ignoreSignatures is set to true.
func (a *APK) GetRepositoryIndexes(ctx context.Context, ignoreSignatures bool) ([]NamedIndex, error) {
	ctx, span := otel.Tracer("go-apk").Start(ctx, "GetRepositoryIndexes")
	defer span.End()

	// get the repository URLs
	repos, err := a.GetRepositories()
	if err != nil {
		return nil, err
	}

	archFile, err := a.fs.Open(archFilePath)
	if err != nil {
		return nil, fmt.Errorf("could not open arch file in %s at %s: %w", a.fs, archFile, err)
	}
	defer archFile.Close()

	archB, err := io.ReadAll(archFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read arch file: %w", err)
	}
	// trim the newline
	arch := strings.TrimSuffix(string(archB), "\n")

	// GetRepositoryIndexes now gets the keys from the in-memory keyring
	keys := a.keyringSnapshot()
	httpClient := a.client
	if a.cache != nil {
		httpClient = a.cache.client(httpClient, true)
	}
	opts := []IndexOption{
		WithIgnoreSignatures(ignoreSignatures),
		WithIgnoreSignatureForIndexes(a.noSignatureIndexes...),
		WithHTTPClient(httpClient),
		WithIndexAuthenticator(a.auth),
	}
	if sz := a.apkIndexDecompressedMaxSize(); sz != 0 {
		opts = append(opts, WithIndexDecompressedMaxSize(sz))
	}
	return GetRepositoryIndexes(ctx, repos, keys, arch, opts...)
}

// PkgResolver resolves packages from a list of indexes.
// It is created with NewPkgResolver and passed a list of indexes.
// It then can be used to resolve the correct version of a package given
// version constraints, if any, as well as all the package and all of
// the required upstream dependencies.
// If provided multiple indexes, it will look for dependencies in all of the
// indexes. If you need to look only in a certain set, you should create a new
// PkgResolver with only those indexes, or narrow an existing one with Filtered.
// If the indexes change, you should generate a new pkgResolver.
type PkgResolver struct {
	indexes      []NamedIndex
	nameMap      map[string][]*repositoryPackage
	installIfMap map[string][]*repositoryPackage // contains any package that should be installed if the named package is installed

	// keep, when set, hides every package it rejects from resolution, and
	// rank, when set, orders the packages a lookup returns. The kept* maps
	// memoize both over nameMap and installIfMap lookups; like selected,
	// they make a PkgResolver unsafe for concurrent use.
	keep          PackageFilter
	rank          PackageRank
	keptNames     map[string][]*repositoryPackage
	keptInstallIf map[string][]*repositoryPackage

	// Short-circuit providers we have already selected.
	selected map[string]*RepositoryPackage
}

// PackageFilter reports whether a package may be considered during
// resolution. See PkgResolver.Filtered.
type PackageFilter func(*RepositoryPackage) bool

// PackageRank places a package among the others a resolver considers for the
// same name. See PkgResolver.Ranked.
type PackageRank func(*RepositoryPackage) uint64

// Clone returns a copy of PkgResolver.
func (p *PkgResolver) Clone() *PkgResolver {
	return &PkgResolver{
		indexes:      p.indexes,
		nameMap:      p.nameMap,
		installIfMap: p.installIfMap,
		keep:         p.keep,
		rank:         p.rank,
		selected:     map[string]*RepositoryPackage{},
	}
}

// Filtered returns a copy of p that only considers the packages keep accepts.
// It resolves as a PkgResolver built from just those packages would: version
// selection, provides, install-if, conflicts and "nothing provides" errors
// all ignore the rejected packages. The copy shares p's package maps, so it
// is cheap to create one per resolution over a large resolver.
//
// Where resolution breaks a tie by position, the kept packages keep p's
// order, which need not be the order of the index they came from; Ranked
// restores it.
//
// keep must give the same answer for a package for the lifetime of the
// returned resolver. Filtering an already filtered resolver keeps only the
// packages both filters accept; a nil keep adds no filter.
//
// For a multi-arch build, resolve with GetPackagesWithDependenciesByArch:
// GetPackagesWithDependencies checks the other arches against their whole
// indexes. The returned resolver memoizes lookups, even in ResolvePackage, so
// it must not be used from more than one goroutine; give each goroutine its
// own Filtered or Clone.
func (p *PkgResolver) Filtered(keep PackageFilter) *PkgResolver {
	c := p.Clone()
	switch {
	case keep == nil:
	case c.keep == nil:
		c.keep = keep
	default:
		outer := c.keep
		c.keep = func(pkg *RepositoryPackage) bool { return outer(pkg) && keep(pkg) }
	}
	return c
}

// Ranked returns a copy of p that considers the candidates for a name, and
// the install-if packages for a trigger, in ascending rank, packages of equal
// rank keeping p's order. A nil rank keeps p's order; a rank replaces any
// earlier one.
//
// Resolution breaks some ties by position: between packages of the same
// name and version, and among install-if packages of one name, the first
// wins. A resolver built from indexes considers packages in index order, so
// a filtered resolver over packages gathered from many indexes resolves as
// one built from a single index only when ranked by that index's order. Only
// the order among packages of one name matters.
//
// rank must give the same answer for a package for the lifetime of the
// returned resolver. Like Filtered, the returned resolver memoizes lookups
// and must not be used from more than one goroutine.
func (p *PkgResolver) Ranked(rank PackageRank) *PkgResolver {
	c := p.Clone()
	if rank != nil {
		c.rank = rank
	}
	return c
}

// NewPkgResolver creates a new pkgResolver from a list of indexes.
// The indexes are anything that implements NamedIndex.
//
// Resolvers are cached process-wide, keyed by the indexes. Use
// BuildPkgResolver to own a resolver's lifetime instead.
func NewPkgResolver(ctx context.Context, indexes []NamedIndex) *PkgResolver {
	return globalResolverCache.Get(ctx, indexes)
}

// BuildPkgResolver creates a new PkgResolver from a list of indexes, like
// NewPkgResolver, but without the process-wide resolver cache: the resolver
// and the indexes it references are retained only for as long as the caller
// holds them. That holds only for resolutions that leave allArchs nil or use
// GetPackagesWithDependenciesByArch, as the multi-arch check of
// GetPackagesWithDependencies caches its indexes process-wide.
func BuildPkgResolver(ctx context.Context, indexes []NamedIndex) *PkgResolver {
	return newPkgResolver(ctx, indexes)
}

func newPkgResolver(ctx context.Context, indexes []NamedIndex) *PkgResolver {
	_, span := otel.Tracer("go-apk").Start(ctx, "NewPkgResolver")
	defer span.End()

	nameMap, installIfMap := mapPackages(indexes)
	return &PkgResolver{
		indexes:      indexes,
		nameMap:      nameMap,
		installIfMap: installIfMap,
		selected:     map[string]*RepositoryPackage{},
	}
}

// Extend returns a new PkgResolver that resolves over p's packages plus the
// packages of indexes, as if built from both sets of indexes; any filter and
// rank on p carry over, so a rank must place the added packages too. p itself is not modified, so resolutions already using p, or
// other resolvers extended from it, are unaffected.
//
// Extending copies p's top-level maps, so it costs time proportional to the
// number of names p knows about; batch additions where possible. Packages
// already in p are not deduplicated.
func (p *PkgResolver) Extend(ctx context.Context, indexes ...NamedIndex) *PkgResolver {
	_, span := otel.Tracer("go-apk").Start(ctx, "PkgResolver.Extend")
	defer span.End()

	addNames, addInstallIf := mapPackages(indexes)

	nameMap := maps.Clone(p.nameMap)
	for name, pkgs := range addNames {
		// Concat rather than append: the existing slices are shared with p
		// and may have spare capacity.
		nameMap[name] = slices.Concat(nameMap[name], pkgs)
	}
	installIfMap := maps.Clone(p.installIfMap)
	for dep, pkgs := range addInstallIf {
		installIfMap[dep] = slices.Concat(installIfMap[dep], pkgs)
	}

	return &PkgResolver{
		indexes:      slices.Concat(p.indexes, indexes),
		nameMap:      nameMap,
		installIfMap: installIfMap,
		keep:         p.keep,
		rank:         p.rank,
		selected:     map[string]*RepositoryPackage{},
	}
}

// mapPackages indexes the packages of indexes by name and provided name, and
// by each of their install-if triggers.
func mapPackages(indexes []NamedIndex) (nameMap, installIfMap map[string][]*repositoryPackage) {
	numPackages := 0
	for _, index := range indexes {
		if n := index.Count(); n > 0 {
			numPackages += n
		}
	}

	// Store all repositoryPackage wrappers in one contiguous slice so both maps
	// point into a single allocation. Populate backing completely before taking
	// element addresses in case an index underreports Count.
	backing := make([]repositoryPackage, 0, numPackages)
	for _, index := range indexes {
		pinnedName := index.Name()
		for _, pkg := range index.Packages() {
			backing = append(backing, repositoryPackage{
				RepositoryPackage: pkg,
				pinnedName:        pinnedName,
			})
		}
	}

	nameMap = map[string][]*repositoryPackage{}
	installIfMap = map[string][]*repositoryPackage{}
	for i := range backing {
		pkg := &backing[i]
		nameMap[pkg.Name] = append(nameMap[pkg.Name], pkg)
		for _, dep := range pkg.InstallIf {
			installIfMap[dep] = append(installIfMap[dep], pkg)
		}
	}
	for i := range backing {
		pkg := &backing[i]
		for _, provide := range pkg.Provides {
			name := cachedResolvePackageNameVersionPin(provide).Name
			nameMap[name] = append(nameMap[name], pkg)
		}
	}

	return nameMap, installIfMap
}

// candidates returns the packages named or providing name that the filter
// keeps. ok is false when there are none.
func (p *PkgResolver) candidates(name string) (pkgs []*repositoryPackage, ok bool) {
	return p.lookup(p.nameMap, &p.keptNames, name)
}

// installIf returns the packages with the install-if trigger dep that the
// filter keeps. ok is false when there are none.
func (p *PkgResolver) installIf(dep string) (pkgs []*repositoryPackage, ok bool) {
	return p.lookup(p.installIfMap, &p.keptInstallIf, dep)
}

func (p *PkgResolver) lookup(m map[string][]*repositoryPackage, memo *map[string][]*repositoryPackage, key string) ([]*repositoryPackage, bool) {
	all, ok := m[key]
	if !ok || (p.keep == nil && p.rank == nil) {
		return all, ok
	}
	if kept, done := (*memo)[key]; done {
		return kept, len(kept) != 0
	}

	kept := p.filter(all)
	if p.rank != nil {
		kept = p.order(kept, len(kept) != len(all))
	}

	if *memo == nil {
		*memo = map[string][]*repositoryPackage{}
	}
	(*memo)[key] = kept
	return kept, len(kept) != 0
}

// filter returns the packages of all that keep accepts, in order. It returns
// all itself when keep accepts every one (or there is no keep), so the result
// must not be modified.
func (p *PkgResolver) filter(all []*repositoryPackage) []*repositoryPackage {
	if p.keep == nil {
		return all
	}
	for i, pkg := range all {
		if p.keep(pkg.RepositoryPackage) {
			continue
		}
		// Copy only once something is rejected; the map's slices are shared.
		kept := slices.Clone(all[:i])
		for _, pkg := range all[i+1:] {
			if p.keep(pkg.RepositoryPackage) {
				kept = append(kept, pkg)
			}
		}
		return kept
	}
	return all
}

// order returns pkgs stably sorted by rank. It sorts pkgs in place when owned
// is true, and a copy otherwise.
func (p *PkgResolver) order(pkgs []*repositoryPackage, owned bool) []*repositoryPackage {
	type ranked struct {
		pkg  *repositoryPackage
		rank uint64
	}
	rs := make([]ranked, len(pkgs))
	for i, pkg := range pkgs {
		rs[i] = ranked{pkg, p.rank(pkg.RepositoryPackage)}
	}
	byRank := func(a, b ranked) int { return cmp.Compare(a.rank, b.rank) }
	if slices.IsSortedFunc(rs, byRank) {
		return pkgs
	}
	slices.SortStableFunc(rs, byRank)
	if !owned {
		pkgs = make([]*repositoryPackage, len(rs))
	}
	for i, r := range rs {
		pkgs[i] = r.pkg
	}
	return pkgs
}

// We select the next package based on the smallest number of candidate packages.
func (p *PkgResolver) nextPackage(packages []string, dq map[*RepositoryPackage]string) (string, error) {
	next := ""
	leastDeps := 0

	// first get the explicitly named packages
	for _, pkgName := range packages {
		pkgs, err := p.ResolvePackage(pkgName, dq)
		if err != nil {
			return "", &ConstraintError{pkgName, err}
		}
		if len(pkgs) == 0 {
			return "", fmt.Errorf("could not find package %s", pkgName)
		}

		if next == "" {
			next = pkgName
			leastDeps = len(pkgs)
			continue
		}

		if deps := len(pkgs); deps < leastDeps {
			next = pkgName
			leastDeps = deps
		}
	}

	return next, nil
}

// Disqualify anything that provides "constraint". This is used for !foo style constraints.
func (p *PkgResolver) disqualifyProviders(constraint string, dq map[*RepositoryPackage]string) {
	parsed := cachedResolvePackageNameVersionPin(constraint)
	providers, ok := p.candidates(parsed.Name)
	if !ok {
		return
	}

	conflicting := filterPackages(providers, dq, withVersion(parsed.Version, parsed.dep), withPreferPin(parsed.pin))

	for _, conflict := range conflicting {
		if _, dqed := dq[conflict.RepositoryPackage]; dqed {
			// Already disqualified, don't bother generating reason.
			continue
		}

		p.disqualify(dq, conflict.RepositoryPackage, "excluded by !"+constraint)
	}
}

func (p *PkgResolver) conflictingVersion(constraint ParsedConstraint, conflict *repositoryPackage) bool {
	// If the constraint is not a virtual, everything will conflict with it.
	// TODO: Figure out if this logic is actually equivalent to how apk disqualifies virtual.
	if constraint.Version != "" {
		return true
	}

	// From here on, "the same version" really means it's a virtual, but let's keep the diff small until we revisit.

	if conflict.Name == constraint.Name {
		return conflict.Version != constraint.Version
	}

	for _, confProv := range conflict.Provides {
		confConstraint := cachedResolvePackageNameVersionPin(confProv)
		if confConstraint.Name != constraint.Name {
			// Not the constraint we're looking for.
			continue
		}

		if confConstraint.Version == constraint.Version {
			// If the versions are the same, they shouldn't conflict.
			return false
		}

		return true
	}

	panic("conflictingVersion called with a package that does not provide the constraint")
}

// Disqualify anything that conflicts with the given pkg.
func (p *PkgResolver) disqualifyConflicts(pkg *RepositoryPackage, dq map[*RepositoryPackage]string) {
	for _, prov := range pkg.Provides {
		constraint := cachedResolvePackageNameVersionPin(prov)
		providers, ok := p.candidates(constraint.Name)
		if !ok {
			continue
		}

		for _, conflict := range providers {
			if conflict.RepositoryPackage == pkg {
				continue
			}

			if _, dqed := dq[conflict.RepositoryPackage]; dqed {
				// Already disqualified, don't bother generating reason.
				continue
			}

			if !p.conflictingVersion(constraint, conflict) {
				// The conflicting package provides the given name but the version is the same, so no conflict.
				continue
			}

			p.disqualify(dq, conflict.RepositoryPackage, pkg.Filename()+" already provides "+constraint.Name)
		}
	}
}

func (p *PkgResolver) pick(pkg *RepositoryPackage) error {
	if conflict, ok := p.selected[pkg.Name]; ok {
		// Trying to re-select the same thing is fine actually.
		if conflict == pkg {
			return nil
		}

		return fmt.Errorf("selecting package %s conflicts with %s on %q", pkg.Filename(), conflict.Filename(), pkg.Name)
	}

	p.selected[pkg.Name] = pkg

	for _, prov := range pkg.Provides {
		constraint := cachedResolvePackageNameVersionPin(prov)
		if conflict, ok := p.selected[constraint.Name]; ok {
			return fmt.Errorf("selecting package %s conflicts with %s on %q", pkg.Filename(), conflict.Filename(), constraint.Name)
		}

		// We don't care about virtuals, actually.
		if constraint.Version == "" {
			continue
		}

		p.selected[constraint.Name] = pkg
	}

	return nil
}

func (p *PkgResolver) disqualify(dq map[*RepositoryPackage]string, pkg *RepositoryPackage, reason string) {
	dq[pkg] = reason

	// TODO: Ripple up and disqualify anything that is no longer solvable.
}

// constrain looks through a list of constraints and disqualifies anything that would
// conflict with any constraints that have a version selector (i.e. not versionAny).
func (p *PkgResolver) constrain(constraints []string, dq map[*RepositoryPackage]string) error {
	for _, constraint := range constraints {
		if strings.HasPrefix(constraint, "!") {
			p.disqualifyProviders(constraint[1:], dq)
			continue
		}

		parsed := cachedResolvePackageNameVersionPin(constraint)
		if parsed.dep == versionAny {
			continue
		}

		providers, ok := p.candidates(parsed.Name)
		if !ok {
			continue
		}

		requiredVersion, err := cachedParseVersion(parsed.Version)
		if err != nil {
			// This shouldn't happen but return an error to be safe.
			return fmt.Errorf("parsing constraint %q: %w", constraint, err)
		}

		for _, provider := range providers {
			if provider.Name == parsed.Name {
				actualVersion, err := cachedParseVersion(provider.Version)
				// skip invalid ones
				if err != nil {
					p.disqualify(dq, provider.RepositoryPackage, fmt.Sprintf("parsing version %q failed: %v", provider.Version, err))
					continue
				}

				if !parsed.dep.satisfies(actualVersion, requiredVersion) {
					p.disqualify(dq, provider.RepositoryPackage, fmt.Sprintf("%q does not satisfy %q", provider.Version, constraint))
				}
			} else {
				for _, provides := range provider.Provides {
					pp := cachedResolvePackageNameVersionPin(provides)
					if pp.Name != parsed.Name {
						continue
					}
					// An unversioned provide can't satisfy a versioned
					// constraint, and must not disqualify the package either.
					if pp.Version == "" {
						continue
					}
					actualVersion, err := cachedParseVersion(pp.Version)
					// skip invalid ones
					if err != nil {
						dq[provider.RepositoryPackage] = fmt.Sprintf("parsing %q: %v", pp.Version, err)
						continue
					}
					if !parsed.dep.satisfies(actualVersion, requiredVersion) {
						dq[provider.RepositoryPackage] = fmt.Sprintf("%q provides %q which does not satisfy %q", provider.Filename(), provides, constraint)
					}
				}
			}
		}
	}

	return nil
}

// GetPackagesWithDependencies get all of the dependencies for the given packages based on the
// indexes. Does not filter for installed already or not.
//
// allArchs holds the indexes of every arch being built, and a package not
// available on all of them is disqualified. That check reads the indexes
// whole, ignoring any filter on p, and caches resolvers for them
// process-wide; use GetPackagesWithDependenciesByArch with Filtered or
// BuildPkgResolver resolvers.
func (p *PkgResolver) GetPackagesWithDependencies(ctx context.Context, packages []string, allArchs map[string][]NamedIndex) (toInstall []*RepositoryPackage, conflicts []string, err error) {
	ctx, span := otel.Tracer("go-apk").Start(ctx, "GetPackagesWithDependencies")
	defer span.End()

	return p.getPackagesWithDependencies(ctx, packages, globalDisqualifyCache.Get(ctx, allArchs))
}

// GetPackagesWithDependenciesByArch is GetPackagesWithDependencies with the
// cross-arch check made over resolvers instead of indexes: byArch holds a
// resolver for every arch being built, p's included, and a package is
// disqualified unless each of them considers a package of the same name and
// version. Their filters apply, and nothing is cached.
//
// Unlike GetPackagesWithDependencies, which builds its cross-arch set once
// per set of indexes and caches it, every call walks each resolver in byArch
// whole and calls its filter on every package, so a call costs time and
// memory proportional to the resolvers, not to the packages resolved. A
// single-arch resolution can pass a nil byArch to skip the walk.
//
// The resolvers in byArch are only read, so one byArch may serve concurrent
// resolutions of each of its arches provided their filters are safe for
// concurrent use.
func (p *PkgResolver) GetPackagesWithDependenciesByArch(ctx context.Context, packages []string, byArch map[string]*PkgResolver) (toInstall []*RepositoryPackage, conflicts []string, err error) {
	ctx, span := otel.Tracer("go-apk").Start(ctx, "GetPackagesWithDependenciesByArch")
	defer span.End()

	return p.getPackagesWithDependencies(ctx, packages, disqualifyResolverDifference(byArch))
}

// getPackagesWithDependencies resolves packages, starting from the
// disqualifications in dq, which it takes ownership of.
func (p *PkgResolver) getPackagesWithDependencies(ctx context.Context, packages []string, dq map[*RepositoryPackage]string) (toInstall []*RepositoryPackage, conflicts []string, err error) {
	// We're going to mutate this as our set of input packages to install, so make a copy.
	constraints := slices.Clone(packages)

	var (
		dependenciesMap = make(map[string]*RepositoryPackage, len(packages))
		installTracked  = map[string]*RepositoryPackage{}
	)

	for _, s := range constraints {
		if s == "!" {
			return nil, nil, fmt.Errorf("package list entry %q names no package", s)
		}
	}

	if err := p.constrain(constraints, dq); err != nil {
		return nil, nil, fmt.Errorf("constraining initial packages: %w", err)
	}

	// A !name entry excludes name, as in an apk world file. constrain has
	// already disqualified its providers, so drop the entry.
	constraints = slices.DeleteFunc(constraints, func(s string) bool {
		if name, ok := strings.CutPrefix(s, "!"); ok {
			conflicts = append(conflicts, name)
			return true
		}
		return false
	})

	for len(constraints) != 0 {
		next, err := p.nextPackage(constraints, dq)
		if err != nil {
			return nil, nil, err
		}

		pkg, err := p.resolvePackage(next, dq)
		if err != nil {
			return nil, nil, &ConstraintError{next, err}
		}

		// do not add it to toInstall, as we want to have it in the correct order with dependencies
		dependenciesMap[pkg.Name] = pkg

		// Remove it from constraints.
		constraints = slices.DeleteFunc(constraints, func(s string) bool {
			return s == next
		})

		p.disqualifyConflicts(pkg, dq)
	}

	// now get the dependencies for each package
	for _, pkgName := range packages {
		if strings.HasPrefix(pkgName, "!") {
			continue
		}
		pkg, deps, confs, err := p.GetPackageWithDependencies(ctx, pkgName, dependenciesMap, dq)
		if err != nil {
			return toInstall, nil, &ConstraintError{pkgName, err}
		}

		for _, dep := range deps {
			if _, ok := installTracked[dep.Name]; !ok {
				toInstall = append(toInstall, dep)
				installTracked[dep.Name] = dep
			}
			if _, ok := dependenciesMap[dep.Name]; !ok {
				dependenciesMap[dep.Name] = dep
			}
		}
		if _, ok := installTracked[pkg.Name]; !ok {
			toInstall = append(toInstall, pkg)
			installTracked[pkg.Name] = pkg
		}
		if _, ok := dependenciesMap[pkg.Name]; !ok {
			dependenciesMap[pkg.Name] = pkg
		}
		conflicts = append(conflicts, confs...)
	}

	conflicts = uniqify(conflicts)

	return toInstall, conflicts, nil
}

// originVersions records every version of each origin that has been selected
// so far. One origin can be selected at more than one version, for example
// libicu78 and libicu79 from the icu origin during a soname transition, so a
// single version per origin would depend on which package was recorded last.
type originVersions map[string]map[string]struct{}

func (o originVersions) add(origin, version string) {
	if origin == "" {
		return
	}
	versions, ok := o[origin]
	if !ok {
		versions = map[string]struct{}{}
		o[origin] = versions
	}
	versions[version] = struct{}{}
}

func (o originVersions) has(origin, version string) bool {
	if origin == "" {
		return false
	}
	_, ok := o[origin][version]
	return ok
}

// GetPackageWithDependencies get all of the dependencies for a single package as well as looking
// up the package itself and resolving its version, based on the indexes.
// Requires the existing set because the logic for resolving dependencies between competing
// options may depend on whether or not one already is installed.
// Must not modify the existing map directly.
func (p *PkgResolver) GetPackageWithDependencies(ctx context.Context, pkgName string, existing map[string]*RepositoryPackage, dq map[*RepositoryPackage]string) (*RepositoryPackage, []*RepositoryPackage, []string, error) {
	parents := make(map[string]bool)
	localExisting := make(map[string]*RepositoryPackage, len(existing))
	existingOrigins := originVersions{}
	for k, v := range existing {
		localExisting[k] = v
		if v != nil {
			existingOrigins.add(v.Origin, v.Version)
		}
	}

	pkg, err := p.resolvePackage(pkgName, dq)
	if err != nil {
		return nil, nil, nil, &ConstraintError{pkgName, err}
	}

	pin := cachedResolvePackageNameVersionPin(pkgName).pin
	deps, conflicts, err := p.getPackageDependencies(ctx, pkg, pin, parents, localExisting, existingOrigins, dq, nil)
	if err != nil {
		return nil, nil, nil, &DepError{pkg, err}
	}

	// eliminate duplication in dependencies
	added := make(map[string]*RepositoryPackage, len(deps))
	dependencies := make([]*RepositoryPackage, 0, len(deps))
	for _, dep := range deps {
		if _, ok := added[dep.Name]; !ok {
			dependencies = append(dependencies, dep)
			added[dep.Name] = dep
		}
	}
	// are there any installIf dependencies?
	for dep, depPkg := range added {
		depPkgList, ok := p.installIf(dep)
		if !ok {
			depPkgList, ok = p.installIf(fmt.Sprintf("%s=%s", dep, depPkg.Version))
		}
		if !ok {
			continue
		}
		// this package "dep" can trigger an installIf. It might not be enough, so check it
		for _, installIfPkg := range depPkgList {
			var matchCount int
			for _, subDep := range installIfPkg.InstallIf {
				// two possibilities: package name, or name=version
				constraint := cachedResolvePackageNameVersionPin(subDep)
				name, version := constraint.Name, constraint.Version
				// precise match of whatever it is, take it and continue
				if _, ok := added[subDep]; ok {
					matchCount++
					continue
				}
				// didn't get a precise match, so check if the name and version match
				if addedPkg, ok := added[name]; ok && addedPkg.Version == version {
					matchCount++
					continue
				}
			}
			if matchCount == len(installIfPkg.InstallIf) {
				// all dependencies are met, so add it
				if _, ok := added[installIfPkg.Name]; !ok {
					dependencies = append(dependencies, installIfPkg.RepositoryPackage)
					added[installIfPkg.Name] = installIfPkg.RepositoryPackage
				}
			}
		}
	}
	return pkg, dependencies, conflicts, nil
}

// ResolvePackage given a single package name and optional version constraints, resolve to a list of packages
// that satisfy the constraint. The list will be sorted by version number, with the highest version first
// and decreasing from there. In general, the first one in the list is the best match. This function
// returns multiple in case you need to see all potential matches.
func (p *PkgResolver) ResolvePackage(pkgName string, dq map[*RepositoryPackage]string) ([]*RepositoryPackage, error) {
	constraint := cachedResolvePackageNameVersionPin(pkgName)
	name, version, compare, pin := constraint.Name, constraint.Version, constraint.dep, constraint.pin
	pkgsWithVersions, ok := p.candidates(name)
	if !ok {
		return nil, fmt.Errorf("nothing provides %q", name)
	}

	// pkgsWithVersions contains a map of all versions of the package
	// get the one that most matches what was requested
	packages := filterPackages(pkgsWithVersions, dq, withVersion(version, compare), withPreferPin(pin))
	if len(packages) == 0 {
		return nil, maybedqerror(pkgsWithVersions, dq)
	}
	p.sortPackages(packages, nil, name, nil, nil, pin)
	pkgs := make([]*RepositoryPackage, 0, len(packages))
	for _, pkg := range packages {
		if _, dqed := dq[pkg.RepositoryPackage]; dqed {
			continue
		}
		pkgs = append(pkgs, pkg.RepositoryPackage)
	}
	return pkgs, nil
}

// This is like ResolvePackage but we only care about the best match and not all matches.
func (p *PkgResolver) resolvePackage(pkgName string, dq map[*RepositoryPackage]string) (*RepositoryPackage, error) {
	constraint := cachedResolvePackageNameVersionPin(pkgName)
	name, version, compare, pin := constraint.Name, constraint.Version, constraint.dep, constraint.pin

	pkgsWithVersions, ok := p.candidates(name)
	if !ok {
		return nil, fmt.Errorf("nothing provides %q", name)
	}

	// pkgsWithVersions contains a map of all versions of the package
	// get the one that most matches what was requested
	packages := filterPackages(pkgsWithVersions, dq, withVersion(version, compare), withPreferPin(pin))
	if len(packages) == 0 {
		return nil, maybedqerror(pkgsWithVersions, dq)
	}
	return p.bestPackage(packages, nil, name, nil, nil, pin).RepositoryPackage, nil
}

// getPackageDependencies get all of the dependencies for a single package based on the
// indexes. Internal version includes passed arg for preventing infinite loops.
// checked map is passed as an arg, rather than a member of the struct, because
// it is unique to each lookup.
//
// The logic for dependencies in order is:
// 1. deeper before shallower
// 2. order of presentation
//
// for 2 dependencies at the same level, it is the first before the second
// for 2 dependencies one parent to the other, is is the child before the parent
//
// this means the logic for walking the tree is depth-first, down before across
// to do this correctly, we also need to handle duplicates and loops.
// For example
//
//	A -> B -> C -> D
//	  -> C -> D
//
// We do not want to get C or D twice, or even have it appear on the list twice.
// The final result should include each of A,B,C,D exactly once, and in the correct order.
// That order should be: D, C, B, A
// The initial run will be D,C,B,D,C,A, which then should get simplified to D,C,B,A
// In addition, we need to ensure that we don't loop, for example, if D should point somehow to B
// or itself. We need a "checked" list that says, "already got the one this is pointing at".
// It might change the order of install.
// In other words, this _should_ be a DAG (acyclical), but because the packages
// are just listing dependencies in text, it might be cyclical. We need to be careful of that.
func (p *PkgResolver) getPackageDependencies(ctx context.Context, pkg *RepositoryPackage, allowPin string, parents map[string]bool, existing map[string]*RepositoryPackage, existingOrigins originVersions, dq map[*RepositoryPackage]string, pending []string) (dependencies []*RepositoryPackage, conflicts []string, err error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, context.Cause(ctx)
	}
	// check if the package we are checking is one of our parents, avoid cyclical graphs
	if _, ok := parents[pkg.Name]; ok {
		return nil, nil, nil
	}
	myProvides := make(map[string]bool, 2*len(pkg.Provides))
	// see if we provide this
	for _, provide := range pkg.Provides {
		name := cachedResolvePackageNameVersionPin(provide).Name
		myProvides[provide] = true
		myProvides[name] = true
	}

	constraints := slices.Clone(pkg.Dependencies)

	if err := p.constrain(constraints, dq); err != nil {
		return nil, nil, fmt.Errorf("constraining deps: %w", err)
	}

	// The dependencies here that name a package are walked after some of
	// their siblings' subtrees. Pass them down, so a virtual in those
	// subtrees does not take a provider that rules all of them out.
	pending = p.appendPendingDeps(pending, pkg, constraints, myProvides, existing)

	for len(constraints) != 0 {
		options := map[string][]*repositoryPackage{}

		// each dependency has only one of two possibilities:
		// - !name     - "I cannot be installed along with the package <name>"
		// - name      - "I need package 'name'" -OR- "I need the package that provides <name>"
		for _, dep := range constraints {
			if strings.HasPrefix(dep, "!") {
				// TODO: This is a little strange, we should revisit why we do this.
				conflicts = append(conflicts, dep[1:])

				// If it was a conflict, we don't need to find a provider.
				continue
			}

			// this package might be pinned to a version
			constraint := cachedResolvePackageNameVersionPin(dep)
			name, version, compare := constraint.Name, constraint.Version, constraint.dep
			// see if we provide this
			if myProvides[name] || myProvides[dep] {
				// we provide this, so skip it
				continue
			}

			if pkg.Name == name {
				var (
					actualVersion, requiredVersion Version
					err1, err2                     error
				)
				actualVersion, err1 = cachedParseVersion(pkg.Version)
				if compare != versionAny {
					requiredVersion, err2 = cachedParseVersion(version)
				}
				// we accept invalid versions for ourself, but do not try to use it to fulfill
				if err1 == nil && err2 == nil {
					if compare.satisfies(actualVersion, requiredVersion) {
						// we provide it, so skip looking elsewhere
						continue
					}
				}
			}

			if picked, ok := p.selected[name]; ok {
				if version == "" {
					// If we don't care which version, and we've already selected something, fantastic.
					continue
				}

				actualVersion, err := cachedParseVersion(picked.Version)
				if err != nil {
					return nil, nil, err
				}
				requiredVersion, err := cachedParseVersion(version)
				if err != nil {
					return nil, nil, err
				}

				// See if any virtual packages of packages we've already
				// selected satisfy this constraint.
				satisfiedByProvide := false
				for _, provide := range picked.Provides {
					prostraint := cachedResolvePackageNameVersionPin(provide)
					pname, pversion, pcompare := prostraint.Name, prostraint.Version, prostraint.dep
					if pname != name {
						continue
					}
					// If this virtual package is unversioned, it can't
					// satisfy a versioned constraint
					if pversion == "" {
						continue
					}
					prover, err := cachedParseVersion(pversion)
					if err != nil {
						return nil, nil, err
					}
					if pcompare.satisfies(prover, requiredVersion) {
						satisfiedByProvide = true
						break
					}
				}
				if satisfiedByProvide {
					continue
				}

				// We do care which version and they match.
				if compare.satisfies(actualVersion, requiredVersion) {
					continue
				}

				// We already selected something to satisfy "name" and it does not match the "version" we need now.
				return nil, nil, fmt.Errorf("we already selected \"%s=%s\" which conflicts with %q", picked.Name, picked.Version, dep)
			}

			// first see if it is a name of a package
			depPkgWithVersions, ok := p.candidates(name)
			if !ok {
				return nil, nil, &ConstraintError{dep, fmt.Errorf("nothing provides %q", name)}
			}
			// pkgsWithVersions contains a map of all versions of the package
			// get the one that most matches what was requested
			pkgs := filterPackages(depPkgWithVersions,
				dq,
				withVersion(version, compare),
				withAllowPin(allowPin),
				withInstalledPackage(existing[name]),
			)
			if len(pkgs) == 0 {
				return nil, nil, &ConstraintError{dep, maybedqerror(depPkgWithVersions, dq)}
			}
			options[dep] = pkgs
		}

		constraints = slices.Collect(maps.Keys(options))
		if len(constraints) == 0 {
			// Nothing left to solve.
			continue
		}

		// Find the constraint with the fewest solutions.
		lowest := ""
		for k, v := range options {
			if lowest == "" || len(v) < len(options[lowest]) {
				lowest = k
			} else if len(v) == len(options[lowest]) && k < lowest {
				// This is a little janky, but since map order is non-deterministic, we want to break ties.
				lowest = k
			}
		}

		pkgs := options[lowest]
		name := cachedResolvePackageNameVersionPin(lowest).Name

		// Remove this from our constraints.
		constraints = slices.DeleteFunc(constraints, func(s string) bool {
			return s == lowest
		})

		best := p.bestPackage(pkgs, nil, name, existing, existingOrigins, "")
		if best == nil {
			return nil, nil, &ConstraintError{name, fmt.Errorf("could not find package for %q", name)}
		}
		if alt := p.providerForPendingDep(best, pkgs, name, pending, allowPin, dq, existing, existingOrigins); alt != nil {
			best = alt
		}

		depPkg := best.RepositoryPackage
		p.disqualifyConflicts(depPkg, dq)

		// and then recurse to its children
		// each child gets the parental chain, but should not affect any others,
		// so we duplicate the map for the child
		childParents := map[string]bool{}
		for k := range parents {
			childParents[k] = true
		}
		childParents[pkg.Name] = true

		if err := p.pick(pkg); err != nil {
			return nil, nil, err
		}

		subDeps, confs, err := p.getPackageDependencies(ctx, depPkg, allowPin, childParents, existing, existingOrigins, dq, pending)
		if err != nil {
			return nil, nil, &ConstraintError{name, &DepError{depPkg, err}}
		}
		// first add the children, then the parent (depth-first)
		dependencies = append(dependencies, subDeps...)
		dependencies = append(dependencies, depPkg)
		conflicts = append(conflicts, confs...)
		for _, dep := range subDeps {
			existing[dep.Name] = dep
			existingOrigins.add(dep.Origin, dep.Version)
		}
	}
	return dependencies, conflicts, nil
}

// appendPendingDeps returns pending plus those of pkg's dependencies that name
// a package, rather than only a virtual such as a soname, and are not
// selected or installed yet.
func (p *PkgResolver) appendPendingDeps(pending []string, pkg *RepositoryPackage, deps []string, myProvides map[string]bool, existing map[string]*RepositoryPackage) []string {
	var add []string
	for _, dep := range deps {
		if strings.HasPrefix(dep, "!") || myProvides[dep] {
			continue
		}
		name := cachedResolvePackageNameVersionPin(dep).Name
		if name == pkg.Name || myProvides[name] {
			continue
		}
		if _, ok := p.selected[name]; ok {
			continue
		}
		if _, ok := existing[name]; ok {
			continue
		}
		all, ok := p.candidates(name)
		if !ok || !slices.ContainsFunc(all, func(r *repositoryPackage) bool { return r.Name == name }) {
			continue
		}
		add = append(add, dep)
	}
	if len(add) == 0 {
		return pending
	}
	slices.Sort(add)
	return slices.Concat(pending, add)
}

// providerForPendingDep returns the provider to use instead of best for the
// virtual name, or nil to keep best. If picking best would disqualify every
// remaining candidate of a pending dependency, that dependency could no longer
// be resolved; when some of its candidates also provide name, the best of
// those is returned instead.
func (p *PkgResolver) providerForPendingDep(best *repositoryPackage, pkgs []*repositoryPackage, name string, pending []string, allowPin string, dq map[*RepositoryPackage]string, existing map[string]*RepositoryPackage, existingOrigins originVersions) *repositoryPackage {
	if len(pending) == 0 || slices.ContainsFunc(pkgs, func(r *repositoryPackage) bool { return r.Name == name }) {
		// Nothing pending, or not a virtual.
		return nil
	}
	for _, dep := range pending {
		c := cachedResolvePackageNameVersionPin(dep)
		if _, ok := p.selected[c.Name]; ok {
			continue
		}
		if _, ok := existing[c.Name]; ok {
			continue
		}
		all, _ := p.candidates(c.Name)
		cands := filterPackages(all, dq,
			withVersion(c.Version, c.dep),
			withAllowPin(allowPin),
		)
		if len(cands) == 0 || slices.Contains(cands, best) {
			continue
		}
		if slices.ContainsFunc(cands, func(r *repositoryPackage) bool { return !p.wouldDisqualify(best.RepositoryPackage, r) }) {
			continue
		}
		alts := slices.DeleteFunc(slices.Clone(cands), func(r *repositoryPackage) bool { return !slices.Contains(pkgs, r) })
		if len(alts) != 0 {
			// Rank them as resolving the pending dependency would.
			return slices.MinFunc(alts, p.comparePackages(nil, c.Name, existing, existingOrigins, ""))
		}
	}
	return nil
}

// wouldDisqualify reports whether disqualifyConflicts(pkg) would disqualify
// other.
func (p *PkgResolver) wouldDisqualify(pkg *RepositoryPackage, other *repositoryPackage) bool {
	if other.RepositoryPackage == pkg {
		return false
	}
	for _, prov := range pkg.Provides {
		constraint := cachedResolvePackageNameVersionPin(prov)
		providers, ok := p.candidates(constraint.Name)
		if !ok || !slices.Contains(providers, other) {
			continue
		}
		if p.conflictingVersion(constraint, other) {
			return true
		}
	}
	return false
}

func cachedParseVersion(version string) (Version, error) {
	pkg, ok := parsedVersions.Load(version)
	if ok {
		return pkg.(Version), nil
	}

	parsed, err := ParseVersion(version)
	if err != nil {
		return parsed, err
	}

	parsedVersions.Store(version, parsed)
	return parsed, nil
}

func cachedResolvePackageNameVersionPin(pkgName string) ParsedConstraint {
	cached, ok := parsedConstraints.Load(pkgName)
	if ok {
		return cached.(ParsedConstraint)
	}

	pin := ResolvePackageNameVersionPin(pkgName)

	parsedConstraints.Store(pkgName, pin)
	return pin
}

// sortPackages sorts a slice of packages in descending order of preference, based on
// matching origin to a provided comparison package, whether or not one of the packages
// already is installed, the versions, and whether an origin already exists.
// The pin is for preference only; prefer a package that matches the pin over one that does not.
// If a name is provided, then this is indicated as the name of the package we are looking for.
// This may affect the sort order, as not all packages may have the same name.
// For example, if the original search was for package "a", then pkgs may contain some that
// are named "a", but others that provided "a". In that case, we should look not at the
// version of the package, but the version of "a" that the package provides.
func (p *PkgResolver) sortPackages(pkgs []*repositoryPackage, compare *RepositoryPackage, name string, existing map[string]*RepositoryPackage, existingOrigins originVersions, pin string) {
	slices.SortFunc(pkgs, p.comparePackages(compare, name, existing, existingOrigins, pin))
}

func (p *PkgResolver) comparePackages(compare *RepositoryPackage, name string, existing map[string]*RepositoryPackage, existingOrigins originVersions, pin string) func(a, b *repositoryPackage) int { //nolint:gocyclo
	return func(a, b *repositoryPackage) int {
		// determine versions
		iVersionStr := p.getDepVersionForName(a, name)
		jVersionStr := p.getDepVersionForName(b, name)
		if compare != nil {
			// matching repository
			pkgRepo := compare.Repository().URI
			iRepo := a.Repository().URI
			jRepo := b.Repository().URI
			if iRepo == pkgRepo && jRepo != pkgRepo {
				return -1
			}
			if jRepo == pkgRepo && iRepo != pkgRepo {
				return 1
			}
			// matching origin with compare
			pkgOrigin := compare.Origin
			iOrigin := a.Origin
			jOrigin := b.Origin
			if iOrigin == pkgOrigin && jOrigin != pkgOrigin {
				return -1
			}
			if jOrigin == pkgOrigin && iOrigin != pkgOrigin {
				return 1
			}
		}
		// see if one already is installed
		iMatched, iOk := existing[a.Name]
		jMatched, jOk := existing[b.Name]

		// because existing takes priority, if either matches, we should take it
		// check if the first matches
		if iOk && iMatched.Version == a.Version && (!jOk || jMatched.Version != b.Version) {
			return -1
		}
		// the first did not match, check if the second matches
		if jOk && jMatched.Version == b.Version && (!iOk || iMatched.Version != a.Version) {
			return 1
		}
		// both matched, so keep looking

		// Prefer a candidate whose origin we've already pulled in, but only at
		// the version we pulled in. Otherwise this heuristic would keep us on
		// an older version of an origin (e.g. when a package moves origins at
		// a newer version, or an old binary lingers in the index after rebuild).
		iOriginMatched := existingOrigins.has(a.Origin, a.Version)
		jOriginMatched := existingOrigins.has(b.Origin, b.Version)
		if iOriginMatched && !jOriginMatched {
			return -1
		}
		if jOriginMatched && !iOriginMatched {
			return 1
		}

		if a.pinnedName == pin && b.pinnedName != pin {
			return -1
		}
		if a.pinnedName != pin && b.pinnedName == pin {
			return 1
		}

		// The remaining steps follow apk-tools' compare_providers ordering
		// (latest by requested name, then latest by principal name, then the
		// highest declared provider priority), with one deliberate divergence
		// in the final tiebreak below.
		// https://github.com/alpinelinux/apk-tools/blob/20fe3dccc423bd401b9828958124664704dedb00/src/solver.c#L641-L688

		// Latest by requested name: compare the versions the candidates carry
		// for the name being resolved. An unversioned provide carries no
		// version for the name and ties with anything.
		if iVersionStr != "" && jVersionStr != "" && iVersionStr != jVersionStr {
			iVersion, err := cachedParseVersion(iVersionStr)
			if err != nil {
				return 1
			}
			jVersion, err := cachedParseVersion(jVersionStr)
			if err != nil {
				// If j fails to parse, prefer i.
				return -1
			}
			if versions := CompareVersions(iVersion, jVersion); versions != equal {
				return -1 * versions
			}
		}

		// Latest by principal name.
		if a.Name == b.Name && a.Version != b.Version {
			iVersion, err := cachedParseVersion(a.Version)
			if err != nil {
				return 1
			}
			jVersion, err := cachedParseVersion(b.Version)
			if err != nil {
				// If j fails to parse, prefer i.
				return -1
			}
			if versions := CompareVersions(iVersion, jVersion); versions != equal {
				return -1 * versions
			}
		}

		// Highest declared provider priority.
		if a.ProviderPriority != b.ProviderPriority {
			if a.ProviderPriority > b.ProviderPriority {
				return -1
			}

			// a < b
			return 1
		}

		// Prefer the more recent build, regardless of which repository carries
		// it. This is where we deliberately diverge from apk-tools, which
		// prefers the lowest available repository. Image configurations can
		// layer a variant repository ahead of the main one, with packages
		// providing the same virtual names, such as sonames, as the main
		// repository's packages. Preferring the earlier repository would let
		// those builds capture shared provides from every package in later
		// repositories. Preferring the higher version also stops a stale
		// build lingering in any index from winning the tie.
		if a.Version != b.Version {
			iVersion, err := cachedParseVersion(a.Version)
			if err != nil {
				return 1
			}
			jVersion, err := cachedParseVersion(b.Version)
			if err != nil {
				// If j fails to parse, prefer i.
				return -1
			}
			versions := CompareVersions(iVersion, jVersion)
			if versions != equal {
				return -1 * versions
			}
		}
		// if versions are equal, compare names
		return cmp.Compare(a.Name, b.Name)
	}
}

func (p *PkgResolver) bestPackage(pkgs []*repositoryPackage, compare *RepositoryPackage, name string, existing map[string]*RepositoryPackage, existingOrigins originVersions, pin string) *repositoryPackage {
	if len(pkgs) == 0 {
		return nil
	}
	return slices.MinFunc(pkgs, p.comparePackages(compare, name, existing, existingOrigins, pin))
}

// getDepVersionForName get the version of the package that provides the given name.
// If the name matches the package name, then the version of the package is used;
// if it does not, then the version of the provides is used. An unversioned
// provide carries no version for the name, so it returns "".
//
// For example, if pkg foo v2.3 provides bar=1.2, and we look for name=bar then it returns
// 1.2 (from the provides); else it return 2.3 (from the package itself).
//
// Note that the calling function might decide to ignore this and use the package
// version anyways.
func (p *PkgResolver) getDepVersionForName(pkg *repositoryPackage, name string) string {
	if name == "" || name == pkg.Name {
		return pkg.Version
	}
	for _, prov := range pkg.Provides {
		constraint := cachedResolvePackageNameVersionPin(prov)
		if constraint.Name == name {
			return constraint.Version
		}
	}
	return ""
}

type ConstraintError struct {
	Constraint string
	Wrapped    error
}

func (e *ConstraintError) Unwrap() error {
	return e.Wrapped
}

func (e *ConstraintError) Error() string {
	return fmt.Sprintf("solving %q constraint: %s", e.Constraint, e.Wrapped.Error())
}

type DepError struct {
	Package *RepositoryPackage
	Wrapped error
}

func (e *DepError) Unwrap() error {
	return e.Wrapped
}

func (e *DepError) Error() string {
	return fmt.Sprintf("resolving %q deps:\n%s", e.Package.Filename(), e.Wrapped.Error())
}

type DisqualifiedError struct {
	Package *RepositoryPackage
	Wrapped error
}

func (e *DisqualifiedError) Error() string {
	return fmt.Sprintf("  %s disqualified because %s", e.Package.Filename(), e.Wrapped.Error())
}

func (e *DisqualifiedError) Unwrap() error {
	return e.Wrapped
}

func maybedqerror(pkgs []*repositoryPackage, dq map[*RepositoryPackage]string) error {
	errs := make([]error, 0, len(pkgs))
	for _, pkg := range pkgs {
		reason, ok := dq[pkg.RepositoryPackage]
		if ok {
			errs = append(errs, &DisqualifiedError{pkg.RepositoryPackage, errors.New(reason)})
		}
	}

	if len(errs) != 0 {
		return errors.Join(errs...)
	}

	return errors.New("not in indexes")
}

// disqualifyResolverDifference is disqualifyDifference over the packages each
// resolver's filter keeps. It does not touch the resolvers' memo maps.
//
// It calls each resolver's filter once per package, walking each nameMap
// once, so its cost is proportional to the size of the resolvers, not to the
// size of the resolution.
func disqualifyResolverDifference(byArch map[string]*PkgResolver) map[*RepositoryPackage]string {
	dq := map[*RepositoryPackage]string{}
	if len(byArch) <= 1 {
		return dq
	}

	type archPackages struct {
		kept []*repositoryPackage
		// name -> set[version]
		allowed map[string]map[string]struct{}
	}
	perArch := make(map[string]archPackages, len(byArch))
	for arch, r := range byArch {
		ap := archPackages{allowed: map[string]map[string]struct{}{}}
		for name, pkgs := range r.nameMap {
			for _, pkg := range pkgs {
				// Every package is listed under its own name; skip the
				// entries for the names it provides.
				if pkg.Name != name || (r.keep != nil && !r.keep(pkg.RepositoryPackage)) {
					continue
				}
				ap.kept = append(ap.kept, pkg)
				versions, ok := ap.allowed[pkg.Name]
				if !ok {
					versions = map[string]struct{}{}
					ap.allowed[pkg.Name] = versions
				}
				versions[pkg.Version] = struct{}{}
			}
		}
		perArch[arch] = ap
	}

	for arch, ap := range perArch {
		for _, pkg := range ap.kept {
			for otherArch, other := range perArch {
				if otherArch == arch {
					continue
				}
				if _, ok := other.allowed[pkg.Name][pkg.Version]; !ok {
					dq[pkg.RepositoryPackage] = fmt.Sprintf("package %q not available for arch %q", pkg.Filename(), otherArch)
					break
				}
			}
		}
	}

	return dq
}

func disqualifyDifference(ctx context.Context, byArch map[string][]NamedIndex) map[*RepositoryPackage]string {
	dq := map[*RepositoryPackage]string{}

	if len(byArch) == 1 {
		// There is no difference between archs if we have one arch.
		return dq
	}

	// arch -> name -> set[version]
	allowablePackages := map[string]map[string]map[string]struct{}{}

	for arch, indexes := range byArch {
		// Build up a map per arch to quickly check existence of a package name+version.
		allowed := map[string]map[string]struct{}{}
		for _, index := range indexes {
			for _, pkg := range index.Packages() {
				versions, ok := allowed[pkg.Name]
				if !ok {
					versions = map[string]struct{}{}
				}
				versions[pkg.Version] = struct{}{}
				allowed[pkg.Name] = versions
			}
		}
		allowablePackages[arch] = allowed
	}

	for arch := range allowablePackages {
		p := globalResolverCache.Get(ctx, byArch[arch])
		for otherArch, allowed := range allowablePackages {
			if otherArch == arch {
				continue
			}

			for _, pkgVersions := range p.nameMap {
				for _, pkg := range pkgVersions {
					versions, ok := allowed[pkg.Name]
					if !ok {
						dq[pkg.RepositoryPackage] = fmt.Sprintf("package %q not available for arch %q", pkg.Filename(), otherArch)
						continue
					}
					if _, ok := versions[pkg.Version]; !ok {
						dq[pkg.RepositoryPackage] = fmt.Sprintf("package %q not available for arch %q", pkg.Filename(), otherArch)
					}
				}
			}
		}
	}

	return dq
}
