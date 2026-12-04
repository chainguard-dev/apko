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
	"context"
	"crypto/sha1" //nolint:gosec // package identity in test fixtures only
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// This file characterizes how the solver chooses between two differently
// named packages that provide the same virtual names, shaped the way
// melange's SCA generates them:
//
//   - so:<soname>=<soname version>       (both providers tie on the version)
//   - so-ver:<soname>=<ver>-r<epoch>
//   - pc:<name>=<ver>-r<epoch>           (carries each package's own version)
//   - cmd:<name>=<ver>-r<epoch>          (carries each package's own version)
//
// Consumers depend on these names unversioned (so:, pc: from .pc Requires,
// cmd: from shebangs).
//
// "libfoo" is the reference library and "libfoo-alt" is a drop-in
// replacement that ships the same soname, .pc file and command.
//
// Setting APKO_PROVIDER_FIXTURE_DIR writes each case's index, world and
// apko's result to that directory, so the same fixtures can be replayed
// against apk-tools (see hack/apk-provider-selection.sh). Cases where
// apk-tools resolves differently say so; all others match. The differences
// were recorded with apk-tools 2.14.13, the version in the image that script
// pins.

type providerFixture struct {
	// Version of the libfoo-alt origin; libfoo is always 2.0-r4.
	altVersion string
	// provider_priority on every libfoo-alt package.
	altPriority uint64
	// libfoo-alt-dev declares pc:/cmd: unversioned instead of melange's
	// versioned form.
	altUnversionedDevProvides bool
	// libfoo-dev depends on libfoo by name and version, as a -dev
	// subpackage commonly does on its parent package.
	devDependsOnLib bool
	// Leave libfoo and libfoo-dev out of the index.
	omitReference bool
	// libfoo-alt suppresses its generated library provides and declares
	// so:libfoo.so.1 at this version instead, deliberately lower than the
	// soname version so the reference wins (zlib-ng-compat-mode's approach).
	// libfoo-alt-dev keeps its generated provides, as a subpackage without
	// its own options does.
	altLowSoVersion string
	// Both -dev packages declare pc:/cmd: at the upstream version without
	// the epoch, so they tie on version (cyrus-sasl's approach for its
	// shared virtuals).
	epochlessDevProvides bool
}

func (f providerFixture) packages() []*Package {
	const refVersion = "2.0-r4"
	altVersion := f.altVersion
	if altVersion == "" {
		altVersion = "2.0-r0"
	}

	refDevDeps := []string{"so:libfoo.so.1"}
	if f.devDependsOnLib {
		refDevDeps = append([]string{"libfoo=" + refVersion}, refDevDeps...)
	}
	altDevDeps := []string{"so:libfoo.so.1"}
	if f.devDependsOnLib {
		altDevDeps = append([]string{"libfoo-alt=" + altVersion}, altDevDeps...)
	}

	altDevProvides := []string{"pc:libfoo=" + altVersion, "cmd:foo-config=" + altVersion}
	if f.altUnversionedDevProvides {
		altDevProvides = []string{"pc:libfoo", "cmd:foo-config"}
	}

	refDevProvides := []string{"pc:libfoo=" + refVersion, "cmd:foo-config=" + refVersion}
	if f.epochlessDevProvides {
		refDevProvides = []string{"pc:libfoo=2.0", "cmd:foo-config=2.0"}
		altDevProvides = []string{"pc:libfoo=2.0", "cmd:foo-config=2.0"}
	}

	altLibProvides := []string{"so:libfoo.so.1=1", "so-ver:libfoo.so.1=" + altVersion}
	if f.altLowSoVersion != "" {
		altLibProvides = []string{"so:libfoo.so.1=" + f.altLowSoVersion}
	}

	var pkgs []*Package
	if !f.omitReference {
		pkgs = append(pkgs,
			&Package{Name: "libfoo", Version: refVersion, Origin: "libfoo",
				Provides: []string{"so:libfoo.so.1=1", "so-ver:libfoo.so.1=" + refVersion}},
			&Package{Name: "libfoo-dev", Version: refVersion, Origin: "libfoo",
				Provides:     refDevProvides,
				Dependencies: refDevDeps},
		)
	}
	pkgs = append(pkgs,
		&Package{Name: "libfoo-alt", Version: altVersion, Origin: "libfoo-alt",
			Provides:         altLibProvides,
			ProviderPriority: f.altPriority},
		&Package{Name: "libfoo-alt-dev", Version: altVersion, Origin: "libfoo-alt",
			Provides:         altDevProvides,
			Dependencies:     altDevDeps,
			ProviderPriority: f.altPriority},
		// Consumers, with the unversioned dependencies melange generates.
		&Package{Name: "bar", Version: "1.0-r0", Origin: "bar",
			Dependencies: []string{"so:libfoo.so.1"}},
		&Package{Name: "bar-dev", Version: "1.0-r0", Origin: "bar",
			Dependencies: []string{"pc:libfoo"}},
		&Package{Name: "baz", Version: "1.0-r0", Origin: "baz",
			Dependencies: []string{"cmd:foo-config"}},
	)
	return pkgs
}

func TestProviderSelectionMelangeShapes(t *testing.T) {
	for _, tt := range []struct {
		name    string
		fixture providerFixture
		world   []string
		// Sorted package names apko installs; ignored if wantErr is set.
		want    []string
		wantErr string
	}{{
		// so: providers tie on the soname version, so priority decides.
		name:    "so-priority-decides",
		fixture: providerFixture{altPriority: 200},
		world:   []string{"bar"},
		want:    []string{"bar", "libfoo-alt"},
	}, {
		// With no priority on either, apko prefers the higher build.
		// apk-tools doesn't break the tie on build version; here it happens
		// to pick the same package (see the next case, where it doesn't).
		name:    "so-no-priority-higher-build",
		fixture: providerFixture{},
		world:   []string{"bar"},
		want:    []string{"bar", "libfoo"},
	}, {
		// The same tie with the alternative on the higher build: apko follows
		// the build and picks the alternative. apk-tools still installs
		// libfoo.
		name:    "so-no-priority-alt-higher-build",
		fixture: providerFixture{altVersion: "2.0-r9"},
		world:   []string{"bar"},
		want:    []string{"bar", "libfoo-alt"},
	}, {
		// pc: carries each package's own version: 2.0-r4 beats 2.0-r0 before
		// priority is consulted. libfoo-dev's own so: dependency still goes
		// to the alternative by priority, so the result mixes origins.
		name:    "pc-version-beats-priority",
		fixture: providerFixture{altPriority: 200},
		world:   []string{"bar-dev"},
		want:    []string{"bar-dev", "libfoo-alt", "libfoo-dev"},
	}, {
		name:    "cmd-version-beats-priority",
		fixture: providerFixture{altPriority: 200},
		world:   []string{"baz"},
		want:    []string{"baz", "libfoo-dev", "libfoo-alt"},
	}, {
		// Only the version matters: a higher epoch on the alternative wins.
		name:    "pc-higher-epoch-wins",
		fixture: providerFixture{altVersion: "2.0-r5", altPriority: 200},
		world:   []string{"bar-dev"},
		want:    []string{"bar-dev", "libfoo-alt", "libfoo-alt-dev"},
	}, {
		// A fork with an unrelated, higher version scheme wins pc: with no
		// priority at all, and the so: tie then goes to its higher build too.
		// apk-tools also gives pc: to the fork, but keeps the so: tie on
		// libfoo, since it doesn't break ties on build version.
		name:    "pc-unrelated-higher-version-wins-without-priority",
		fixture: providerFixture{altVersion: "9.1-r0"},
		world:   []string{"bar-dev"},
		want:    []string{"bar-dev", "libfoo-alt", "libfoo-alt-dev"},
	}, {
		// An unversioned provide ties with any version, so priority decides.
		name:    "pc-unversioned-provide-with-priority",
		fixture: providerFixture{altPriority: 200, altUnversionedDevProvides: true},
		world:   []string{"bar-dev"},
		want:    []string{"bar-dev", "libfoo-alt", "libfoo-alt-dev"},
	}, {
		name:    "cmd-unversioned-provide-with-priority",
		fixture: providerFixture{altPriority: 200, altUnversionedDevProvides: true},
		world:   []string{"baz"},
		want:    []string{"baz", "libfoo-alt", "libfoo-alt-dev"},
	}, {
		// apko skips the unversioned provide, but checks the constraint
		// against the provider's own package version (2.0-r0), which passes.
		// apk-tools never satisfies a versioned constraint from an unversioned
		// provide, and installs libfoo-dev instead.
		name:    "versioned-request-checked-against-package-version",
		fixture: providerFixture{altPriority: 200, altUnversionedDevProvides: true},
		world:   []string{"pc:libfoo>=2.0"},
		want:    []string{"libfoo-alt", "libfoo-alt-dev"},
	}, {
		// Neither the alternative's package version (2.0-r0) nor the
		// reference's provide (2.0-r4) satisfies >=3.0, so apko finds
		// nothing. apk-tools fails too.
		name:    "versioned-request-rejects-unversioned-provide",
		fixture: providerFixture{altPriority: 200, altUnversionedDevProvides: true},
		world:   []string{"pc:libfoo>=3.0"},
		wantErr: "pc:libfoo>=3.0",
	}, {
		// Unversioned provide, no priority: ties through priority, and then
		// the higher build (the reference) wins in apko. apk-tools installs
		// the same packages, but because it never auto-selects a
		// priority-less unversioned provider (see
		// only-provider-unversioned-without-priority).
		name:    "pc-unversioned-provide-without-priority",
		fixture: providerFixture{altUnversionedDevProvides: true},
		world:   []string{"bar-dev"},
		want:    []string{"bar-dev", "libfoo", "libfoo-dev"},
	}, {
		// The same with the alternative on the higher build: apko follows the
		// build and picks the alternative. apk-tools still won't auto-select
		// it and installs libfoo and libfoo-dev.
		name:    "pc-unversioned-provide-without-priority-alt-higher-build",
		fixture: providerFixture{altVersion: "2.0-r9", altUnversionedDevProvides: true},
		world:   []string{"bar-dev"},
		want:    []string{"bar-dev", "libfoo-alt", "libfoo-alt-dev"},
	}, {
		// The only provider is unversioned and has no priority. apko picks it;
		// apk-tools refuses to auto-select it.
		name:    "only-provider-unversioned-without-priority",
		fixture: providerFixture{altUnversionedDevProvides: true, omitReference: true},
		world:   []string{"bar-dev"},
		want:    []string{"bar-dev", "libfoo-alt", "libfoo-alt-dev"},
	}, {
		// Naming the alternative directly: its provides satisfy the consumer.
		name:    "direct-name-satisfies-consumer",
		fixture: providerFixture{altPriority: 200},
		world:   []string{"bar-dev", "libfoo-alt-dev"},
		want:    []string{"bar-dev", "libfoo-alt", "libfoo-alt-dev"},
	}, {
		name:    "direct-name-satisfies-consumer-reversed-world",
		fixture: providerFixture{altPriority: 200},
		world:   []string{"libfoo-alt-dev", "bar-dev"},
		want:    []string{"bar-dev", "libfoo-alt", "libfoo-alt-dev"},
	}, {
		// Runtime and dev consumers together, where -dev depends on its
		// parent by name. World entries with equally many candidates resolve
		// in list order. Resolving bar first selects libfoo-alt for so:
		// (priority), which disqualifies libfoo and with it libfoo-dev, so
		// pc: also goes to the alternative. apk-tools solves the world as a
		// whole and installs libfoo and libfoo-dev in either order.
		name:    "runtime-consumer-first-pulls-alternative",
		fixture: providerFixture{altPriority: 200, devDependsOnLib: true},
		world:   []string{"bar", "bar-dev"},
		want:    []string{"bar", "bar-dev", "libfoo-alt", "libfoo-alt-dev"},
	}, {
		// The same images with the world reversed: pc: resolves first and
		// picks libfoo-dev on version, which pulls in libfoo by name, and
		// bar's so: is then already provided.
		name:    "dev-consumer-first-pulls-reference",
		fixture: providerFixture{altPriority: 200, devDependsOnLib: true},
		world:   []string{"bar-dev", "bar"},
		want:    []string{"bar", "bar-dev", "libfoo", "libfoo-dev"},
	}, {
		// Re-declaring so: below the soname version loses the comparison
		// even with a higher priority, so the reference wins.
		name:    "low-so-redeclare-loses-despite-priority",
		fixture: providerFixture{altPriority: 200, altLowSoVersion: "0.2.0"},
		world:   []string{"bar"},
		want:    []string{"bar", "libfoo"},
	}, {
		// The -dev subpackage still carries generated pc: at the fork's
		// higher version and wins it. Its so: dependency then goes to the
		// reference library, so the result mixes origins.
		name:    "low-so-redeclare-dev-subpackage-still-wins-pc",
		fixture: providerFixture{altVersion: "9.1-r0", altLowSoVersion: "0.9.1"},
		world:   []string{"bar-dev"},
		want:    []string{"bar-dev", "libfoo", "libfoo-alt-dev"},
	}, {
		// The same, where -dev depends on its parent by name: the fork's
		// library comes in by name and satisfies so: as well, displacing the
		// reference entirely for this consumer.
		name:    "low-so-redeclare-dev-subpackage-pulls-parent",
		fixture: providerFixture{altVersion: "9.1-r0", altLowSoVersion: "0.9.1", devDependsOnLib: true},
		world:   []string{"bar-dev"},
		want:    []string{"bar-dev", "libfoo-alt", "libfoo-alt-dev"},
	}, {
		// pc:/cmd: versioned without the epoch tie, so priority decides.
		name:    "epochless-pc-priority-decides",
		fixture: providerFixture{altPriority: 200, epochlessDevProvides: true},
		world:   []string{"bar-dev"},
		want:    []string{"bar-dev", "libfoo-alt", "libfoo-alt-dev"},
	}, {
		// Without priority the tie falls through to the higher build.
		name:    "epochless-pc-no-priority-higher-build",
		fixture: providerFixture{epochlessDevProvides: true},
		world:   []string{"bar-dev"},
		want:    []string{"bar-dev", "libfoo", "libfoo-dev"},
	}} {
		t.Run(tt.name, func(t *testing.T) {
			pkgs := tt.fixture.packages()
			index := (&Repository{}).WithIndex(&APKIndex{Packages: pkgs})
			resolver := NewPkgResolver(context.Background(), testNamedRepositoryFromIndexes([]*RepositoryWithIndex{index}))
			got, _, err := resolver.GetPackagesWithDependencies(context.Background(), tt.world, nil)

			names := make([]string, 0, len(got))
			for _, p := range got {
				names = append(names, p.Name)
			}
			slices.Sort(names)
			writeProviderFixture(t, tt.name, pkgs, tt.world, names, err)

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			want := slices.Clone(tt.want)
			slices.Sort(want)
			require.Equal(t, want, names)
		})
	}
}

// A versioned constraint on a virtual name only looks at the provide for
// that name when the provide is versioned. When it is unversioned, apko
// checks the constraint against the candidate's package version and against
// any other versioned provide the candidate declares. apk-tools never
// satisfies a versioned constraint from an unversioned provide
// (apk_dep_is_provided), so it fails in every case here.
func TestVersionedConstraintOnUnversionedProvide(t *testing.T) {
	for _, tt := range []struct {
		name    string
		pkg     *Package
		want    []string
		wantErr string
	}{{
		name: "package-version-satisfies",
		pkg: &Package{Name: "libqux-dev", Version: "5.0-r0", Origin: "libqux",
			Provides: []string{"pc:qux"}, ProviderPriority: 1},
		want: []string{"app", "libqux-dev"},
	}, {
		name: "unrelated-provide-satisfies",
		pkg: &Package{Name: "libqux-dev", Version: "1.0-r0", Origin: "libqux",
			Provides: []string{"pc:qux", "cmd:qux-config=5.0-r0"}, ProviderPriority: 1},
		want: []string{"app", "libqux-dev"},
	}, {
		name: "nothing-satisfies",
		pkg: &Package{Name: "libqux-dev", Version: "1.0-r0", Origin: "libqux",
			Provides: []string{"pc:qux"}, ProviderPriority: 1},
		wantErr: "pc:qux>=2.0",
	}} {
		t.Run(tt.name, func(t *testing.T) {
			pkgs := []*Package{tt.pkg, {Name: "app", Version: "1.0-r0", Origin: "app",
				Dependencies: []string{"pc:qux>=2.0"}}}
			world := []string{"app"}
			index := (&Repository{}).WithIndex(&APKIndex{Packages: pkgs})
			resolver := NewPkgResolver(context.Background(), testNamedRepositoryFromIndexes([]*RepositoryWithIndex{index}))
			got, _, err := resolver.GetPackagesWithDependencies(context.Background(), world, nil)

			names := make([]string, 0, len(got))
			for _, p := range got {
				names = append(names, p.Name)
			}
			slices.Sort(names)
			writeProviderFixture(t, "unversioned-provide-"+tt.name, pkgs, world, names, err)

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, names)
		})
	}
}

// writeProviderFixture writes a case's index, world and apko's result under
// $APKO_PROVIDER_FIXTURE_DIR/<name>/ when that variable is set.
func writeProviderFixture(t *testing.T, name string, pkgs []*Package, world, got []string, solveErr error) {
	t.Helper()
	root := os.Getenv("APKO_PROVIDER_FIXTURE_DIR")
	if root == "" {
		return
	}
	dir := filepath.Join(root, name)
	require.NoError(t, os.MkdirAll(dir, 0o755))

	// apk-tools identifies packages by checksum and skips packages for other
	// architectures, so give each a distinct checksum and mark it noarch.
	out := make([]*Package, 0, len(pkgs))
	for _, p := range pkgs {
		cp := *p
		sum := sha1.Sum([]byte(p.Name + "-" + p.Version)) //nolint:gosec // identity only
		cp.Checksum = sum[:]
		cp.Arch = "noarch"
		out = append(out, &cp)
	}
	archive, err := ArchiveFromIndex(&APKIndex{Description: name, Packages: out})
	require.NoError(t, err)
	b, err := io.ReadAll(archive)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "APKINDEX.tar.gz"), b, 0o644))

	require.NoError(t, os.WriteFile(filepath.Join(dir, "world"), []byte(strings.Join(world, "\n")+"\n"), 0o644))

	result := strings.Join(got, "\n") + "\n"
	if solveErr != nil {
		result = "ERROR: " + solveErr.Error() + "\n"
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "apko.result"), []byte(result), 0o644))
}
