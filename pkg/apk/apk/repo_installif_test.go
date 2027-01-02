package apk

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInstallIfResolution(t *testing.T) {
	for _, tc := range []struct {
		name     string
		packages []*Package
		want     []string
	}{{
		name: "dependencies of an install_if package are resolved",
		packages: []*Package{
			{Name: "meta", Version: "1.0-r0", Dependencies: []string{"a"}},
			{Name: "a", Version: "1.0-r0"},
			{Name: "lib", Version: "1.0-r0"},
			{Name: "plug", Version: "1.0-r0", InstallIf: []string{"a=1.0-r0"}, Dependencies: []string{"lib"}},
		},
		want: []string{"a", "lib", "plug", "meta"},
	}, {
		name: "chained install_if",
		packages: []*Package{
			{Name: "meta", Version: "1.0-r0", Dependencies: []string{"a"}},
			{Name: "a", Version: "1.0-r0"},
			{Name: "b", Version: "1.0-r0", InstallIf: []string{"a=1.0-r0"}},
			{Name: "c", Version: "1.0-r0", InstallIf: []string{"b=1.0-r0"}},
		},
		want: []string{"a", "b", "c", "meta"},
	}, {
		name: "dependency of an install_if package triggers another",
		packages: []*Package{
			{Name: "meta", Version: "1.0-r0", Dependencies: []string{"a"}},
			{Name: "a", Version: "1.0-r0"},
			{Name: "lib", Version: "1.0-r0"},
			{Name: "plug", Version: "1.0-r0", InstallIf: []string{"a=1.0-r0"}, Dependencies: []string{"lib"}},
			{Name: "lib-extra", Version: "1.0-r0", InstallIf: []string{"lib=1.0-r0"}},
		},
		want: []string{"a", "lib", "plug", "lib-extra", "meta"},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			repo := Repository{URI: "local"}
			index := repo.WithIndex(&APKIndex{Packages: tc.packages})
			// Repeat: the old behavior depended on map iteration order.
			for range 100 {
				resolver := NewPkgResolver(context.Background(), []NamedIndex{NewNamedRepositoryWithIndex("", index)})
				pkgs, _, err := resolver.GetPackagesWithDependencies(context.Background(), []string{"meta"}, nil)
				require.NoError(t, err)
				var got []string
				for _, p := range pkgs {
					got = append(got, p.Name)
				}
				require.Equal(t, tc.want, got)
			}
		})
	}
}
