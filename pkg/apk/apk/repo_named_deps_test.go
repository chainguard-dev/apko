package apk

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func resolveNamedDeps(t *testing.T, pkgs []*Package, world ...string) ([]string, error) {
	t.Helper()
	repo := Repository{}
	index := repo.WithIndex(&APKIndex{Packages: pkgs})
	resolver := NewPkgResolver(context.Background(), testNamedRepositoryFromIndexes([]*RepositoryWithIndex{index}))
	resolved, _, err := resolver.GetPackagesWithDependencies(context.Background(), world, nil)
	got := make([]string, 0, len(resolved))
	for _, p := range resolved {
		got = append(got, p.Filename())
	}
	return got, err
}

// An ffmpeg-like index: a plain build with the highest provider priority, and
// a CUDA build with two releases, all providing the same soname.
func ffmpegIndex(extra ...*Package) []*Package {
	return append([]*Package{
		{Name: "opencv", Version: "5.1-r0", Dependencies: []string{"so:libavcodec.so.63"}},
		{Name: "ffmpeg-libavcodec63", Version: "9.1-r1", Origin: "ffmpeg",
			Provides: []string{"so:libavcodec.so.63=63.1"}, ProviderPriority: 5},
		{Name: "ffmpeg-cuda", Version: "9.0-r0", Origin: "ffmpeg-cuda",
			Provides: []string{"so:libavcodec.so.63=63.0"}, ProviderPriority: 2},
		{Name: "ffmpeg-cuda", Version: "9.0-r1", Origin: "ffmpeg-cuda",
			Provides: []string{"so:libavcodec.so.63=63.0"}, ProviderPriority: 2},
	}, extra...)
}

// app names ffmpeg-cuda and also depends on opencv, which needs a soname that
// ffmpeg-cuda and a higher-priority plain ffmpeg both provide. opencv has fewer
// candidates, so it is walked first; the soname must still go to ffmpeg-cuda.
func TestNamedDependencyBeatsDeeperVirtual(t *testing.T) {
	got, err := resolveNamedDeps(t, ffmpegIndex(
		&Package{Name: "app", Version: "1.0-r0", Dependencies: []string{"ffmpeg-cuda", "opencv"}},
	), "app")
	require.NoError(t, err)
	require.Contains(t, got, "ffmpeg-cuda-9.0-r1.apk")
	require.NotContains(t, got, "ffmpeg-libavcodec63-9.1-r1.apk")
}

// The same, with the named dependency and the virtual two levels apart.
func TestNamedDependencyBeatsVirtualInNestedSubtree(t *testing.T) {
	got, err := resolveNamedDeps(t, ffmpegIndex(
		&Package{Name: "app", Version: "1.0-r0", Dependencies: []string{"ffmpeg-cuda", "wrapper"}},
		&Package{Name: "wrapper", Version: "1.0-r0", Dependencies: []string{"opencv"}},
	), "app")
	require.NoError(t, err)
	require.Contains(t, got, "ffmpeg-cuda-9.0-r1.apk")
	require.NotContains(t, got, "ffmpeg-libavcodec63-9.1-r1.apk")
}

// The same, below the top level.
func TestNamedDependencyBeatsDeeperVirtualBelowTopLevel(t *testing.T) {
	got, err := resolveNamedDeps(t, ffmpegIndex(
		&Package{Name: "app", Version: "1.0-r0", Dependencies: []string{"ffmpeg-cuda", "opencv"}},
		&Package{Name: "image", Version: "1.0-r0", Dependencies: []string{"app"}},
	), "image")
	require.NoError(t, err)
	require.Contains(t, got, "ffmpeg-cuda-9.0-r1.apk")
	require.NotContains(t, got, "ffmpeg-libavcodec63-9.1-r1.apk")
}

// A pinned named dependency keeps its pin.
func TestPinnedNamedDependencyBeatsDeeperVirtual(t *testing.T) {
	got, err := resolveNamedDeps(t, ffmpegIndex(
		&Package{Name: "app", Version: "1.0-r0", Dependencies: []string{"ffmpeg-cuda=9.0-r0", "opencv"}},
	), "app")
	require.NoError(t, err)
	require.Contains(t, got, "ffmpeg-cuda-9.0-r0.apk")
	require.NotContains(t, got, "ffmpeg-cuda-9.0-r1.apk")
	require.NotContains(t, got, "ffmpeg-libavcodec63-9.1-r1.apk")
}

// Without a direct dependency on ffmpeg-cuda, provider priority still decides.
func TestVirtualWithoutNamedDependencyKeepsPriority(t *testing.T) {
	got, err := resolveNamedDeps(t, ffmpegIndex(
		&Package{Name: "app", Version: "1.0-r0", Dependencies: []string{"opencv"}},
	), "app")
	require.NoError(t, err)
	require.Contains(t, got, "ffmpeg-libavcodec63-9.1-r1.apk")
	require.NotContains(t, got, "ffmpeg-cuda-9.0-r1.apk")
}

// A package that provides the named dependency (a FIPS build providing
// ffmpeg-cuda) and is named at the top level keeps satisfying it.
func TestNamedDependencySatisfiedByTopLevelProvider(t *testing.T) {
	got, err := resolveNamedDeps(t, ffmpegIndex(
		&Package{Name: "app", Version: "1.0-r0", Dependencies: []string{"ffmpeg-cuda", "opencv"}},
		&Package{Name: "ffmpeg-cuda-fips", Version: "9.0-r1", Origin: "ffmpeg-cuda-fips",
			Provides: []string{"ffmpeg-cuda=9.0-r1", "so:libavcodec.so.63=63.0"}, ProviderPriority: 1},
	), "ffmpeg-cuda-fips", "app")
	require.NoError(t, err)
	require.Contains(t, got, "ffmpeg-cuda-fips-9.0-r1.apk")
	require.NotContains(t, got, "ffmpeg-cuda-9.0-r1.apk")
	require.NotContains(t, got, "ffmpeg-cuda-9.0-r0.apk")
	require.NotContains(t, got, "ffmpeg-libavcodec63-9.1-r1.apk")
}

// A !conflict on the plain build next to the named dependency still applies.
func TestNamedDependencyWithConflictEntry(t *testing.T) {
	got, err := resolveNamedDeps(t, ffmpegIndex(
		&Package{Name: "app", Version: "1.0-r0", Dependencies: []string{"!ffmpeg-libavcodec63", "ffmpeg-cuda", "opencv"}},
	), "app")
	require.NoError(t, err)
	require.Contains(t, got, "ffmpeg-cuda-9.0-r1.apk")
	require.NotContains(t, got, "ffmpeg-libavcodec63-9.1-r1.apk")
}

// b needs c by name, and c provides a soname at a different version than the
// newest a does. Walking b first rules that a out, so a falls back to 1.0.
// Choosing a before walking b must not turn this into an error.
func TestNamedDependencyDoesNotStarveSiblingNamedDependency(t *testing.T) {
	got, err := resolveNamedDeps(t, []*Package{
		{Name: "app", Version: "1.0-r0", Dependencies: []string{"a", "b"}},
		{Name: "a", Version: "1.0-r0", Provides: []string{"so:libfoo.so.1=1.0"}},
		{Name: "a", Version: "2.0-r0", Provides: []string{"so:libfoo.so.2=2.0"}},
		{Name: "b", Version: "1.0-r0", Dependencies: []string{"c"}},
		{Name: "c", Version: "1.0-r0", Provides: []string{"so:libfoo.so.2=2.5"}},
	}, "app")
	require.NoError(t, err)
	require.Contains(t, got, "a-1.0-r0.apk")
	require.Contains(t, got, "c-1.0-r0.apk")
}

// Two named dependencies that cannot be installed together still fail.
func TestConflictingNamedDependenciesStillFail(t *testing.T) {
	_, err := resolveNamedDeps(t, []*Package{
		{Name: "app", Version: "1.0-r0", Dependencies: []string{"a", "b"}},
		{Name: "a", Version: "1.0-r0", Provides: []string{"so:libfoo.so.1=1.0"}},
		{Name: "b", Version: "1.0-r0", Provides: []string{"so:libfoo.so.1=1.1"}},
	}, "app")
	require.Error(t, err)
}

// A dependency cycle next to the named dependency resolves.
func TestNamedDependencyWithCycle(t *testing.T) {
	got, err := resolveNamedDeps(t, ffmpegIndex(
		&Package{Name: "app", Version: "1.0-r0", Dependencies: []string{"ffmpeg-cuda", "loop"}},
		&Package{Name: "loop", Version: "1.0-r0", Dependencies: []string{"opencv", "app"}},
	), "app")
	require.NoError(t, err)
	require.Contains(t, got, "ffmpeg-cuda-9.0-r1.apk")
	require.NotContains(t, got, "ffmpeg-libavcodec63-9.1-r1.apk")
}

// The result is the same on every run.
func TestNamedDependencyDeterministic(t *testing.T) {
	pkgs := ffmpegIndex(
		&Package{Name: "app", Version: "1.0-r0", Dependencies: []string{"ffmpeg-cuda", "opencv", "wrapper"}},
		&Package{Name: "wrapper", Version: "1.0-r0", Dependencies: []string{"opencv"}},
	)
	want, err := resolveNamedDeps(t, pkgs, "app")
	require.NoError(t, err)
	for range 20 {
		got, err := resolveNamedDeps(t, pkgs, "app")
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
}

// An unversioned virtual does not conflict, so the higher-priority provider is
// still installed next to the named package.
func TestNamedDependencyKeepsUnversionedVirtualProvider(t *testing.T) {
	got, err := resolveNamedDeps(t, []*Package{
		{Name: "app", Version: "1.0-r0", Dependencies: []string{"foo-tools", "x"}},
		{Name: "x", Version: "1.0-r0", Dependencies: []string{"cmd:foo"}},
		{Name: "foo-tools", Version: "1.0-r0", Provides: []string{"cmd:foo"}},
		{Name: "foo-tools", Version: "1.1-r0", Provides: []string{"cmd:foo"}},
		{Name: "bar", Version: "1.0-r0", Provides: []string{"cmd:foo"}, ProviderPriority: 5},
	}, "app")
	require.NoError(t, err)
	require.Contains(t, got, "foo-tools-1.1-r0.apk")
	require.Contains(t, got, "bar-1.0-r0.apk")
}

// When only an older release of the named package fits, it is still used.
func TestNamedDependencyFallsBackToOlderRelease(t *testing.T) {
	got, err := resolveNamedDeps(t, []*Package{
		{Name: "app", Version: "1.0-r0", Dependencies: []string{"a", "b"}},
		{Name: "a", Version: "1.0-r0"},
		{Name: "a", Version: "2.0-r0", Dependencies: []string{"!c"}},
		{Name: "b", Version: "1.0-r0", Dependencies: []string{"c"}},
		{Name: "c", Version: "1.0-r0"},
	}, "app")
	require.NoError(t, err)
	require.Contains(t, got, "c-1.0-r0.apk")
}

// x is walked before y, which needs c by name. c provides the soname x needs,
// at a different version than the newest a. Since a 1.0 still fits next to c,
// the soname keeps going to the higher-priority c.
func TestVirtualKeepsPriorityWhenNamedDependencyStillFits(t *testing.T) {
	got, err := resolveNamedDeps(t, []*Package{
		{Name: "app", Version: "1.0-r0", Dependencies: []string{"a", "x", "y"}},
		{Name: "a", Version: "1.0-r0", Provides: []string{"so:libfoo.so.1=1.0"}},
		{Name: "a", Version: "2.0-r0", Provides: []string{"so:libfoo.so.2=2.0"}},
		{Name: "a", Version: "2.0-r1", Provides: []string{"so:libfoo.so.2=2.0"}},
		{Name: "x", Version: "1.0-r0", Dependencies: []string{"so:libfoo.so.2"}},
		{Name: "y", Version: "1.0-r0", Dependencies: []string{"c"}},
		{Name: "y", Version: "1.0-r1", Dependencies: []string{"c"}},
		{Name: "c", Version: "1.0-r0", Provides: []string{"so:libfoo.so.2=2.5"}, ProviderPriority: 5},
	}, "app")
	require.NoError(t, err)
	require.Contains(t, got, "a-1.0-r0.apk")
	require.Contains(t, got, "c-1.0-r0.apk")
}

// The plain build conflicts with the named package on another soname, and the
// named package does not provide the one opencv needs: nothing to switch to.
func TestNamedDependencyWithoutAlternativeProviderStillFails(t *testing.T) {
	_, err := resolveNamedDeps(t, []*Package{
		{Name: "app", Version: "1.0-r0", Dependencies: []string{"avutil", "opencv"}},
		{Name: "opencv", Version: "5.1-r0", Dependencies: []string{"so:libavcodec.so.63"}},
		{Name: "ffmpeg", Version: "9.1-r1",
			Provides: []string{"so:libavcodec.so.63=63.1", "so:libavutil.so.61=61.1"}},
		{Name: "avutil", Version: "9.0-r0", Provides: []string{"so:libavutil.so.61=61.0"}},
		{Name: "avutil", Version: "9.0-r1", Provides: []string{"so:libavutil.so.61=61.0"}},
	}, "app")
	require.Error(t, err)
}
