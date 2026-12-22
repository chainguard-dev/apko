package types_test

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"chainguard.dev/apko/pkg/build/types"
)

var (
	gid1000  = uint32(1000)
	gid1001  = uint32(1001)
	gid1000T = types.GID(&gid1000)
	gid1001T = types.GID(&gid1001)
)

func TestOverlayWithEmptyContents(t *testing.T) {
	ctx := context.Background()

	configPath := filepath.Join("overlay", "overlay.apko.yaml")
	hasher := sha256.New()
	ic := types.ImageConfiguration{}

	require.NoError(t, ic.Load(ctx, configPath, []string{"testdata"}, hasher))
	require.ElementsMatch(t, ic.Contents.BuildRepositories, []string{"secret repository"})
	require.ElementsMatch(t, ic.Contents.RuntimeOnlyRepositories, []string{"runtime repository"})
	require.ElementsMatch(t, ic.Contents.Repositories, []string{"repository"})
	require.ElementsMatch(t, ic.Contents.Keyring, []string{"key"})
	require.ElementsMatch(t, ic.Contents.Packages, []string{"package"})
}

func TestOverlayWithAdditionalPackages(t *testing.T) {
	ctx := context.Background()

	configPath := filepath.Join("testdata", "overlay", "overlay_with_package.apko.yaml")
	hasher := sha256.New()
	ic := types.ImageConfiguration{}

	require.NoError(t, ic.Load(ctx, configPath, []string{}, hasher))
	require.ElementsMatch(t, ic.Contents.BuildRepositories, []string{"secret repository", "other_secret repository"})
	require.ElementsMatch(t, ic.Contents.RuntimeOnlyRepositories, []string{"runtime repository", "other runtime repository"})
	require.ElementsMatch(t, ic.Contents.Repositories, []string{"repository"})
	require.ElementsMatch(t, ic.Contents.Keyring, []string{"key"})
	require.ElementsMatch(t, ic.Contents.Packages, []string{"package", "other_package"})
}

func TestUserContents(t *testing.T) {
	ctx := context.Background()

	configPath := filepath.Join("testdata", "users.apko.yaml")
	hasher := sha256.New()
	ic := types.ImageConfiguration{}

	require.NoError(t, ic.Load(ctx, configPath, []string{}, hasher))
	if err := ic.Validate(); err != nil {
		t.Fatal(err)
	}

	require.Equal(t, "/not/home", ic.Accounts.Users[0].HomeDir)
	require.Equal(t, "/home/user", ic.Accounts.Users[1].HomeDir)

	// Ensure this does not cause panic when users[1].gid is empty (defaulting to 0)
	ic.Summarize(ctx)
}

func TestLoadDetectsRecursiveInclude(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	self := filepath.Join(tmp, "self.apko.yaml")
	require.NoError(t, os.WriteFile(self, []byte("include: self.apko.yaml\n"), 0o644))

	hasher := sha256.New()
	ic := types.ImageConfiguration{}
	err := ic.Load(ctx, self, []string{tmp}, hasher)
	require.ErrorContains(t, err, "recursive include detected")
	require.ErrorContains(t, err, self)
}

func TestLoadDetectsRecursiveIncludeChain(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	first := filepath.Join(tmp, "first.apko.yaml")
	second := filepath.Join(tmp, "second.apko.yaml")
	require.NoError(t, os.WriteFile(first, []byte("include: second.apko.yaml\n"), 0o644))
	require.NoError(t, os.WriteFile(second, []byte("include: first.apko.yaml\n"), 0o644))

	hasher := sha256.New()
	ic := types.ImageConfiguration{}
	err := ic.Load(ctx, first, []string{tmp}, hasher)
	require.ErrorContains(t, err, "recursive include detected")
	require.ErrorContains(t, err, first)
	require.ErrorContains(t, err, second)
}

func TestMergeInto(t *testing.T) {
	tests := []struct {
		name     string
		source   types.ImageConfiguration
		target   types.ImageConfiguration
		expected types.ImageConfiguration
	}{{
		name: "simple blend of contents",
		source: types.ImageConfiguration{
			Contents: types.ImageContents{
				Keyring:           []string{"foo"},
				BuildRepositories: []string{"foo"},
				Repositories:      []string{"foo"},
				Packages:          []string{"foo"},
			},
			Environment: map[string]string{
				"EXTRA": "foo",
				"VAR":   "foo",
			},
			Annotations: map[string]string{
				"org.extra": "foo",
				"org.blah":  "foo",
			},
			Volumes: []string{
				"volume1",
			},
			Certificates: &types.ImageCertificates{
				Additional: []types.AdditionalCertificateEntry{{
					Name:    "foo",
					Content: "bar",
				}},
			},
		},
		target: types.ImageConfiguration{
			Contents: types.ImageContents{
				Keyring:           []string{"bar"},
				BuildRepositories: []string{"bar"},
				Repositories:      []string{"bar"},
				Packages:          []string{"bar"},
			},
		},
		expected: types.ImageConfiguration{
			Contents: types.ImageContents{
				Keyring:           []string{"foo", "bar"},
				BuildRepositories: []string{"foo", "bar"},
				Repositories:      []string{"foo", "bar"},
				Packages:          []string{"foo", "bar"},
			},
			Environment: map[string]string{
				"EXTRA": "foo",
				"VAR":   "foo",
			},
			Annotations: map[string]string{
				"org.extra": "foo",
				"org.blah":  "foo",
			},
			Volumes: []string{
				"volume1",
			},
			Certificates: &types.ImageCertificates{
				Additional: []types.AdditionalCertificateEntry{{
					Name:    "foo",
					Content: "bar",
				}},
			},
		},
	}, {
		name: "simple blend of contents",
		source: types.ImageConfiguration{
			Contents: types.ImageContents{
				Keyring:           []string{"foo"},
				BuildRepositories: []string{"foo"},
				Repositories:      []string{"foo"},
				Packages:          []string{"foo"},
			},
		},
		target: types.ImageConfiguration{
			Contents: types.ImageContents{
				Keyring:           []string{"bar"},
				BuildRepositories: []string{"bar"},
				Repositories:      []string{"bar"},
				Packages:          []string{"bar"},
			},
		},
		expected: types.ImageConfiguration{
			Contents: types.ImageContents{
				Keyring:           []string{"foo", "bar"},
				BuildRepositories: []string{"foo", "bar"},
				Repositories:      []string{"foo", "bar"},
				Packages:          []string{"foo", "bar"},
			},
		},
	}, {
		name: "conflict resolution",
		source: types.ImageConfiguration{
			Contents: types.ImageContents{
				Keyring:           []string{"foo"},
				BuildRepositories: []string{"foo"},
				Repositories:      []string{"foo"},
				Packages:          []string{"foo"},
			},
			Cmd:        "foo",
			StopSignal: "foo",
			WorkDir:    "foo",
			Accounts: types.ImageAccounts{
				RunAs: "foo",
				Users: []types.User{{
					UserName: "foo",
					UID:      1000,
					GID:      gid1000T,
					HomeDir:  "/home/foo",
				}},
			},
			Environment: map[string]string{
				"EXTRA": "foo",
				"VAR":   "foo",
			},
			Annotations: map[string]string{
				"org.extra": "foo",
				"org.blah":  "foo",
			},
		},
		target: types.ImageConfiguration{
			Cmd:        "bar",
			StopSignal: "bar",
			WorkDir:    "bar",
			Accounts: types.ImageAccounts{
				RunAs: "bar",
				Users: []types.User{{
					UserName: "bar",
					UID:      1001,
					GID:      gid1001T,
					HomeDir:  "/home/bar",
				}},
			},
			Environment: map[string]string{
				"VAR": "bar",
			},
			Annotations: map[string]string{
				"org.blah": "bar",
			},
		},
		expected: types.ImageConfiguration{
			Contents: types.ImageContents{
				Keyring:           []string{"foo"},
				BuildRepositories: []string{"foo"},
				Repositories:      []string{"foo"},
				Packages:          []string{"foo"},
			},
			Cmd:        "bar",
			StopSignal: "bar",
			WorkDir:    "bar",
			Accounts: types.ImageAccounts{
				RunAs: "bar",
				Users: []types.User{{
					UserName: "foo",
					UID:      1000,
					GID:      gid1000T,
					HomeDir:  "/home/foo",
				}, {
					UserName: "bar",
					UID:      1001,
					GID:      gid1001T,
					HomeDir:  "/home/bar",
				}},
			},
			Environment: map[string]string{
				"EXTRA": "foo",
				"VAR":   "bar",
			},
			Annotations: map[string]string{
				"org.extra": "foo",
				"org.blah":  "bar",
			},
		},
	}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.source.MergeInto(&tt.target)
			require.NoError(t, err)
			require.Equal(t, tt.expected, tt.target)
		})
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name          string
		configuration types.ImageConfiguration
		expectError   string
	}{{
		name: "no cert name",
		configuration: types.ImageConfiguration{
			Certificates: &types.ImageCertificates{
				Additional: []types.AdditionalCertificateEntry{{
					Name:    "",
					Content: "test",
				}},
			},
		},
		expectError: "configured additional certificate has no name",
	}, {
		name: "path walking cert name",
		configuration: types.ImageConfiguration{
			Certificates: &types.ImageCertificates{
				Additional: []types.AdditionalCertificateEntry{{
					Name:    "trying/../../../to/break",
					Content: "test",
				}},
			},
		},
		expectError: `configured additional certificate "trying/../../../to/break" has an invalid name, it must match ^[a-zA-Z0-9_-]+[a-zA-Z0-9_.-]*$`,
	}, {
		name: "weird characters cert name",
		configuration: types.ImageConfiguration{
			Certificates: &types.ImageCertificates{
				Additional: []types.AdditionalCertificateEntry{{
					Name:    "my-cert@123!",
					Content: "test",
				}},
			},
		},
		expectError: `configured additional certificate "my-cert@123!" has an invalid name, it must match ^[a-zA-Z0-9_-]+[a-zA-Z0-9_.-]*$`,
	}, {
		name: "cert name starting with period",
		configuration: types.ImageConfiguration{
			Certificates: &types.ImageCertificates{
				Additional: []types.AdditionalCertificateEntry{{
					Name:    ".hidden-cert",
					Content: "test",
				}},
			},
		},
		expectError: `configured additional certificate ".hidden-cert" has an invalid name, it must match ^[a-zA-Z0-9_-]+[a-zA-Z0-9_.-]*$`,
	}, {
		name: "cert name with period is valid",
		configuration: types.ImageConfiguration{
			Certificates: &types.ImageCertificates{
				Additional: []types.AdditionalCertificateEntry{{
					Name:    "my-cert.pem",
					Content: "test",
				}},
			},
		},
	}, {
		name: "runtime_keyring name with periods is valid",
		configuration: types.ImageConfiguration{
			Contents: types.ImageContents{
				RuntimeKeyring: []types.RuntimeKeyringEntry{{Name: "mirror.rsa.pub", Content: "test"}},
			},
		},
	}, {
		name: "runtime_keyring name starting with period",
		configuration: types.ImageConfiguration{
			Contents: types.ImageContents{
				RuntimeKeyring: []types.RuntimeKeyringEntry{{Name: ".mirror.rsa.pub", Content: "test"}},
			},
		},
		expectError: `runtime_keyring entry ".mirror.rsa.pub" has an invalid name, it must match ^[a-zA-Z0-9_-]+[a-zA-Z0-9_.-]*$`,
	}, {
		name: "runtime_keyring name with path separator",
		configuration: types.ImageConfiguration{
			Contents: types.ImageContents{
				RuntimeKeyring: []types.RuntimeKeyringEntry{{Name: "subdir/mirror.rsa.pub", Content: "test"}},
			},
		},
		expectError: `runtime_keyring entry "subdir/mirror.rsa.pub" has an invalid name, it must match ^[a-zA-Z0-9_-]+[a-zA-Z0-9_.-]*$`,
	}, {
		name: "duplicate runtime_keyring name",
		configuration: types.ImageConfiguration{
			Contents: types.ImageContents{
				RuntimeKeyring: []types.RuntimeKeyringEntry{
					{Name: "mirror.rsa.pub", Content: "test"},
					{Name: "mirror.rsa.pub", Content: "test"},
				},
			},
		},
		expectError: `runtime_keyring entry "mirror.rsa.pub" is a duplicate`,
	}, {
		name: "runtime_keyring entry without name",
		configuration: types.ImageConfiguration{
			Contents: types.ImageContents{
				RuntimeKeyring: []types.RuntimeKeyringEntry{{Content: "test"}},
			},
		},
		expectError: `configured runtime_keyring entry has no name`,
	}, {
		name: "runtime_keyring entry without content",
		configuration: types.ImageConfiguration{
			Contents: types.ImageContents{
				RuntimeKeyring: []types.RuntimeKeyringEntry{{Name: "mirror.rsa.pub"}},
			},
		},
		expectError: `runtime_keyring entry "mirror.rsa.pub" has no content`,
	}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.configuration.Validate()
			if tt.expectError != "" {
				require.EqualError(t, err, tt.expectError)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestValidateServiceBundle(t *testing.T) {
	tests := []struct {
		name     string
		packages []string
		want     []string
	}{{
		name:     "adds s6 when missing",
		packages: []string{"busybox=1.37.0-r0"},
		want:     []string{"busybox=1.37.0-r0", "s6"},
	}, {
		name:     "keeps exact s6 pin",
		packages: []string{"busybox=1.37.0-r0", "s6=2.15.1.1-r1"},
		want:     []string{"busybox=1.37.0-r0", "s6=2.15.1.1-r1"},
	}, {
		name:     "keeps s6 constraint",
		packages: []string{"s6>=2.15"},
		want:     []string{"s6>=2.15"},
	}, {
		name:     "keeps tagged s6",
		packages: []string{"s6@local"},
		want:     []string{"s6@local"},
	}, {
		name:     "does not match prefixed name",
		packages: []string{"s6-rc=0.5.6.0-r0"},
		want:     []string{"s6-rc=0.5.6.0-r0", "s6"},
	}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ic := types.ImageConfiguration{
				Contents:   types.ImageContents{Packages: tt.packages},
				Entrypoint: types.ImageEntrypoint{Type: "service-bundle"},
			}
			require.NoError(t, ic.Validate())
			require.Equal(t, tt.want, ic.Contents.Packages)
			require.Equal(t, "/bin/s6-svscan /sv", ic.Entrypoint.Command)

			// A second Validate must not change the package list.
			require.NoError(t, ic.Validate())
			require.Equal(t, tt.want, ic.Contents.Packages)
		})
	}
}
