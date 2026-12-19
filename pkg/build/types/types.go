// Copyright 2022, 2023 Chainguard, Inc.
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

package types

import (
	"errors"
	"fmt"
	"net/url"
	"runtime"
	"slices"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// Parse errors are reported without the URL, and without url.Parse's own
// error, which quotes the URL and so any credentials in it.
var (
	errInvalidRepositoryURL = errors.New("parsing repository URL: invalid URL")
	errInvalidKeyURL        = errors.New("parsing public key URL: invalid URL")
)

func processRepositoryURLs(repositories []string) error {
	for idx, repo := range repositories {
		redacted, err := redactRepository(repo)
		if err != nil {
			return err
		}
		repositories[idx] = redacted
	}
	return nil
}

// redactRepository returns a repository entry, in either the "url" or the
// "@tag url" form, with any credentials in the URL redacted.
func redactRepository(repo string) (string, error) {
	parts := strings.Split(repo, " ")
	switch len(parts) {
	case 2:
		tag := parts[0]
		rawURL := parts[1]
		if !strings.HasPrefix(tag, "@") || len(tag) <= 1 {
			return "", fmt.Errorf("invalid tag format in repository: %s (expected @tag format)", tag)
		}
		parsed, err := url.Parse(rawURL)
		if err != nil {
			return "", errInvalidRepositoryURL
		}
		return tag + " " + parsed.Redacted(), nil
	case 1:
		parsed, err := url.Parse(repo)
		if err != nil {
			return "", errInvalidRepositoryURL
		}
		return parsed.Redacted(), nil
	default:
		return "", fmt.Errorf("invalid repository format: %s (expected either 'url' or '@tag url')", repo)
	}
}

// redactedRepositories returns a copy of repositories that is safe to log.
// Entries that cannot be parsed are replaced, because they may still hold
// credentials.
func redactedRepositories(repositories []string) []string {
	out := make([]string, len(repositories))
	for i, repo := range repositories {
		redacted, err := redactRepository(repo)
		if err != nil {
			redacted = "<unparseable repository>"
		}
		out[i] = redacted
	}
	return out
}

// redactedKeyring returns a copy of keyring that is safe to log. Entries that
// cannot be parsed are replaced, because they may still hold credentials.
func redactedKeyring(keyring []string) []string {
	out := make([]string, len(keyring))
	for i, key := range keyring {
		parsed, err := url.Parse(key)
		if err != nil {
			out[i] = "<unparseable keyring entry>"
			continue
		}
		out[i] = parsed.Redacted()
	}
	return out
}

type User struct {
	// Required: The name of the user
	UserName string `json:"username,omitempty"`
	// Required: The user ID
	UID uint32 `json:"uid,omitempty"`
	// Required: The user's group ID
	GID GID `json:"gid,omitempty" yaml:"gid,omitempty"`
	// Optional: The user's shell
	Shell string `json:"shell,omitempty"`
	// Optional: The user's home directory
	HomeDir string `json:"homedir,omitempty"`
}

type GID *uint32

// UID is a nullable user ID. A nil UID means "unset" (distinct from an
// explicit 0), which lets path mutations leave ownership untouched.
type UID *uint32

type Group struct {
	// Required: The name of the group
	GroupName string `json:"groupname,omitempty"`
	// Required: The group ID
	GID uint32 `json:"gid,omitempty"`
	// Required: The list of members of the group
	Members []string `json:"members,omitempty"`
}

type PathMutation struct {
	// The target path to mutate
	Path string `json:"path,omitempty"`
	// The type of mutation to perform
	//
	// This can be one of: directory, empty-file, hardlink, symlink, permissions
	Type string `json:"type,omitempty"`
	// The mutation's desired user ID. If unset (nil), ownership is left
	// untouched unless gid is set (see Recursive).
	UID UID `json:"uid,omitempty" yaml:"uid,omitempty"`
	// The mutation's desired group ID. If unset (nil), ownership is left
	// untouched unless uid is set (see Recursive).
	GID GID `json:"gid,omitempty" yaml:"gid,omitempty"`
	// The permission bits for the path
	Permissions uint32 `json:"permissions,omitempty"`
	// The source path to mutate
	Source string `json:"source,omitempty"`
	// Toggle whether to mutate recursively. Honored for the "directory" and
	// "permissions" types: the permissions, and uid/gid when set, are applied
	// to every entry beneath the path.
	Recursive bool `json:"recursive,omitempty"`
}

type BaseImageDescriptor struct {
	// Required: Path to the base image OCI layout. Right now only local files are supported.
	Image string `json:"image,omitempty" yaml:"image,omitempty"`
	// Required: Path to file representing installed packages in the base image in APKINDEX format.
	// (Assumes regular Alpine repository layout, that is: set /foo/bar if the index is /foo/bor/{aarch64|x86_64}/APKINDEX
	APKIndex string `json:"apkindex,omitempty" yaml:"apkindex,omitempty"`
}

type ImageContents struct {
	// A list of apk repositories to use for pulling packages at build time,
	// which are not installed into /etc/apk/repositories in the image (to
	// install packages at runtime)
	BuildRepositories []string `json:"build_repositories,omitempty" yaml:"build_repositories,omitempty"`
	// A list of apk repositories that are installed into /etc/apk/repositories in the image but not used
	// at build time
	RuntimeOnlyRepositories []string `json:"runtime_repositories,omitempty" yaml:"runtime_repositories,omitempty"`
	// A list of apk repositories to use for pulling packages during both the
	// initial construction of the image, and also at runtime by seeding them
	// into /etc/apk/repositories in the resulting image.
	Repositories []string `json:"repositories,omitempty" yaml:"repositories,omitempty"`
	// A list of public keys used to verify the desired repositories
	Keyring []string `json:"keyring,omitempty" yaml:"keyring,omitempty"`
	// APK signing public keys installed into /etc/apk/keys after package
	// resolution, so runtime `apk add` against runtime_repositories can verify
	// re-signed packages. A runtime trust anchor only — not consulted during
	// build-time package resolution. Each entry is an inline {name, content}
	// public key.
	RuntimeKeyring []RuntimeKeyringEntry `json:"runtime_keyring,omitempty" yaml:"runtime_keyring,omitempty"`
	// A list of packages to include in the image
	Packages []string `json:"packages,omitempty" yaml:"packages,omitempty"`
	// Optional: Base image to build on top of. Warning: Experimental.
	BaseImage *BaseImageDescriptor `json:"baseimage,omitempty" yaml:"baseimage,omitempty" apko:"experimental"`
}

// MarshalYAML implements yaml.Marshaler for ImageContents, redacting URLs in
// the ImageContents struct fields.
func (i ImageContents) MarshalYAML() (any, error) {
	type redactedImageContents ImageContents
	ri := redactedImageContents(i)
	// Clone slice fields before redacting. redactedImageContents(i) is a
	// shallow copy, so the []string headers still share backing arrays with
	// the caller; processRepositoryURLs / Keyring updates would otherwise
	// mutate the live configuration (issue #2496).
	ri.BuildRepositories = slices.Clone(ri.BuildRepositories)
	ri.RuntimeOnlyRepositories = slices.Clone(ri.RuntimeOnlyRepositories)
	ri.Repositories = slices.Clone(ri.Repositories)
	ri.Keyring = slices.Clone(ri.Keyring)

	if err := processRepositoryURLs(ri.BuildRepositories); err != nil {
		return nil, err
	}

	if err := processRepositoryURLs(ri.RuntimeOnlyRepositories); err != nil {
		return nil, err
	}

	if err := processRepositoryURLs(ri.Repositories); err != nil {
		return nil, err
	}

	for idx, key := range ri.Keyring {
		rawURL := key
		parsed, err := url.Parse(rawURL)
		if err != nil {
			return nil, errInvalidKeyURL
		}
		ri.Keyring[idx] = parsed.Redacted()
	}

	return ri, nil
}

type ImageEntrypoint struct {
	// Optional: The type of entrypoint. Only "service-bundle" is supported.
	Type string `json:"type,omitempty"`
	// Required: The command of the entrypoint
	Command string `json:"command,omitempty"`
	// Optional: The shell fragment of the entrypoint command
	ShellFragment string `json:"shell-fragment,omitempty" yaml:"shell-fragment"`

	Services map[string]string `json:"services,omitempty"`
}

type ImageAccounts struct {
	// Required: The user to run the container as. This can be a username or UID.
	RunAs string `json:"run-as,omitempty" yaml:"run-as"`
	// Required: List of users to populate the image with
	Users []User `json:"users,omitempty" yaml:"users"`
	// Required: List of groups to populate the image with
	Groups []Group `json:"groups,omitempty" yaml:"groups"`
}

type ImageConfiguration struct {
	// Required: The apk packages in the container image
	Contents ImageContents `json:"contents,omitempty" yaml:"contents,omitempty"`
	// Required: The entrypoint of the container image
	//
	// This typically is the path to the executable to run. Since many of
	// images do not include a shell, this should be the full path
	// to the executable.
	Entrypoint ImageEntrypoint `json:"entrypoint,omitempty" yaml:"entrypoint,omitempty"`
	// Optional: The command of the container image
	//
	// These are the additional arguments to pass to the entrypoint.
	Cmd string `json:"cmd,omitempty" yaml:"cmd,omitempty"`
	// Optional: The stop signal used to suspend the execution of the containers process
	StopSignal string `json:"stop-signal,omitempty" yaml:"stop-signal,omitempty"`
	// Optional: The working directory of the container
	WorkDir string `json:"work-dir,omitempty" yaml:"work-dir,omitempty"`
	// Optional: Account configuration for the container image
	Accounts ImageAccounts `json:"accounts,omitempty" yaml:"accounts,omitempty"`
	// Optional: List of CPU architectures to build the container image for
	//
	// The list of supported architectures is: 386, amd64, arm64, arm/v6, arm/v7, ppc64le, riscv64, s390x, loong64
	Archs []Architecture `json:"archs,omitempty" yaml:"archs,omitempty"`
	// Optional: Environment variables to set in the container image
	Environment map[string]string `json:"environment,omitempty" yaml:"environment,omitempty"`
	// Optional: List of paths mutations
	Paths []PathMutation `json:"paths,omitempty" yaml:"paths,omitempty"`
	// Optional: The link to version control system for this container's source code
	VCSUrl string `json:"vcs-url,omitempty" yaml:"vcs-url,omitempty"`
	// Optional: Annotations to apply to the images manifests
	Annotations map[string]string `json:"annotations,omitempty" yaml:"annotations,omitempty"`
	// Optional: Path to a local file containing additional image configuration
	//
	// The included configuration is deep merged with the parent configuration
	//
	// Deprecated: This will be removed in a future release.
	Include string `json:"include,omitempty" yaml:"include,omitempty"`

	// Optional: A list of volumes to configure
	//
	// This is _not_ the same as Paths, but refers to the OCI spec "volumes"
	// field used by some container runtimes (docker) to create volumes at
	// runtime. For most use cases, this is not needed, but consider using this
	// when the image requires special volume configuration at runtime for
	// supported container runtimes.
	Volumes []string `json:"volumes,omitempty" yaml:"volumes,omitempty"`

	// Optional: Configuration to control layering of the OCI image.
	Layering *Layering `json:"layering,omitempty" yaml:"layering,omitempty"`

	// Optional: Layer payload format. One of "tar" (default) or "erofs".
	// "erofs" is experimental and tracks the draft erofs/erofs-image-spec.
	Format LayerFormat `json:"format,omitempty" yaml:"format,omitempty"`

	// Optional: Certificates to install in the container image
	Certificates *ImageCertificates `json:"certificates,omitempty" yaml:"certificates,omitempty"`
}

// LayerFormat selects the on-wire layer payload format.
type LayerFormat string

const (
	// LayerFormatTar produces gzip-compressed tar layers (OCI/Docker default).
	LayerFormatTar LayerFormat = "tar"
	// LayerFormatErofs produces uncompressed EROFS filesystem layers per the
	// draft erofs/erofs-image-spec.
	LayerFormatErofs LayerFormat = "erofs"
)

// Resolved returns the format with the empty default coerced to LayerFormatTar.
func (f LayerFormat) Resolved() LayerFormat {
	if f == "" {
		return LayerFormatTar
	}
	return f
}

// Valid reports whether f is a recognized layer format.
func (f LayerFormat) Valid() bool {
	switch f.Resolved() {
	case LayerFormatTar, LayerFormatErofs:
		return true
	}
	return false
}

// Architecture represents a CPU architecture for the container image.
// TODO(kaniini): Maybe this should be its own package at this point?
type Architecture string

func (a Architecture) String() string { return string(a) }

func (a *Architecture) UnmarshalYAML(unmarshal func(any) error) error {
	var buf string
	if err := unmarshal(&buf); err != nil {
		return err
	}

	*a = ParseArchitecture(buf)
	return nil
}

var (
	_386    = Architecture("386")
	amd64   = Architecture("amd64")
	arm64   = Architecture("arm64")
	armv6   = Architecture("arm/v6")
	armv7   = Architecture("arm/v7")
	loong64 = Architecture("loong64")
	ppc64le = Architecture("ppc64le")
	riscv64 = Architecture("riscv64")
	s390x   = Architecture("s390x")
)

// AllArchs contains the standard set of supported architectures, which are
// used by `apko publish` when no architectures are specified.
var AllArchs = []Architecture{
	_386,
	amd64,
	arm64,
	armv6,
	armv7,
	loong64,
	ppc64le,
	riscv64,
	s390x,
}

// ToAPK returns the apk-style equivalent string for the Architecture.
func (a Architecture) ToAPK() string {
	switch a := ParseArchitecture(a.String()); a {
	case _386:
		return "x86"
	case amd64:
		return "x86_64"
	case arm64:
		return "aarch64"
	case armv6:
		return "armhf"
	case armv7:
		return "armv7"
	case loong64:
		return "loongarch64"
	default:
		return string(a)
	}
}

func (a Architecture) ToOCIPlatform() *v1.Platform {
	plat := v1.Platform{OS: "linux"}
	switch a := ParseArchitecture(a.String()); a {
	case armv6:
		plat.Architecture = "arm"
		plat.Variant = "v6"
	case armv7:
		plat.Architecture = "arm"
		plat.Variant = "v7"
	default:
		plat.Architecture = string(a)
	}
	return &plat
}

func (a Architecture) ToQEmu() string {
	switch a := ParseArchitecture(a.String()); a {
	case _386:
		return "i386"
	case amd64:
		return "x86_64"
	case arm64:
		return "aarch64"
	case armv6:
		return "arm"
	case armv7:
		return "arm"
	default:
		return string(a)
	}
}

func (a Architecture) ToTriplet(suffix string) string {
	switch a := ParseArchitecture(a.String()); a {
	case _386:
		return fmt.Sprintf("i486-pc-linux-%s", suffix)
	case amd64:
		return fmt.Sprintf("x86_64-pc-linux-%s", suffix)
	case arm64:
		return fmt.Sprintf("aarch64-unknown-linux-%s", suffix)
	case armv6:
		return fmt.Sprintf("arm-unknown-linux-%seabihf", suffix)
	case armv7:
		return fmt.Sprintf("armv7l-unknown-linux-%seabihf", suffix)
	case ppc64le:
		return fmt.Sprintf("powerpc64le-unknown-linux-%s", suffix)
	case s390x:
		return fmt.Sprintf("s390x-ibm-linux-%s", suffix)
	default:
		return fmt.Sprintf("%s-unknown-linux-%s", a.ToQEmu(), suffix)
	}
}

func (a Architecture) ToRustTriplet(suffix string) string {
	switch a := ParseArchitecture(a.String()); a {
	case _386:
		return fmt.Sprintf("i686-unknown-linux-%s", suffix)
	case amd64:
		return fmt.Sprintf("x86_64-unknown-linux-%s", suffix)
	case arm64:
		return fmt.Sprintf("aarch64-unknown-linux-%s", suffix)
	case armv6:
		return fmt.Sprintf("armv6-unknown-linux-%seabihf", suffix)
	case armv7:
		return fmt.Sprintf("armv7-unknown-linux-%seabihf", suffix)
	case ppc64le:
		return fmt.Sprintf("powerpc64le-unknown-linux-%s", suffix)
	case s390x:
		return fmt.Sprintf("s390x-unknown-linux-%s", suffix)
	default:
		return fmt.Sprintf("%s-unknown-linux-%s", a.ToQEmu(), suffix)
	}
}

func (a Architecture) Compatible(b Architecture) bool {
	switch ParseArchitecture(b.String()) {
	case _386:
		return a == b
	case amd64:
		return a == _386 || a == b
	case arm64:
		return a == armv6 || a == armv7 || a == b
	case armv6:
		return a == b
	case armv7:
		return a == armv6 || a == b
	default:
		return false
	}
}

// ParseArchitecture parses a single architecture in string form, and returns
// the equivalent Architecture value.
//
// Any apk-style arch string (e.g., "x86_64") is converted to the OCI-style
// equivalent ("amd64").
func ParseArchitecture(s string) Architecture {
	switch s {
	case "x86":
		return _386
	case "x86_64", "amd64":
		return amd64
	case "aarch64", "arm64":
		return arm64
	case "armhf":
		return armv6
	case "armv7":
		return armv7
	case "loong64", "loongarch64":
		return loong64
	}
	return Architecture(s)
}

// ParseArchitectures parses architecture values in string form, and returns
// the equivalent slice of Architectures.
//
// apk-style arch strings (e.g., "x86_64") are converted to the OCI-style
// equivalent ("amd64"). Values are deduped, and the resulting slice is sorted
// for reproducibility.
func ParseArchitectures(in []string) []Architecture {
	if len(in) == 1 && in[0] == "all" {
		return AllArchs
	}

	if len(in) == 1 && in[0] == "host" {
		in[0] = runtime.GOARCH
	}

	uniq := map[Architecture]struct{}{}
	for _, s := range in {
		a := ParseArchitecture(s)
		uniq[a] = struct{}{}
	}
	archs := make([]Architecture, 0, len(uniq))
	for k := range uniq {
		archs = append(archs, k)
	}
	slices.Sort(archs)
	return archs
}

type SBOM struct {
	Arch          string
	Path          string
	Format        string
	PredicateType string
	Digest        v1.Hash
}

type Layering struct {
	Strategy string `json:"strategy,omitempty" yaml:"strategy,omitempty"`
	Budget   int    `json:"budget,omitempty" yaml:"budget,omitempty"`
}

type AdditionalCertificateEntry struct {
	// Required: Name of the certificate entry
	Name string `json:"name,omitempty" yaml:"name,omitempty"`
	// Required: PEM-encoded certificate content to install in the image.
	// Must contain exactly one certificate.
	// The certificate will be:
	// 1. Appended to the default certificate bundles (e.g., /etc/ssl/certs/ca-certificates.crt)
	// 2. Installed as an individual file in the ca-certificates.
	Content string `json:"content,omitempty" yaml:"content,omitempty"`
}

type ImageCertificates struct {
	// Additional certificates to install in the image
	Additional []AdditionalCertificateEntry `json:"additional,omitempty" yaml:"additional,omitempty"`
	// Providers is a list of virtual package names that identify packages
	// containing CA certificate files to be assembled into the system CA bundle.
	Providers []string `json:"providers,omitempty" yaml:"providers,omitempty"`
}

// RuntimeKeyringEntry is a single inline APK signing public key, mirroring
// AdditionalCertificateEntry. Keys are content-bearing by design: the key bytes
// live in the configuration itself (no URIs to fetch), so builds stay
// reproducible and the locked configuration carries the full trust anchor.
type RuntimeKeyringEntry struct {
	// Required: the filename the key is written to under /etc/apk/keys. Must
	// match the filename the repository's APKINDEX signature references
	// (.SIGN.RSA256.<name>), or apk will not find the key at runtime.
	Name string `json:"name,omitempty" yaml:"name,omitempty"`
	// Required: the PEM-encoded RSA public key content.
	Content string `json:"content,omitempty" yaml:"content,omitempty"`
}
