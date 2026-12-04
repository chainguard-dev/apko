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

package build

import (
	"context"
	sha2562 "crypto/sha256"
	"encoding/base64"
	"fmt"
	"maps"
	"net/http"
	"time"

	"chainguard.dev/apko/pkg/apk/apk"
	"chainguard.dev/apko/pkg/apk/auth"
	"chainguard.dev/apko/pkg/build/types"
	"chainguard.dev/apko/pkg/options"
	"chainguard.dev/apko/pkg/sbom/generator"

	"github.com/chainguard-dev/clog"
)

// Option is an option for the build context.
type Option func(*Context) error

// WithConfig sets the image configuration for the build context.
// The image configuration is parsed from given config file. Like
// WithImageConfiguration it replaces the configuration rather than merging into
// it.
// TODO(jason): Remove this.
func WithConfig(configFile string, includePaths []string) Option {
	return func(bc *Context) error {
		ctx := context.Background()
		log := clog.FromContext(ctx)
		log.Debugf("loading config file: %s", configFile)

		var ic types.ImageConfiguration
		hasher := sha2562.New()
		if err := ic.Load(ctx, configFile, includePaths, hasher); err != nil { //nolint:staticcheck
			return fmt.Errorf("failed to load image configuration: %w", err)
		}

		bc.ic = ic
		bc.o.ImageConfigFile = configFile
		bc.o.ImageConfigChecksum = "sha256-" + base64.StdEncoding.EncodeToString(hasher.Sum(nil))

		return nil
	}
}

// WithTags sets the tags for the build context.
func WithTags(tags ...string) Option {
	return func(bc *Context) error {
		bc.o.Tags = tags
		return nil
	}
}

// WithTarball sets the output path of the layer tarball.
func WithTarball(path string) Option {
	return func(bc *Context) error {
		bc.o.TarballPath = path
		return nil
	}
}

// WithCompressedLayerFile writes each tar layer gzipped in a single pass, so
// peak scratch space is the compressed size and the returned layer file path
// holds gzip bytes rather than plain tar. Consumers that read tar bytes back
// through Uncompressed() pay a gunzip they did not pay before. It has no
// effect on erofs layers, which are written uncompressed.
func WithCompressedLayerFile(enabled bool) Option {
	return func(bc *Context) error {
		bc.o.CompressedLayerFile = enabled
		return nil
	}
}

// WithFormat sets the layer payload format ("tar" or "erofs"). The value
// overrides any format declared in the image configuration, wherever this
// Option appears in the slice relative to WithImageConfiguration or
// WithConfig. Empty means "leave the configured value alone".
func WithFormat(format string) Option {
	return func(bc *Context) error {
		if format == "" {
			return nil
		}
		f := types.LayerFormat(format)
		if !f.Valid() {
			return fmt.Errorf("invalid --format %q (must be %q or %q)", format, types.LayerFormatTar, types.LayerFormatErofs)
		}
		bc.formatOverride = f
		return nil
	}
}

// WithBuildDate sets the timestamps for the build context.
// The string is parsed according to RFC3339.
// An empty string is a special case and will default to
// the unix epoch.
func WithBuildDate(s string) Option {
	return func(bc *Context) error {
		// default to 0 for reproducibility
		if s == "" {
			bc.o.SourceDateEpoch = time.Unix(0, 0).UTC()
			return nil
		}

		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return err
		}

		bc.o.SourceDateEpoch = t

		return nil
	}
}

// WithSourceDateEpoch is like WithBuildDate but not a string.
func WithSourceDateEpoch(t time.Time) Option {
	return func(bc *Context) error {
		bc.o.SourceDateEpoch = t
		return nil
	}
}

func WithSBOM(path string) Option {
	return func(bc *Context) error {
		bc.o.SBOMPath = path
		return nil
	}
}

// WithSBOMFormats sets the SBOM generators to use.
//
// Deprecated: use WithSBOMGenerators instead.
func WithSBOMFormats(formats []string) Option {
	return func(bc *Context) error {
		bc.o.SBOMGenerators = generator.Generators(formats...)
		return nil
	}
}

// WithSBOMGenerators sets the SBOM generators to use.
func WithSBOMGenerators(generators ...generator.Generator) Option {
	return func(bc *Context) error {
		bc.o.SBOMGenerators = generators
		return nil
	}
}

func WithExtraKeys(keys []string) Option {
	return func(bc *Context) error {
		bc.o.ExtraKeyFiles = keys
		return nil
	}
}

func WithExtraBuildRepos(repos []string) Option {
	return func(bc *Context) error {
		bc.o.ExtraBuildRepos = repos
		return nil
	}
}

func WithExtraRepos(repos []string) Option {
	return func(bc *Context) error {
		bc.o.ExtraRepos = repos
		return nil
	}
}

func WithExtraPackages(packages []string) Option {
	return func(bc *Context) error {
		bc.o.ExtraPackages = packages
		return nil
	}
}

func WithIncludePaths(includePaths []string) Option {
	return func(bc *Context) error {
		bc.o.IncludePaths = includePaths
		return nil
	}
}

// WithImageConfiguration sets the ImageConfiguration object
// to use when building. It replaces the configuration rather than merging into
// it, so any earlier Option that set one of its fields directly is discarded.
// The field-level Options (WithFormat, WithAnnotations) are exempt: they are
// resolved after every Option has been applied.
func WithImageConfiguration(ic types.ImageConfiguration) Option {
	return func(bc *Context) error {
		bc.ic = ic
		return nil
	}
}

// WithArch sets the architecture for the build context.
func WithArch(arch types.Architecture) Option {
	return func(bc *Context) error {
		bc.o.Arch = arch
		return nil
	}
}

// WithVCS enables VCS URL probing for the build context.
func WithVCS(enable bool) Option {
	return func(bc *Context) error {
		bc.o.WithVCS = enable
		return nil
	}
}

// WithAnnotations adds annotations from commandline to those in the config.
// Commandline annotations take precedence, wherever this Option appears in the
// slice relative to WithImageConfiguration or WithConfig.
func WithAnnotations(annotations map[string]string) Option {
	return func(bc *Context) error {
		if bc.annotationOverrides == nil {
			bc.annotationOverrides = make(map[string]string, len(annotations))
		}
		maps.Copy(bc.annotationOverrides, annotations)
		return nil
	}
}

// WithCache enables disk caching in cacheDir. An empty cacheDir uses the
// system cache directory.
func WithCache(cacheDir string, offline bool, shared *apk.Cache) Option {
	return func(bc *Context) error {
		bc.o.CacheDir = cacheDir
		bc.o.DiskCacheEnabled = true
		bc.o.Offline = offline
		bc.o.SharedCache = shared
		return nil
	}
}

// WithStripElfmetaStamps controls removal of user.dev.chainguard.elfmeta
// from every regular file after ld.so.cache generation, before writing
// layers. The default is false. Enabling it also removes stamps carried by
// packages.
func WithStripElfmetaStamps(strip bool) Option {
	return func(bc *Context) error {
		bc.o.StripElfmetaStamps = strip
		return nil
	}
}

// WithOffline controls whether network requests are permitted. Cached and
// local resources remain available in offline mode.
func WithOffline(offline bool) Option {
	return func(bc *Context) error {
		bc.o.Offline = offline
		return nil
	}
}

// WithoutDiskCache keeps downloaded packages and repository indexes out of
// the filesystem cache. In-memory package-resolution caches remain available.
func WithoutDiskCache() Option {
	return func(bc *Context) error {
		bc.o.DiskCacheEnabled = false
		return nil
	}
}

func WithLockFile(lockFile string) Option {
	return func(bc *Context) error {
		bc.o.Lockfile = lockFile
		return nil
	}
}

// WithPreResolvedPackages provides the exact package set to install, in
// order, with the contents each member installs from. The build installs
// precisely these: no index is consulted and no dependency resolution
// happens — including for an empty set, which installs precisely nothing.
// The image configuration's package list still names the requested world
// (written to /etc/apk/world); this option settles how it is satisfied.
func WithPreResolvedPackages(contents []apk.PackageContents) Option {
	return func(bc *Context) error {
		if contents == nil {
			contents = []apk.PackageContents{}
		}
		bc.o.PreResolvedPackages = contents
		return nil
	}
}

func WithTempDir(tmp string) Option {
	return func(bc *Context) error {
		bc.o.TempDirPath = tmp
		return nil
	}
}

func WithAuthenticator(a auth.Authenticator) Option {
	return func(bc *Context) error {
		bc.o.Auth = a
		return nil
	}
}

// WithJWKSAllowedOrigins trusts additional origins for repository key
// discovery. Use an HTTPS origin for mirrors that publish their JWKS on a
// separate host, or the repository's own HTTP origin to let a plain-HTTP
// repository serve its JWKS over plain HTTP.
func WithJWKSAllowedOrigins(origins ...string) Option {
	return func(bc *Context) error {
		bc.o.JWKSAllowedOrigins = append(bc.o.JWKSAllowedOrigins, origins...)
		return nil
	}
}

// WithIgnoreSignatures sets whether to ignore repository signature verification.
// Default is false.
func WithIgnoreSignatures(ignore bool) Option {
	return func(bc *Context) error {
		bc.o.IgnoreSignatures = ignore
		return nil
	}
}

// WithTransport allows explicitly setting the inner HTTP transport.
func WithTransport(t http.RoundTripper) Option {
	return func(bc *Context) error {
		bc.o.Transport = t
		return nil
	}
}

// WithPackageGetter sets a custom PackageGetter for fetching, expanding, and caching packages.
// If not provided, a DefaultPackageGetter will be created automatically.
func WithPackageGetter(pg apk.PackageGetter) Option {
	return func(bc *Context) error {
		bc.o.PackageGetter = pg
		return nil
	}
}

// WithSizeLimits sets the size limits for various operations.
func WithSizeLimits(limits options.SizeLimits) Option {
	return func(bc *Context) error {
		bc.o.SizeLimits = limits
		return nil
	}
}

// WithCompression sets the compression algorithm for tar layers ("gzip" or
// "zstd"). It has no effect on erofs layers, which are written uncompressed.
func WithCompression(compression string) Option {
	return func(bc *Context) error {
		comp := options.Compression(compression)
		if !comp.IsValid() {
			return fmt.Errorf("invalid compression algorithm %q (supported: %s, %s)", compression, options.Gzip, options.Zstd)
		}
		bc.o.Compression = comp
		return nil
	}
}
