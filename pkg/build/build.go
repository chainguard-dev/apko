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
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	v1types "github.com/google/go-containerregistry/pkg/v1/types"
	"go.opentelemetry.io/otel"
	"gopkg.in/yaml.v3"

	"github.com/chainguard-dev/clog"

	"chainguard.dev/apko/pkg/apk/apk"
	apkfs "chainguard.dev/apko/pkg/apk/fs"
	"chainguard.dev/apko/pkg/baseimg"
	"chainguard.dev/apko/pkg/build/types"
	apkometrics "chainguard.dev/apko/pkg/metrics"
	"chainguard.dev/apko/pkg/options"
	"chainguard.dev/apko/pkg/paths"
	"chainguard.dev/apko/pkg/s6"
)

// compressionCache stores descriptor information for already-compressed layers,
// keyed by diffID. This avoids recompressing identical layers.
var compressionCache sync.Map // map[string]*v1.Descriptor

// Context contains all of the information necessary to build an
// OCI image. Includes the configuration for the build,
// the path to the config file, the executor for root jails and
// architecture emulation, the s6 supervisor to add to the image,
// build options, and the `buildImplementation`, which handles the actual build.
type Context struct {
	// ImageConfiguration instructions to use for the build, normally from an apko.yaml file, but can be set directly.
	ic types.ImageConfiguration
	o  options.Options

	// formatOverride and annotationOverrides are what the field-level Options
	// asked for. They are held here rather than written straight to ic, and
	// resolved onto ic by resolveImageConfiguration once every Option has been
	// applied.
	formatOverride      types.LayerFormat
	annotationOverrides map[string]string

	// ownedTarball is the layer file ImageLayoutToLayer created under the
	// temp dir, as opposed to a path the caller set through WithTarball.
	ownedTarball string

	s6      *s6.Context
	fs      apkfs.FullFS
	apk     *apk.APK
	baseimg *baseimg.BaseImage
}

func (bc *Context) Summarize(ctx context.Context) {
	bc.ic.Summarize(ctx)
}

func (bc *Context) BaseImage() v1.Image {
	if bc.baseimg != nil {
		return bc.baseimg.Image()
	}
	return empty.Image
}

func (bc *Context) GetBuildDateEpoch() (time.Time, error) {
	if _, ok := os.LookupEnv("SOURCE_DATE_EPOCH"); ok {
		return bc.o.SourceDateEpoch, nil
	}
	pl, err := bc.apk.GetInstalled()
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to determine installed packages: %w", err)
	}
	bde := bc.o.SourceDateEpoch
	for _, p := range pl {
		if p.BuildTime.After(bde) {
			bde = p.BuildTime
		}
	}
	return bde, nil
}

func (bc *Context) BuildImage(ctx context.Context) error {
	log := clog.FromContext(ctx)

	ctx, span := otel.Tracer("apko").Start(ctx, "BuildImage")
	defer span.End()

	if _, err := bc.buildImage(ctx); err != nil {
		log.Debugf("buildImage failed: %v", err)
		b, err2 := yaml.Marshal(bc.ic)
		if err2 != nil {
			log.Debugf("failed to marshal image configuration: %v", err2)
		} else {
			log.Debugf("image configuration:\n%s", string(b))
		}
		return err
	}
	return nil
}

// BuildLayer given the context set up, including
// build configuration and working directory,
// lays out all of the packages in the working directory,
// sets up the necessary user accounts and groups,
// and sets everything up in the directory. Then
// packages it all up into a standard OCI image layer
// tar.gz file.
func (bc *Context) BuildLayer(ctx context.Context) (string, v1.Layer, error) {
	ctx, span := otel.Tracer("apko").Start(ctx, "BuildLayer")
	defer span.End()

	// Check if a non-empty layering strategy is supplied
	if bc.ic.Layering != nil && (bc.ic.Layering.Strategy != "" || bc.ic.Layering.Budget != 0) {
		return "", nil, fmt.Errorf("cannot use BuildLayer with a layering strategy, use BuildLayers instead")
	}

	// build image filesystem
	if err := bc.BuildImage(ctx); err != nil {
		return "", nil, err
	}
	if err := bc.postBuildSetApk(ctx); err != nil {
		return "", nil, err
	}

	return bc.ImageLayoutToLayer(ctx)
}

// BuildLayers is like BuildLayer but has the potential to return multiple layers.
func (bc *Context) BuildLayers(ctx context.Context) ([]v1.Layer, error) {
	ctx, span := otel.Tracer("apko").Start(ctx, "BuildLayers")
	defer span.End()

	// Use the legacy (single-layer) strategy when:
	// 1. Layering is nil (original behavior)
	// 2. Layering is empty (i.e., layering: {})
	if bc.ic.Layering == nil || (bc.ic.Layering.Strategy == "" && bc.ic.Layering.Budget == 0) {
		_, layer, err := bc.BuildLayer(ctx)
		if err != nil {
			return nil, err
		}

		return []v1.Layer{layer}, nil
	}

	return bc.buildLayers(ctx)
}

// ImageLayoutToLayer given an already built-out
// image in an fs from BuildImage(), create
// an OCI image layer tgz.
func (bc *Context) ImageLayoutToLayer(ctx context.Context) (string, v1.Layer, error) {
	ctx, span := otel.Tracer("apko").Start(ctx, "ImageLayoutToLayer")
	defer span.End()

	if err := bc.checkPaths(ctx); err != nil {
		return "", nil, err
	}

	var (
		outfile *os.File
		err     error
	)

	// A path set through WithTarball belongs to the caller; only a file apko
	// named itself is removed on failure. A Context reused after a successful
	// call still has apko's own file in TarballPath, so ownership is tracked
	// in ownedTarball rather than inferred from TarballPath alone.
	owned := bc.o.TarballPath == "" || bc.o.TarballPath == bc.ownedTarball
	if !owned {
		outfile, err = os.Create(bc.o.TarballPath)
	} else {
		outfile, err = os.Create(filepath.Join(bc.o.TempDir(), bc.o.LayerFileName(bc.ic.Format)))
	}
	if err != nil {
		return "", nil, fmt.Errorf("creating tarball file: %w", err)
	}
	bc.o.TarballPath = outfile.Name()
	if owned {
		bc.ownedTarball = outfile.Name()
	}

	// A caller that gets an error gets no layer, so the partial file is
	// removed rather than left in a temp dir that library callers may never
	// clean up.
	done := false
	defer func() {
		if done || !owned {
			return
		}
		_ = os.Remove(outfile.Name())
		bc.o.TarballPath = ""
		bc.ownedTarball = ""
	}()

	if bc.ic.Format.Resolved() == types.LayerFormatErofs {
		// The EROFS path does not defer Close: it hashes the finished file, so
		// the close has to happen first and its error has to be reported
		// rather than swallowed by a defer. No Sync is needed either —
		// *os.File does no userspace buffering, so once Close returns, a fresh
		// Open sees every byte.
		outName := outfile.Name()
		if err := writeErofs(ctx, outfile, bc.fs, bc.o.TempDir(), bc.o.SourceDateEpoch); err != nil {
			_ = outfile.Close()
			return "", nil, fmt.Errorf("generating erofs image: %w", err)
		}
		if err := outfile.Close(); err != nil {
			return "", nil, fmt.Errorf("closing erofs image: %w", err)
		}
		l, err := buildErofsLayerFromFile(outName, nil)
		if err != nil {
			return "", nil, fmt.Errorf("finalizing erofs layer: %w", err)
		}
		done = true
		return outName, l, nil
	}

	// A single layer writer has the machine to itself, so it gets the full
	// worker fan-out.
	lw, err := newLayerWriter(outfile, bc.o.CompressedLayerFile, pgzipThreads)
	if err != nil {
		_ = outfile.Close()
		return "", nil, fmt.Errorf("creating layer writer: %w", err)
	}

	if err := writeTar(ctx, lw.w, bc.fs); err != nil {
		// finalize tears the writer chain down; the layer it reports is not
		// usable once the tar is incomplete.
		_, _ = lw.finalize()
		_ = outfile.Close()
		return "", nil, fmt.Errorf("generating tarball: %w", err)
	}

	l, err := lw.finalize()
	if err != nil {
		_ = outfile.Close()
		return "", nil, fmt.Errorf("finalizing layer: %w", err)
	}

	// The descriptor is already committed, so nothing re-reads the file
	// afterwards to notice a write that only failed at close.
	if err := outfile.Close(); err != nil {
		return "", nil, fmt.Errorf("closing %s: %w", outfile.Name(), err)
	}

	done = true
	return outfile.Name(), l, nil
}

func (bc *Context) checkPaths(ctx context.Context) error {
	log := clog.FromContext(ctx)

	for _, p := range []string{
		"/etc/passwd",
		"/etc/group",
		"/etc/os-release",
	} {
		if _, err := bc.fs.Stat(p); errors.Is(err, os.ErrNotExist) {
			log.Warnf("%s is missing", p)
		} else if err != nil {
			return fmt.Errorf("checking %s file: %w", p, err)
		}
	}
	return nil
}

// resolveImageConfiguration applies the overrides recorded by the field-level
// Options onto ic. It runs after every Option has been applied, so that an
// Option which replaces ic wholesale -- WithImageConfiguration, WithConfig --
// cannot discard them by appearing later in the slice.
func (bc *Context) resolveImageConfiguration() {
	if bc.formatOverride != "" {
		bc.ic.Format = bc.formatOverride
	}
	if len(bc.annotationOverrides) > 0 {
		// Merge onto the configured annotations, overrides winning per key. A
		// new map rather than a write in place: bc.ic.Annotations may still be
		// the map the caller passed to WithImageConfiguration.
		merged := make(map[string]string, len(bc.ic.Annotations)+len(bc.annotationOverrides))
		maps.Copy(merged, bc.ic.Annotations)
		maps.Copy(merged, bc.annotationOverrides)
		bc.ic.Annotations = merged
	}
}

// NewOptions evaluates the build.Options in the same way as New().
func NewOptions(opts ...Option) (*options.Options, *types.ImageConfiguration, error) {
	bc := Context{
		o: options.Default,
	}

	for _, opt := range opts {
		if err := opt(&bc); err != nil {
			return nil, nil, err
		}
	}
	bc.resolveImageConfiguration()

	return &bc.o, &bc.ic, nil
}

// New creates a build context.
// The SOURCE_DATE_EPOCH env variable is supported and will
// overwrite the provided timestamp if present.
func New(ctx context.Context, fs apkfs.FullFS, opts ...Option) (*Context, error) {
	log := clog.FromContext(ctx)

	ctx, span := otel.Tracer("apko").Start(ctx, "New")
	defer span.End()

	bc := Context{
		o:  options.Default,
		fs: fs,
	}

	for _, opt := range opts {
		if err := opt(&bc); err != nil {
			return nil, err
		}
	}
	bc.resolveImageConfiguration()

	// SOURCE_DATE_EPOCH will always overwrite the build flag
	if v, ok := os.LookupEnv("SOURCE_DATE_EPOCH"); ok && len(strings.TrimSpace(v)) != 0 {
		// The value MUST be an ASCII representation of an integer
		// with no fractional component, identical to the output
		// format of date +%s.
		sec, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			// If the value is malformed, the build process
			// SHOULD exit with a non-zero error code.
			return nil, fmt.Errorf("failed to parse SOURCE_DATE_EPOCH: %w", err)
		}

		bc.o.SourceDateEpoch = time.Unix(sec, 0).UTC()
	}

	// if arch is missing default to the running program's arch
	zeroArch := types.Architecture("")
	if bc.o.Arch == zeroArch {
		bc.o.Arch = types.ParseArchitecture(runtime.GOARCH)
	}

	apkOpts := []apk.Option{
		apk.WithFS(bc.fs),
		apk.WithArch(bc.o.Arch.ToAPK()),
		apk.WithIgnoreMknodErrors(true),
		apk.WithIgnoreIndexSignatures(bc.o.IgnoreSignatures),
		apk.WithAuthenticator(bc.o.Auth),
		apk.WithJWKSAllowedOrigins(bc.o.JWKSAllowedOrigins...),
		apk.WithTransport(bc.o.Transport),
		apk.WithPackageGetter(bc.o.PackageGetter),
		apk.WithSizeLimits(&apk.SizeLimits{
			APKIndexDecompressedMaxSize: bc.o.SizeLimits.APKIndexDecompressedMaxSize,
			APKControlMaxSize:           bc.o.SizeLimits.APKControlMaxSize,
			APKDataMaxSize:              bc.o.SizeLimits.APKDataMaxSize,
			HTTPResponseMaxSize:         bc.o.SizeLimits.HTTPResponseMaxSize,
		}),
	}
	// WithCache resolves an empty directory through os.UserCacheDir. Check it
	// here so builds can run in environments without a system cache directory.
	if bc.o.DiskCacheEnabled {
		if bc.o.CacheDir != "" {
			apkOpts = append(apkOpts, apk.WithCache(bc.o.CacheDir, bc.o.Offline, bc.o.SharedCache))
		} else if _, err := os.UserCacheDir(); err == nil {
			apkOpts = append(apkOpts, apk.WithCache(bc.o.CacheDir, bc.o.Offline, bc.o.SharedCache))
		} else {
			log.Warnf("cache disabled because cache dir was not set, and cannot determine system default: %v", err)
		}
	}
	apkOpts = append(apkOpts, apk.WithOffline(bc.o.Offline))

	if bc.ic.Contents.BaseImage != nil {
		imgPath, err := paths.ResolvePath(bc.ic.Contents.BaseImage.Image, bc.o.IncludePaths)
		if err != nil {
			return nil, fmt.Errorf("baseImage path %s: %w", bc.ic.Contents.BaseImage.Image, err)
		}
		apkindexPath, err := paths.ResolvePath(bc.ic.Contents.BaseImage.APKIndex, bc.o.IncludePaths)
		if err != nil {
			return nil, fmt.Errorf("baseImage apk path %s: %w", bc.ic.Contents.BaseImage.Image, err)
		}
		baseImg, err := baseimg.New(imgPath, apkindexPath, bc.Arch(), bc.o.TempDir())
		if err != nil {
			return nil, err
		}
		bc.baseimg = baseImg
		// Apko checks signatures of all indexes by default. For the base image apk index we don't
		// have the signature. On the other hand we still want to check signatures of the remaining
		// indexes. This way we disable signature checks only for the base image apk index.
		apkOpts = append(apkOpts, apk.WithNoSignatureIndexes(bc.baseimg.APKIndexPath()))
	}

	apkImpl, err := apk.New(ctx, apkOpts...)
	if err != nil {
		return nil, err
	}

	bc.apk = apkImpl

	log.Debugf("doing pre-flight checks")
	if err := bc.ic.Validate(); err != nil {
		return nil, fmt.Errorf("failed to validate configuration: %w", err)
	}

	if err := bc.initializeApk(ctx); err != nil {
		return nil, fmt.Errorf("initializing apk: %w", err)
	}

	bc.s6 = s6.New(bc.fs)

	return &bc, nil
}

type notAFile struct {
	rc *os.File
}

func (f *notAFile) Read(p []byte) (int, error) {
	return f.rc.Read(p)
}

func (f *notAFile) Close() error {
	return f.rc.Close()
}

// layer implements v1.Layer from go-containerregistry to avoid re-computing
// digests and diffids.
//
// A layer is written in one of two modes. Two-pass layers have uncompressed
// set and are gzipped on demand by compress(). Single-pass layers were gzipped
// as they were written, so only compressed is set and desc is already
// complete; see singlePass.
type layer struct {
	mu           sync.Mutex
	uncompressed string
	compressed   string
	diffid       *v1.Hash
	desc         *v1.Descriptor
	cacheCounted bool // first compression-cache lookup already recorded
}

// singlePass reports whether this layer was gzipped as it was written, in
// which case there is no plain tar on disk and nothing left to compute.
func (l *layer) singlePass() bool {
	return l.uncompressed == ""
}

// recordCacheAccess reports this layer's first compression-cache outcome.
// Only the first lookup counts: once a layer has been compressed, compress()
// short-circuits, so a later lookup saves nothing whether it hits or not.
func (l *layer) recordCacheAccess(result apkometrics.CacheResult) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cacheCounted {
		return
	}
	l.cacheCounted = true
	apkometrics.RecordCompressionCacheAccess(result)
}

func (l *layer) compress() (rerr error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.compressed != "" {
		return nil
	}

	in, err := l.Uncompressed()
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(l.uncompressed + ".gz")
	if err != nil {
		return err
	}
	defer func() {
		if err := out.Close(); err != nil && rerr == nil {
			rerr = err
		}
	}()

	buf := pooledBufioWriter(out)
	defer bufioPool.Put(buf)

	digest := sha256.New()
	gzw := pooledGzipWriter(io.MultiWriter(digest, buf))
	defer pgzipPool.Put(gzw)

	if _, err := io.Copy(gzw, in); err != nil {
		return err
	}

	if err := gzw.Close(); err != nil {
		return fmt.Errorf("closing gzip writer: %w", err)
	}

	if err := buf.Flush(); err != nil {
		return fmt.Errorf("flushing %s: %w", out.Name(), err)
	}

	stat, err := out.Stat()
	if err != nil {
		return fmt.Errorf("statting %s: %w", out.Name(), err)
	}

	h := v1.Hash{
		Algorithm: "sha256",
		Hex:       hex.EncodeToString(digest.Sum(make([]byte, 0, digest.Size()))),
	}

	l.desc.Digest = h
	l.desc.Size = stat.Size()

	// Store in cache for future use
	descCopy := *l.desc
	compressionCache.Store(l.diffid.String(), &descCopy)

	l.compressed = l.uncompressed + ".gz"

	return nil
}

func (l *layer) DiffID() (v1.Hash, error) {
	return *l.diffid, nil
}

func (l *layer) Digest() (v1.Hash, error) {
	if l.singlePass() {
		return l.desc.Digest, nil
	}

	// Check if we've already compressed a layer with this diffID
	if cached, ok := compressionCache.Load(l.diffid.String()); ok {
		l.recordCacheAccess(apkometrics.CacheResultHit)
		cachedDesc := cached.(*v1.Descriptor)
		l.desc.Digest = cachedDesc.Digest
		l.desc.Size = cachedDesc.Size
		return l.desc.Digest, nil
	}
	l.recordCacheAccess(apkometrics.CacheResultMiss)

	if err := l.compress(); err != nil {
		return v1.Hash{}, err
	}
	return l.desc.Digest, nil
}

func (l *layer) Compressed() (io.ReadCloser, error) {
	if err := l.compress(); err != nil {
		return nil, err
	}
	f, err := os.Open(l.compressed)
	if err != nil {
		return nil, err
	}

	// There is a bug in how go uses sendfile on macos, so we need to make this not a file.
	// See https://github.com/golang/go/issues/70000
	return &notAFile{f}, nil
}

func (l *layer) Uncompressed() (io.ReadCloser, error) {
	if !l.singlePass() {
		return os.Open(l.uncompressed)
	}

	// Only the gzip file exists, so give the caller tar bytes back out of it.
	f, err := os.Open(l.compressed)
	if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &gunzipReadCloser{zr: zr, f: f}, nil
}

// gunzipReadCloser decompresses a compressed-backed layer on demand. Close
// has to release both the gzip reader and the underlying file, because
// gzip.Reader.Close does not close its source.
type gunzipReadCloser struct {
	zr *gzip.Reader
	f  *os.File
}

func (g *gunzipReadCloser) Read(p []byte) (int, error) { return g.zr.Read(p) }

func (g *gunzipReadCloser) Close() error {
	zerr := g.zr.Close()
	if ferr := g.f.Close(); zerr == nil {
		return ferr
	}
	return zerr
}

func (l *layer) Size() (int64, error) {
	if l.singlePass() {
		return l.desc.Size, nil
	}

	// Check if we've already compressed a layer with this diffID
	if cached, ok := compressionCache.Load(l.diffid.String()); ok {
		l.recordCacheAccess(apkometrics.CacheResultHit)
		cachedDesc := cached.(*v1.Descriptor)
		l.desc.Digest = cachedDesc.Digest
		l.desc.Size = cachedDesc.Size
		return l.desc.Size, nil
	}
	l.recordCacheAccess(apkometrics.CacheResultMiss)

	if err := l.compress(); err != nil {
		return 0, err
	}
	return l.desc.Size, nil
}

func (l *layer) MediaType() (v1types.MediaType, error) {
	return l.desc.MediaType, nil
}

// Here be dragons:
// There was previously a pattern of accessing build.New().Options for convenience.
// This unfortunately led to a lot of mutation of build.Context.Options for convenience.
// This led to impossible (for the humble author of this comment) to follow logic.
// Ideally, these methods just go away over time, but for now this makes the diff simple
// (and lets us track exactly what kind of Law of Demeter violations we rely on).

func (bc *Context) ImageConfiguration() types.ImageConfiguration {
	return bc.ic
}

func (bc *Context) TarballPath() string {
	return bc.o.TarballPath
}

func (bc *Context) Arch() types.Architecture {
	return bc.o.Arch
}

func (bc *Context) WantSBOM() bool {
	return len(bc.o.SBOMGenerators) != 0
}

func (bc *Context) APK() *apk.APK {
	return bc.apk
}
