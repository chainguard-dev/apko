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
	"archive/tar"
	"bufio"
	stdgzip "compress/gzip"
	"context"
	"crypto/sha1" //nolint:gosec // apk package checksums are SHA-1
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/chainguard-dev/clog"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	v1types "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/klauspost/compress/zstd"
	gzip "github.com/klauspost/pgzip"

	ldsocache "chainguard.dev/apko/internal/ldso-cache"
	"chainguard.dev/apko/pkg/apk/apk"
	apkfs "chainguard.dev/apko/pkg/apk/fs"
	"chainguard.dev/apko/pkg/elfmeta"
	"chainguard.dev/apko/pkg/lock"
	"chainguard.dev/apko/pkg/options"
)

// pgzip's default is GOMAXPROCS(0)
//
// This is fine for single builds, but we will starve CPU for larger builds.
// 8 is our max because modern laptops tend to have ~8 performance cores, and
// large CI machines tend to have ~64 cores.
//
// This gives us near 100% utility on workstations, allows us to do ~8
// concurrent builds on giant machines, and uses only 1 core on tiny machines.
var pgzipThreads = min(runtime.GOMAXPROCS(0), 8)

var pgzipPool = sync.Pool{
	New: func() any {
		zw := gzip.NewWriter(nil)
		if err := zw.SetConcurrency(1<<20, pgzipThreads); err != nil {
			// This should never happen.
			panic(fmt.Errorf("tried to set pgzip concurrency to %d: %w", pgzipThreads, err))
		}
		return zw
	},
}

func pooledGzipWriter(w io.Writer) *gzip.Writer {
	zw := pgzipPool.Get().(*gzip.Writer)
	zw.Reset(w)
	// Reset reverts the writer to pgzip's default concurrency of
	// GOMAXPROCS(0) blocks, so the cap has to be reapplied on every reuse.
	if err := zw.SetConcurrency(1<<20, pgzipThreads); err != nil {
		// This should never happen.
		panic(fmt.Errorf("tried to set pgzip concurrency to %d: %w", pgzipThreads, err))
	}
	return zw
}

var bufioPool = sync.Pool{
	New: func() any {
		return bufio.NewWriterSize(nil, 1<<22)
	},
}

func pooledBufioWriter(w io.Writer) *bufio.Writer {
	bw := bufioPool.Get().(*bufio.Writer)
	bw.Reset(w)
	return bw
}

// layerWriter allows lazily writing files to a tarball instead
// of doing everything in one pass, this is necessary for multi-layer
// images where we are writing to multiple layers at the same time.
type layerWriter struct {
	w *tar.Writer
	// finalize closes the writer chain and returns the layer it produced.
	// It always completes the teardown, even when it reports an error, so a
	// caller abandoning a writer mid-build calls it and discards the result
	// rather than needing a separate abort. Calling it twice is safe and
	// reports an error the second time.
	finalize func() (v1.Layer, error)
}

// countingWriter counts bytes on their way to w, so the compressed layer size
// is known without a Stat. pgzip writes block bodies from its own goroutine,
// so n is only readable once the gzip writer has been closed.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// newLayerWriter wraps a file with a tar writer that computes everything we
// need to know to implement a v1.Layer, which it will produce when finalize()
// is called.
//
// When compressed is set, the tar is compressed with compression in the same
// pass with workers compressor workers and the compressed digest and size are
// captured as the bytes stream, so the plain tar never exists on disk.
// Otherwise the plain tar is written and compression is deferred to
// layer.compress(). workers is ignored unless compressed is set.
func newLayerWriter(out *os.File, compressed bool, compression options.Compression, workers int) (*layerWriter, error) {
	ls, err := newLayerStream(out, compressed, compression, workers)
	if err != nil {
		return nil, err
	}

	return &layerWriter{
		w: ls.tw,
		finalize: func() (v1.Layer, error) {
			d, err := ls.finish()
			if err != nil {
				if errors.Is(err, errStreamFinished) {
					return nil, fmt.Errorf("layer writer for %s already finalized", out.Name())
				}
				return nil, fmt.Errorf("%s: %w", out.Name(), err)
			}

			l := &layer{
				compression: compression,
				desc: &v1.Descriptor{
					MediaType: layerMediaType(compression),
				},
				diffid: &d.DiffID,
			}
			if compressed {
				l.compressed = out.Name()
				l.desc.Digest = d.Digest
				l.desc.Size = d.Size
			} else {
				l.uncompressed = out.Name()
			}

			return l, nil
		},
	}, nil
}

// layerMediaType returns the OCI layer media type for a tar compressed with c.
func layerMediaType(c options.Compression) v1types.MediaType {
	if c == options.Zstd {
		return v1types.OCILayerZStd
	}
	return v1types.OCILayer
}

// newCompressor wraps w in a compressing writer for c using workers
// compressor workers. Both pgzip and zstd produce the same output for any
// worker count.
func newCompressor(w io.Writer, c options.Compression, workers int) (io.WriteCloser, error) {
	if c == options.Zstd {
		// Without WithConcurrentBlocks, a zstd stream only overlaps compressing
		// one block with filling the next, so concurrency above 2 adds nothing.
		zw, err := zstd.NewWriter(w, zstd.WithEncoderConcurrency(min(workers, 2)))
		if err != nil {
			return nil, fmt.Errorf("creating zstd writer: %w", err)
		}
		return zw, nil
	}
	gzw := gzip.NewWriter(w)
	if err := gzw.SetConcurrency(1<<20, workers); err != nil {
		return nil, fmt.Errorf("setting pgzip concurrency to %d: %w", workers, err)
	}
	return gzw, nil
}

// newDecompressor returns a reader of the plain bytes in r, which was
// compressed with c. Closing it does not close r.
func newDecompressor(r io.Reader, c options.Compression) (io.ReadCloser, error) {
	if c == options.Zstd {
		zr, err := zstd.NewReader(r)
		if err != nil {
			return nil, err
		}
		return zr.IOReadCloser(), nil
	}
	return stdgzip.NewReader(r)
}

// LayerDigests identify a written layer: the digest of its tar (its diff
// ID) and, when the layer is compressed, the digest and size of the
// compressed tar.
type LayerDigests struct {
	// DiffID is the digest of the uncompressed tar.
	DiffID v1.Hash
	// Digest and Size describe the compressed tar, with Size measured in bytes.
	// Both have their zero values when compression is disabled.
	Digest v1.Hash
	Size   int64
}

var errStreamFinished = errors.New("layer stream already finished")

// layerStream computes a layer's digests and compressed size as it writes,
// without reading the output back.
type layerStream struct {
	tw     *tar.Writer
	finish func() (LayerDigests, error)
}

// newLayerStream starts a layer's tar on out, compressed with compression
// using workers compressor workers when compressed is set (the output is the
// same for any worker count) and buffered otherwise. finish flushes and
// closes the writers, even after an error, and returns the digests; a second
// call returns errStreamFinished.
func newLayerStream(out io.Writer, compressed bool, compression options.Compression, workers int) (*layerStream, error) {
	diffid := sha256.New()

	// The modes differ only in what sits between the tar writer and out.
	var (
		dst io.Writer
		buf *bufio.Writer
		zw  io.WriteCloser
		// Track the compressed digest and byte count while writing because
		// out may not support reading.
		digest hash.Hash
		cw     *countingWriter
	)
	if compressed {
		digest = sha256.New()
		cw = &countingWriter{w: io.MultiWriter(digest, out)}
		var err error
		zw, err = newCompressor(cw, compression, workers)
		if err != nil {
			return nil, err
		}
		dst = zw
	} else {
		buf = pooledBufioWriter(out)
		dst = buf
	}

	w := tar.NewWriter(io.MultiWriter(diffid, dst))

	done := false
	return &layerStream{
		tw: w,
		finish: func() (LayerDigests, error) {
			if done {
				return LayerDigests{}, errStreamFinished
			}
			done = true

			// Every close runs even after an earlier one fails: a live
			// compressor is a running pipeline, so skipping its Close would leak
			// the goroutines it is waiting on.
			var rerr error
			fail := func(err error) {
				if rerr == nil {
					rerr = err
				}
			}
			if err := w.Close(); err != nil {
				fail(fmt.Errorf("closing tar writer: %w", err))
			}
			if zw != nil {
				if err := zw.Close(); err != nil {
					fail(fmt.Errorf("closing compressor: %w", err))
				}
			}
			if buf != nil {
				if err := buf.Flush(); err != nil {
					fail(fmt.Errorf("flushing layer: %w", err))
				}
				bufioPool.Put(buf)
			}
			if rerr != nil {
				return LayerDigests{}, rerr
			}

			d := LayerDigests{
				DiffID: v1.Hash{
					Algorithm: "sha256",
					Hex:       hex.EncodeToString(diffid.Sum(make([]byte, 0, diffid.Size()))),
				},
			}
			if compressed {
				d.Digest = v1.Hash{
					Algorithm: "sha256",
					Hex:       hex.EncodeToString(digest.Sum(make([]byte, 0, digest.Size()))),
				}
				d.Size = cw.n
			}
			return d, nil
		},
	}, nil
}

func (bc *Context) buildImage(ctx context.Context) ([]apk.InstalledDiff, error) {
	log := clog.FromContext(ctx)

	// When using base image for the build, apko adds new layer on top of the base. This means
	// it will override files from lower layers. We add all installed packages from base to current
	// installed file so that the final installed file contains all image's packages.
	if bc.baseimg != nil {
		basePkgs := bc.baseimg.InstalledPackages()
		// Index for loop to make golang-ci happy.
		// See https://stackoverflow.com/questions/62446118/implicit-memory-aliasing-in-for-loop
		for index := range basePkgs {
			_, err := bc.apk.AddInstalledPackage(&basePkgs[index].Package, basePkgs[index].Files)
			if err != nil {
				return nil, err
			}
		}
	}

	var (
		pkgs []apk.InstalledDiff
		err  error
	)
	switch {
	case bc.o.PreResolvedPackages != nil:
		pkgs, err = bc.apk.InstallPackageContents(ctx, &bc.o.SourceDateEpoch, bc.o.PreResolvedPackages)
		if err != nil {
			return nil, fmt.Errorf("failed installation from pre-resolved packages: %w", err)
		}
	case bc.o.Lockfile != "":
		log.Debugf("Using lockfile: %s", bc.o.Lockfile)
		lock, err := lock.FromFile(bc.o.Lockfile)
		if err != nil {
			return nil, fmt.Errorf("failed to load lock-file: %w", err)
		}
		err = bc.VerifyLockfileConsistency(ctx, lock.Config)
		if err != nil {
			return nil, err
		}
		allPkgs, err := installablePackagesForArch(lock, bc.Arch())
		if err != nil {
			return nil, fmt.Errorf("failed getting packages for install from lockfile %s: %w", bc.o.Lockfile, err)
		}
		pkgs, err = bc.apk.InstallPackages(ctx, &bc.o.SourceDateEpoch, allPkgs)
		if err != nil {
			return nil, fmt.Errorf("failed installation from lockfile %s: %w", bc.o.Lockfile, err)
		}
	default:
		pkgs, err = bc.apk.FixateWorld(ctx, &bc.o.SourceDateEpoch)
		if err != nil {
			return nil, fmt.Errorf("installing apk packages: %w", err)
		}
	}

	if err := bc.blockExcluded(ctx); err != nil {
		return nil, fmt.Errorf("blocking excluded packages: %w", err)
	}

	// For now adding additional accounts is banned when using base image. On the other hand, we don't want to
	// wipe out the users set in base.
	// If one wants to add a support for adding additional users they would need to look into this piece of code.
	if bc.ic.Contents.BaseImage == nil {
		if err := mutateAccounts(bc.fs, &bc.ic); err != nil {
			return nil, fmt.Errorf("failed to mutate accounts: %w", err)
		}
	}

	if err := bc.WriteEtcApkoConfig(ctx); err != nil {
		return nil, fmt.Errorf("failed to install apko config: %w", err)
	}

	if err := mutatePaths(bc.fs, &bc.o, &bc.ic); err != nil {
		return nil, fmt.Errorf("failed to mutate paths: %w", err)
	}

	if err := bc.installCertificates(ctx); err != nil {
		return nil, fmt.Errorf("failed to install certificates: %w", err)
	}

	// Record checksums of the (possibly updated) CA bundles so downstream
	// tooling (e.g. OpenSCAP) can verify they were not modified post-build.
	if err := bc.writeCABundleChecksums(ctx); err != nil {
		return nil, fmt.Errorf("failed to write CA bundle checksums: %w", err)
	}

	if err := bc.installRuntimeKeyring(ctx); err != nil {
		return nil, fmt.Errorf("failed to install runtime keyring: %w", err)
	}

	if err := bc.s6.WriteSupervisionTree(ctx, bc.ic.Entrypoint.Services); err != nil {
		return nil, fmt.Errorf("failed to write supervision tree: %w", err)
	}

	// add busybox symlinks
	installed, err := bc.apk.GetInstalled()
	if err != nil {
		return nil, fmt.Errorf("getting installed packages: %w", err)
	}

	if err := installBusyboxLinks(bc.fs, installed); err != nil {
		return nil, err
	}

	// add necessary character devices
	if err := installCharDevices(bc.fs); err != nil {
		return nil, err
	}

	if err := updateCache(ctx, bc.fs); err != nil {
		return nil, err
	}

	if bc.o.StripElfmetaStamps {
		if err := stripELFStamps(bc.fs); err != nil {
			return nil, fmt.Errorf("stripping ELF stamps: %w", err)
		}
	}

	log.Debug("finished building filesystem")

	return pkgs, nil
}

func (bc *Context) VerifyLockfileConsistency(ctx context.Context, lockConfig *lock.Config) error {
	log := clog.FromContext(ctx)
	if lockConfig == nil {
		log.Warnf("The lock file does not contain checksum of the config. Please regenerate.")
	} else if bc.o.ImageConfigChecksum != "" && bc.o.ImageConfigChecksum != lockConfig.DeepChecksum {
		return fmt.Errorf("checksum in the lock file '%v' does not matches the original config: '%v' "+
			"(maybe regenerate the lock file)",
			bc.o.Lockfile, bc.o.ImageConfigFile)
	}
	return nil
}

// stripELFStamps removes user.dev.chainguard.elfmeta from every regular
// file in the build filesystem.
func stripELFStamps(fsys apkfs.FullFS) error {
	return fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		return fsys.RemoveXattr(p, elfmeta.Xattr)
	})
}

func updateCache(ctx context.Context, fsys apkfs.FullFS) error {
	if _, err := fsys.Stat("etc/ld.so.conf"); err != nil {
		clog.FromContext(ctx).Debugf("/etc/ld.so.conf not found, skipping /etc/ld.so.cache update: %v", err)
		return nil
	}

	dirs, err := ldsocache.ParseLDSOConf(fsys, "etc/ld.so.conf")
	if err != nil {
		return fmt.Errorf("parsing /etc/ld.so.conf: %w", err)
	}
	cacheFile, err := ldsocache.BuildCacheFileForDirs(fsys, ldsoLibDirs(fsys, dirs))
	if err != nil {
		return fmt.Errorf("generating ldsocache: %w", err)
	}
	lsc, err := fsys.Create("etc/ld.so.cache")
	if err != nil {
		return fmt.Errorf("creating /etc/ld.so.cache: %w", err)
	}
	if err := cacheFile.Write(lsc); err != nil {
		return fmt.Errorf("writing /etc/ld.so.cache: %w", err)
	}
	if err := fsys.Chmod("etc/ld.so.cache", 0644); err != nil {
		return fmt.Errorf("chmod /etc/ld.so.cache: %w", err)
	}

	return nil
}

// ldsoLibDirs returns the directories to scan for /etc/ld.so.cache in the same
// order as glibc's ldconfig: the ld.so.conf directories first, followed by the
// built-in system directories /lib and /usr/lib. Duplicates are dropped, keeping
// the first occurrence. On a usrmerged system /lib is a symlink to /usr/lib, so
// it is skipped entirely to avoid listing every library twice.
func ldsoLibDirs(fsys apkfs.FullFS, confDirs []string) []string {
	_, err := fsys.Readlink("lib")
	libIsSymlink := err == nil

	libdirs := make([]string, 0, len(confDirs)+2)
	for _, dir := range append(slices.Clone(confDirs), "/lib", "/usr/lib") {
		dir = filepath.Clean(dir)
		if dir == "/lib" && libIsSymlink {
			continue
		}
		if slices.Contains(libdirs, dir) {
			continue
		}
		libdirs = append(libdirs, dir)
	}
	return libdirs
}

func (bc *Context) WriteEtcApkoConfig(_ context.Context) error {
	// Encode the image configuration and write it to /etc/apko.json
	f, err := bc.fs.Create("/etc/apko.json")
	if err != nil {
		return fmt.Errorf("creating /etc/apko.json: %w", err)
	}
	if err := json.NewEncoder(f).Encode(bc.ic); err != nil {
		return fmt.Errorf("encoding image config: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("closing /etc/apko.json: %w", err)
	}
	if err := bc.fs.Chmod("/etc/apko.json", 0444); err != nil {
		return fmt.Errorf("chmod /etc/apko.json: %w", err)
	}
	return nil
}

// WriteIndex saves the index file from the given image configuration.
func WriteIndex(ctx context.Context, o *options.Options, idx v1.ImageIndex) (string, error) {
	log := clog.FromContext(ctx)
	outfile := filepath.Join(o.TempDir(), "index.json")

	b, err := idx.RawManifest()
	if err != nil {
		return "", fmt.Errorf("getting raw manifest: %w", err)
	}
	if err := os.WriteFile(outfile, b, 0644); err != nil { //nolint:gosec // this file is fine to be readable
		return "", fmt.Errorf("writing index file: %w", err)
	}
	log.Infof("built index file as %s", outfile)

	return outfile, nil
}

func (bc *Context) BuildPackageList(ctx context.Context) (toInstall []*apk.RepositoryPackage, conflicts []string, err error) {
	log := clog.FromContext(ctx)

	if bc.o.Lockfile != "" {
		return nil, nil, fmt.Errorf("assertion: cannot ResolveWorld if LockFile:%s is given", bc.o.Lockfile)
	}

	if toInstall, conflicts, err = bc.apk.ResolveWorld(ctx); err != nil {
		return toInstall, conflicts, fmt.Errorf("resolving apk packages: %w", err)
	}
	log.Infof("finished gathering apk info")

	return toInstall, conflicts, err
}

func (bc *Context) Resolve(ctx context.Context) ([]*apk.APKResolved, error) {
	return bc.apk.ResolveAndCalculateWorld(ctx)
}

func (bc *Context) ResolveWithBase(ctx context.Context) ([]*apk.APKResolved, error) {
	// Firstly, resolve the world with all packages. When using base image, the world file contains
	// all packages from base as well. It's important that ResolveWorld operates on APKINDEX files only
	// and doesn't fetch actual packages.
	allPkgs, _, err := bc.apk.ResolveWorld(ctx)
	if err != nil {
		return nil, err
	}
	var existingPkgs []*apk.InstalledPackage
	if bc.baseimg != nil {
		existingPkgs = bc.baseimg.InstalledPackages()
	}

	var toInstall []*apk.RepositoryPackage
	for _, pkg := range allPkgs {
		inBase := false
		for _, existingPkg := range existingPkgs {
			if pkg.Name == existingPkg.Name {
				inBase = true
			}
		}
		if !inBase {
			toInstall = append(toInstall, pkg)
		}
	}
	// Note: CalculateWorld fetches the packages - they have to be available in the repository.
	resolvedPkgs, err := bc.apk.CalculateWorld(ctx, toInstall)
	if err != nil {
		return nil, err
	}
	return resolvedPkgs, nil
}

func (bc *Context) InstalledPackages() ([]*apk.InstalledPackage, error) {
	return bc.apk.GetInstalled()
}

// excludedPackage is the installed package that conflicts with the !name
// entries of the world.
const excludedPackage = ".apko-excluded"

// blockExcluded records excludedPackage with a !name dependency for each
// !name entry of the world, as glibc depends on !musl. A later apk add of
// name then fails.
func (bc *Context) blockExcluded(ctx context.Context) error {
	world, err := bc.apk.GetWorld()
	if err != nil {
		return err
	}
	var excluded []string
	for _, w := range world {
		if strings.HasPrefix(w, "!") {
			excluded = append(excluded, w)
		}
	}
	if len(excluded) == 0 {
		return nil
	}
	// apk-tools cannot rewrite its database for a package without a
	// checksum, so the package gets one from its dependencies.
	sum := sha1.Sum([]byte(strings.Join(excluded, " "))) //nolint:gosec // apk package checksums are SHA-1
	pkg := &apk.Package{
		Name:         excludedPackage,
		Version:      "0-r0",
		Arch:         "noarch",
		Description:  "conflicts with the excluded packages of the image",
		Dependencies: excluded,
		Checksum:     sum[:],
	}
	if _, err := bc.apk.AddInstalledPackage(pkg, nil); err != nil {
		return err
	}
	// apk keeps a package that no repository has when the world pins its
	// version, as for apk add --virtual.
	return bc.apk.SetWorld(ctx, append(world, excludedPackage+"="+pkg.Version))
}
