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

package build

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"maps"
	"runtime"
	"slices"
	"sync"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"golang.org/x/sync/errgroup"

	"chainguard.dev/apko/pkg/apk/apk"
	apkfs "chainguard.dev/apko/pkg/apk/fs"
	"chainguard.dev/apko/pkg/build/types"
)

// planVersion identifies the plan's encoding format. Bump it when the
// encoding or the meaning of the plan's contents changes. Rendering changes
// alone do not require a new version.
const planVersion = "apko layer plan/1"

// LayerPlan describes one layer of a multi-layer build as an ordered list
// of tar entries. Each non-empty regular file has a content digest. A plan
// holds no file content and does not read the build filesystem. Render
// reads content from a LayerContent. Digest identifies the plan, not the
// rendered bytes.
type LayerPlan struct {
	packages []*apk.Package
	entries  []PlanEntry
}

// PlanEntry contains a tar header for Render and a content digest for a
// non-empty regular file. The digest has the form "<algorithm>:<hex>".
// It comes from the build filesystem or is the SHA-256 of content read
// or generated during planning.
type PlanEntry struct {
	Header tar.Header
	Digest string
}

// Packages returns the packages whose files are in the layer, sorted by name.
// The top layer contains files no package owns and has no packages.
func (p *LayerPlan) Packages() []*apk.Package { return slices.Clone(p.packages) }

// Entries returns copies of the layer's entries in rendering order.
// Changes to the returned entries do not affect the plan.
func (p *LayerPlan) Entries() []PlanEntry {
	out := make([]PlanEntry, len(p.entries))
	for i, e := range p.entries {
		e.Header.PAXRecords = maps.Clone(e.Header.PAXRecords)
		e.Header.Xattrs = maps.Clone(e.Header.Xattrs) //nolint:staticcheck // Clone deprecated Xattrs to prevent changes through returned entries.
		out[i] = e
	}
	return out
}

// Digest returns the SHA-256 of the encoded plan. The encoding contains a
// format version followed by each entry's archive/tar header and content
// digest. It identifies the plan, not the rendered bytes.
//
// Rendered bytes also depend on apko's writer, the Go version and archive/tar,
// and pgzip and its settings. These are fixed within one process. Callers
// that retain rendered layers across processes must also account for these
// dependencies.
func (p *LayerPlan) Digest() (d [sha256.Size]byte, _ error) {
	h := sha256.New()
	field(h, []byte(planVersion))
	var hdrBuf bytes.Buffer
	for i := range p.entries {
		e := &p.entries[i]
		hdrBuf.Reset()
		// WriteHeader writes the header blocks, including PAX records.
		// The file content it expects next is not written.
		if err := tar.NewWriter(&hdrBuf).WriteHeader(&e.Header); err != nil {
			return d, fmt.Errorf("encoding header %s: %w", e.Header.Name, err)
		}
		field(h, hdrBuf.Bytes())
		field(h, []byte(e.Digest))
	}
	h.Sum(d[:0])
	return d, nil
}

// field writes b to h with a length prefix so distinct field sequences
// have distinct encodings.
func field(h hash.Hash, b []byte) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(b)))
	h.Write(n[:])
	h.Write(b)
}

// LayerContent provides content for a build's layer plans. It reads each
// file from its own path in the build filesystem and holds content generated
// during planning. The filesystem must remain available and unchanged
// from planning until rendering completes.
type LayerContent struct {
	fsys   apkfs.FullFS
	inline map[inlineID][]byte
}

// inlineID identifies content generated during planning by path and digest,
// so one path can have different generated content in each layer and a
// package file with the same bytes is still read from its own path.
type inlineID struct {
	name, digest string
}

func (c *LayerContent) open(e *PlanEntry) (io.ReadCloser, error) {
	if b, ok := c.inline[inlineID{e.Header.Name, e.Digest}]; ok {
		return io.NopCloser(bytes.NewReader(b)), nil
	}
	f, err := c.fsys.Open(e.Header.Name)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", e.Header.Name, err)
	}
	return f, nil
}

// RenderOption configures LayerPlan.Render.
type RenderOption func(*renderConfig)

type renderConfig struct {
	tarTee io.Writer
}

// WithTarTee tees the uncompressed tar stream written by Render (headers,
// file payloads, padding, and trailing EOF blocks) to w alongside gzip
// compression. A nil writer is a no-op; if WithTarTee is passed multiple
// times, the last non-nil writer wins. Any write error from w fails Render.
// Render does not close w.
//
// Render writes to w synchronously on Render's goroutine, while Render's
// compressed output writer may be written concurrently by compression
// workers. Callers streaming through an io.Pipe must drain the read end
// concurrently and abort on failure with CloseWithError so Render does not
// block.
func WithTarTee(w io.Writer) RenderOption {
	return func(cfg *renderConfig) {
		if w != nil {
			cfg.tarTee = w
		}
	}
}

// Render writes p's layer to w as a gzipped tar archive, reading content
// from c, and returns its digests. If it returns an error, what it wrote
// to w (and any writer passed via WithTarTee) is not a valid layer and
// should be discarded.
func (p *LayerPlan) Render(ctx context.Context, c *LayerContent, w io.Writer, opts ...RenderOption) (*LayerDigests, error) {
	var cfg renderConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	// With the same compression settings, pgzip produces the same output
	// regardless of worker count, matching BuildLayers.
	ls, err := newLayerStream(w, true, pgzipThreads, cfg.tarTee)
	if err != nil {
		return nil, err
	}
	if err := p.writeEntries(ctx, ls.tw, c); err != nil {
		ls.abort()
		return nil, err
	}
	d, err := ls.finish()
	if err != nil {
		return nil, err
	}
	return &d, nil
}

func (p *LayerPlan) writeEntries(ctx context.Context, tw *tar.Writer, c *LayerContent) error {
	buf := make([]byte, 1<<20)
	for i := range p.entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		e := &p.entries[i]
		hdr := e.Header
		if err := tw.WriteHeader(&hdr); err != nil {
			return fmt.Errorf("writing header %s: %w", hdr.Name, err)
		}
		if !hasContent(&hdr) {
			continue
		}
		data, err := c.open(e)
		if err != nil {
			return fmt.Errorf("%s: %w", hdr.Name, err)
		}
		_, err = io.CopyBuffer(tw, data, buf)
		// Should never fail in practice.
		cerr := data.Close()
		if err != nil {
			return fmt.Errorf("copying %s: %w", hdr.Name, err)
		}
		if cerr != nil {
			return fmt.Errorf("closing %s: %w", hdr.Name, cerr)
		}
	}
	return nil
}

// PlanLayers builds the image in the Context's filesystem without writing
// the layers. It returns the plans and the LayerContent needed to render them.
// There is one plan per package group, followed by one for the top layer.
// Rendering the plans produces the same layers as BuildLayers.
//
// The returned LayerContent reads the Context's filesystem. PlanLayers must
// be called at most once per Context and not together with BuildLayers.
// PlanLayers supports only layered tar builds.
func (bc *Context) PlanLayers(ctx context.Context) ([]*LayerPlan, *LayerContent, error) {
	if bc.ic.Layering == nil || (bc.ic.Layering.Strategy == "" && bc.ic.Layering.Budget == 0) {
		return nil, nil, errors.New("planning layers needs a layered configuration")
	}
	if bc.ic.Format.Resolved() != types.LayerFormatTar {
		return nil, nil, fmt.Errorf("planning layers needs the %q layer format, not %q", types.LayerFormatTar, bc.ic.Format.Resolved())
	}
	groups, pkgToDiff, err := bc.layerGroups(ctx)
	if err != nil {
		return nil, nil, err
	}
	return planLayers(ctx, bc.fs, groups, pkgToDiff)
}

// planner collects one layer's entries.
type planner struct {
	plan    *LayerPlan
	content *LayerContent
	// files records entry indices and file info for digestFiles.
	files []plannedFile
}

// plannedFile is an entry with content from the build filesystem.
type plannedFile struct {
	index int
	info  fs.FileInfo
}

func (pl *planner) add(f *file) error {
	if hasContent(f.header) {
		pl.files = append(pl.files, plannedFile{index: len(pl.plan.entries), info: f.info})
	}
	pl.plan.entries = append(pl.plan.entries, PlanEntry{Header: *f.header})
	return nil
}

func (pl *planner) addData(hdr *tar.Header, data []byte) error {
	if !hasContent(hdr) {
		pl.plan.entries = append(pl.plan.entries, PlanEntry{Header: *hdr})
		return nil
	}
	h, _, err := v1.SHA256(bytes.NewReader(data))
	if err != nil {
		return err
	}
	d := h.String()
	pl.plan.entries = append(pl.plan.entries, PlanEntry{Header: *hdr, Digest: d})
	pl.content.inline[inlineID{hdr.Name, d}] = data
	return nil
}

// planLayers walks fsys to plan one layer per group followed by the top layer.
func planLayers(ctx context.Context, fsys apkfs.FullFS, groups []*group, pkgToDiff map[*apk.Package][]byte) ([]*LayerPlan, *LayerContent, error) {
	content := &LayerContent{fsys: fsys, inline: map[inlineID][]byte{}}
	planners := make([]*planner, 0, len(groups)+1)
	sinks := make([]layerSink, 0, len(groups)+1)
	newPlanner := func(pkgs []*apk.Package) {
		pl := &planner{plan: &LayerPlan{packages: pkgs}, content: content}
		planners = append(planners, pl)
		sinks = append(sinks, pl)
	}
	for _, g := range groups {
		newPlanner(slices.Clone(g.pkgs))
	}
	newPlanner(nil)
	if err := partitionLayers(ctx, fsys, groups, pkgToDiff, sinks); err != nil {
		return nil, nil, err
	}
	if err := digestFiles(ctx, fsys, planners); err != nil {
		return nil, nil, err
	}
	plans := make([]*LayerPlan, len(planners))
	for i, pl := range planners {
		plans[i] = pl.plan
	}
	return plans, content, nil
}

// digestFiles assigns content digests to planned files, processing each path
// once in parallel.
func digestFiles(ctx context.Context, fsys apkfs.FullFS, planners []*planner) error {
	var (
		mu      sync.Mutex
		digests = map[string]string{}
	)
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(runtime.GOMAXPROCS(0))
	queued := map[string]bool{}
	for _, pl := range planners {
		for _, f := range pl.files {
			name := pl.plan.entries[f.index].Header.Name
			if queued[name] {
				continue
			}
			queued[name] = true
			g.Go(func() error {
				d, err := fileDigest(gctx, fsys, name, f.info)
				if err != nil {
					return err
				}
				mu.Lock()
				digests[name] = d
				mu.Unlock()
				return nil
			})
		}
	}
	if err := g.Wait(); err != nil {
		return err
	}
	for _, pl := range planners {
		for _, f := range pl.files {
			e := &pl.plan.entries[f.index]
			e.Digest = digests[e.Header.Name]
		}
		pl.files = nil
	}
	return nil
}

// fileDigest returns info's ContentDigest result if non-empty.
// Otherwise, it reads name through fsys and returns its SHA-256 digest.
func fileDigest(ctx context.Context, fsys apkfs.FullFS, name string, info fs.FileInfo) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if cd, ok := info.(interface{ ContentDigest() (string, error) }); ok {
		d, err := cd.ContentDigest()
		if err != nil {
			return "", fmt.Errorf("naming %s: %w", name, err)
		}
		if d != "" {
			return d, nil
		}
	}
	r, err := fsys.Open(name)
	if err != nil {
		return "", fmt.Errorf("opening %s: %w", name, err)
	}
	defer r.Close()
	h, _, err := v1.SHA256(r)
	if err != nil {
		return "", fmt.Errorf("hashing %s: %w", name, err)
	}
	return h.String(), nil
}
