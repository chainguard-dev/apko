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
	"archive/tar"
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/chainguard-dev/clog"
	"github.com/klauspost/compress/gzip"
	"go.opentelemetry.io/otel"
	"golang.org/x/sync/errgroup"

	"chainguard.dev/apko/pkg/apk/auth"
	sign "chainguard.dev/apko/pkg/apk/signature"
	"chainguard.dev/apko/pkg/limitio"
	apkometrics "chainguard.dev/apko/pkg/metrics"
)

var signatureFileRegex = regexp.MustCompile(`^\.SIGN\.(DSA|RSA|RSA256|RSA512)\.(.*\.rsa\.pub)$`)

// indexCacheMaxEntries bounds how many parsed index generations stay in
// memory. The default of 64 can be overridden with IndexCacheEntriesEnv; the
// value is read once at process start.
var indexCacheMaxEntries = cacheEntriesFromEnv(IndexCacheEntriesEnv, defaultCacheEntries)

type Signature struct {
	KeyID           string
	Signature       []byte
	DigestAlgorithm crypto.Hash
}

// Parsing an index requires gunzipping and rebuilding its package structures,
// so keep recently used indexes in memory.
var globalIndexCache = newIndexCache(indexCacheMaxEntries)

type cacheKey struct {
	url     string
	etag    string    // Only used for remote indexes.
	modtime time.Time // Only used for local indexes.

	// verification identifies how the index was verified, so a caller
	// trusting different keys, or one that checks signatures where an
	// earlier caller did not, never receives an index it would reject.
	// See verificationKey.
	verification string
}

// verificationKey identifies the trust an index at u is parsed under: a
// digest of the keys its signature is checked against, or "unverified"
// when signature checking is off for it.
func verificationKey(u, arch string, keys map[string][]byte, opts *indexOpts) string {
	if !shouldCheckSignatureForIndex(u, arch, opts) {
		return "unverified"
	}
	h := sha256.New()
	for _, name := range slices.Sorted(maps.Keys(keys)) {
		// Length-prefixed, so no two key sets serialize alike.
		fmt.Fprintf(h, "%d:%s:%d:", len(name), name, len(keys[name]))
		h.Write(keys[name])
	}
	return hex.EncodeToString(h.Sum(nil))
}

type indexCache struct {
	indexes *flightCache[cacheKey, NamedIndex]
}

func newIndexCache(maxEntries int) *indexCache {
	return &indexCache{
		indexes: newFlightCache[cacheKey, NamedIndex](maxEntries),
	}
}

// plainHTTPWarned records index URLs already warned about for using http://.
var plainHTTPWarned sync.Map

func (i *indexCache) get(ctx context.Context, repoName, repoURL string, keys map[string][]byte, arch string, opts *indexOpts) (NamedIndex, error) {
	u := IndexURL(repoURL, arch)

	ctx, span := otel.Tracer("go-apk").Start(ctx, fmt.Sprintf("indexCache.get(%q)", redact(u)))
	defer span.End()

	repoBase := fmt.Sprintf("%s/%s", repoURL, arch)
	repoRef := Repository{URI: repoBase}
	verification := verificationKey(u, arch, keys, opts)

	if strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://") {
		asURL, err := url.Parse(u)
		if err != nil {
			// Not %w: url.Parse errors quote the URL, credentials included.
			return nil, fmt.Errorf("parsing repo: invalid URL %s", redact(u))
		}
		if asURL.Scheme == "http" {
			// Once per URL: get runs for every resolve, cache hits included.
			if _, seen := plainHTTPWarned.LoadOrStore(u, struct{}{}); !seen {
				clog.FromContext(ctx).Warnf("fetching repository index %s over plain HTTP; only its signature protects it in transit, prefer https://", asURL.Redacted())
			}
		}

		// We usually don't want remote indexes to change while we're running.
		// But sometimes, we do, in which case we want to key off of the etag.
		// We can use a separate etag cache in the httpClient to avoid the HEAD
		// if it's set, but if it's not set we need to do a HEAD each time.
		client := opts.httpClient
		head, err := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
		if err != nil {
			return nil, err
		}
		if err := opts.authenticator().AddAuth(ctx, head); err != nil {
			return nil, fmt.Errorf("unable to add auth to request: %w", err)
		}

		resp, err := client.Do(head)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("unexpected status code %d", resp.StatusCode)
		}

		fetchAndParse := func(etag string) (NamedIndex, error) {
			b, _, err := fetchRepositoryIndex(ctx, u, etag, opts)
			if err != nil {
				return nil, fmt.Errorf("fetching %s: %w", asURL.Redacted(), err)
			}
			idx, err := parseRepositoryIndex(ctx, u, keys, arch, b, opts)
			if err != nil {
				return nil, fmt.Errorf("parsing %s: %w", asURL.Redacted(), err)
			}
			return &namedRepositoryWithIndex{
				name: repoName,
				repo: repoRef.WithIndex(idx),
				gen:  cacheKey{url: u, etag: etag},
			}, nil
		}

		etag, ok := etagFromResponse(resp)
		if !ok {
			// If there's no etag, we can't cache it, so just return the result.
			apkometrics.RecordIndexCacheAccess(apkometrics.CacheResultBypass)
			return fetchAndParse(etag)
		}

		key := cacheKey{url: u, etag: etag, verification: verification}
		idx, hit, err := i.indexes.Do(key, func() (NamedIndex, error) {
			return fetchAndParse(etag)
		})
		apkometrics.RecordIndexCacheAccess(cacheResult(hit))

		// Remove any stale entries with the same URL but a different etag.
		// This races with concurrent callers that may have a different etag: a
		// slower goroutine with an older etag could evict a newer entry. This is
		// harmless — the next call will see the current etag via HEAD, re-fetch,
		// and repopulate the cache.
		i.indexes.ForgetFunc(func(k cacheKey) bool {
			return k.url == u && k.etag != etag
		})
		if !hit && err == nil {
			forgetSupersededDerived(key)
		}

		return idx, err
	} else {
		// We do expect local indexes to change, so we check modtimes.
		stat, err := os.Stat(u)
		if err != nil {
			return nil, fmt.Errorf("stat: %w", err)
		}

		key := cacheKey{url: u, modtime: stat.ModTime(), verification: verification}

		idx, hit, err := i.indexes.Do(key, func() (NamedIndex, error) {
			b, err := os.ReadFile(u)
			if err != nil {
				return nil, fmt.Errorf("reading file: %w", err)
			}
			idx, err := parseRepositoryIndex(ctx, u, keys, arch, b, opts)
			if err != nil {
				return nil, err
			}
			return &namedRepositoryWithIndex{
				name: repoName,
				repo: repoRef.WithIndex(idx),
				gen:  key,
			}, nil
		})
		apkometrics.RecordIndexCacheAccess(cacheResult(hit))

		// Remove cached generations of the same local index.
		i.indexes.ForgetFunc(func(k cacheKey) bool {
			return k.url == u && k.modtime != key.modtime
		})
		if !hit && err == nil {
			forgetSupersededDerived(key)
		}

		return idx, err
	}
}

func cacheResult(hit bool) apkometrics.CacheResult {
	if hit {
		return apkometrics.CacheResultHit
	}
	return apkometrics.CacheResultMiss
}

// IndexURL returns the full URL to the index file for the given repo and arch.
//
// `repo` is the URL of the repository including the protocol, e.g.
// "https://packages.wolfi.dev/os".
//
// `arch` is the architecture of the index, e.g. "x86_64" or "aarch64".
func IndexURL(repo, arch string) string {
	return fmt.Sprintf("%s/%s/%s", repo, arch, indexFilename)
}

// GetRepositoryIndexes returns the indexes for the named repositories, keys and archs.
// The signatures for each index are verified unless ignoreSignatures is set to true.
// The key-value pairs in the map for `keys` are the name of the key and the contents of the key.
// The name is just indicative. If it finds a match, it will use it. Else, it will try all keys.
func GetRepositoryIndexes(ctx context.Context, repos []string, keys map[string][]byte, arch string, options ...IndexOption) ([]NamedIndex, error) {
	ctx, span := otel.Tracer("go-apk").Start(ctx, "GetRepositoryIndexes")
	defer span.End()

	opts := &indexOpts{}
	for _, opt := range options {
		opt(opts)
	}

	indexes := make([]NamedIndex, len(repos))

	var eg errgroup.Group
	for i, repo := range repos {
		eg.Go(func() error {
			// does it start with a pin?
			var (
				repoName string
				repoURL  = repo
			)
			if strings.HasPrefix(repo, "@") {
				// it's a pinned repository, get the name
				parts := strings.Fields(repo)
				if len(parts) < 2 {
					return fmt.Errorf("invalid repository line: %q", repo)
				}
				repoName = parts[0][1:]
				repoURL = parts[1]
			}

			index, err := globalIndexCache.get(ctx, repoName, repoURL, keys, arch, opts)
			if err != nil {
				redacted := redact(IndexURL(repoURL, arch))
				if errors.Is(err, fs.ErrNotExist) {
					// This can happen for local repos, just log and continue.
					clog.WarnContextf(ctx, "getting local index %s: %v", redacted, err)
					return nil
				}

				return fmt.Errorf("reading index %s: %w", redacted, err)
			}

			indexes[i] = index
			return nil
		})
	}

	if err := eg.Wait(); err != nil {
		return nil, err
	}

	indexes = slices.DeleteFunc(indexes, func(idx NamedIndex) bool {
		return idx == nil
	})

	return indexes, nil
}

func shouldCheckSignatureForIndex(index string, arch string, opts *indexOpts) bool {
	if opts.ignoreSignatures {
		return false
	}
	for _, ignoredIndex := range opts.noSignatureIndexes {
		if IndexURL(ignoredIndex, arch) == index {
			return false
		}
	}
	return true
}

// fetchRepositoryIndex GETs the index at u, returning its body and the
// response's ETag in etagFromResponse's encoding, or "" if it has none.
func fetchRepositoryIndex(ctx context.Context, u string, etag string, opts *indexOpts) ([]byte, string, error) { //nolint:gocyclo
	client := opts.httpClient
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, "", err
	}

	if etag != "" {
		// This is a hack, I'm sorry, but it's the only way to avoid modifying our weird transportCache too much.
		// Earlier, we check the etag value to avoid re-parsing the APKINDEX if it hasn't changed, but the transport
		// also really wants to do a HEAD request in order to do etag-based caching itself. To avoid the double HEAD,
		// I'm stuffing the etag into the If-None-Match header, which isn't exactly correct semantics but it rhymes.
		// The alternative is to rewrite everything, which I don't have time to do right now, so it is what it is.
		req.Header.Set("I-Cant-Believe-Its-Not-If-None-Match", etag)
	}

	if err := opts.authenticator().AddAuth(ctx, req); err != nil {
		return nil, "", fmt.Errorf("unable to add auth to request: %w", err)
	}

	// This will return a body that retries requests using Range requests if Read() hits an error.
	rrt := NewRangeRetryTransport(client.Transport)
	res, err := rrt.RoundTrip(req)
	if err != nil {
		return nil, "", err
	}
	if res.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("unexpected status code %d", res.StatusCode)
	}
	defer res.Body.Close()

	b, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, "", fmt.Errorf("reading body: %w", err)
	}

	respETag, _ := etagFromResponse(res)
	return b, respETag, nil
}

// maxIndexSignatureSize bounds one signature member of an index. An RSA
// signature is the size of its key's modulus, so this leaves room for keys
// far larger than any in use.
const maxIndexSignatureSize = 64 << 10

// verifyIndexSignature checks that b, the raw bytes of the index at u, carries
// a valid signature from one of keys, unless opts exempt the index from
// signature checks. It returns the offset in b where the signed data begins,
// or 0 when no signature was checked.
//
// Callers must parse only b[signedOffset:]. The signature segment is unsigned,
// and a tar meta header (pax or GNU long name) left at its end would otherwise
// apply to the first header of the signed data, renaming or resizing it.
func verifyIndexSignature(ctx context.Context, u string, keys map[string][]byte, arch string, b []byte, opts *indexOpts) (signedOffset int, err error) { //nolint:gocyclo
	// validate the signature
	if shouldCheckSignatureForIndex(u, arch, opts) {
		if len(keys) == 0 {
			return 0, fmt.Errorf("no keys provided to verify signature")
		}
		// check that they key name aren't paths or URLs
		for keyName := range keys {
			if strings.Contains(keyName, "/") {
				return 0, fmt.Errorf("invalid keyname %q", keyName)
			}
		}
		buf := bytes.NewReader(b)
		gzipReader, err := gzip.NewReader(buf)
		if err != nil {
			return 0, fmt.Errorf("unable to create gzip reader for repository index: %w", err)
		}
		// set multistream to false, so we can read each part separately;
		// the first part is the signature, the second is the index, which should be
		// verified.
		gzipReader.Multistream(false)
		defer gzipReader.Close()

		// The signature segment is not covered by the signature, so bound
		// what it may decompress to before trusting any of it.
		tarReader := tar.NewReader(limitio.NewLimitedReaderWithDefault(gzipReader, opts.indexDecompressedMaxSize, DefaultMaxAPKIndexDecompressedSize))

		sigs := make([]Signature, 0, len(keys))

		for {
			// read the signature(s)
			signatureFile, err := tarReader.Next()
			// found everything, end of stream
			if errors.Is(err, io.EOF) {
				break
			}
			// oops something went wrong
			if err != nil {
				return 0, fmt.Errorf("unexpected error reading from tgz: %w", err)
			}
			matches := signatureFileRegex.FindStringSubmatch(signatureFile.Name)
			if len(matches) != 3 {
				return 0, fmt.Errorf("failed to find key name in signature file name: %s", signatureFile.Name)
			}
			keyfile := matches[2]

			trimmedKeyFile := strings.TrimSuffix(keyfile, ".rsa.pub")
			if _, ok := keys[keyfile]; ok {
				// We found a matching key
			} else if _, ok := keys[trimmedKeyFile]; ok {
				// When we download keys from proxy servers - like artifactory, we ignore the 'content-disposition' header
				// (that would be difficult to cache as well), and the header is responsible for providing key name with
				// proper extension. Here we accept matching keys without proper extension.
				keyfile = trimmedKeyFile
			} else {
				clog.FromContext(ctx).Warnf("skipping signature %s due to missing keyfile: %s", signatureFile.Name, keyfile)
				// Ignore this signature if we don't have the key
				continue
			}
			var digestAlgorithm crypto.Hash
			switch signatureType := matches[1]; signatureType {
			case "DSA":
				// Obsolete
				continue
			case "RSA":
				// Current legacy compat
				digestAlgorithm = crypto.SHA1
			case "RSA256":
				// Current best practice
				digestAlgorithm = crypto.SHA256
			case "RSA512":
				// Too big, too slow, not compiled in
				continue
			default:
				return 0, fmt.Errorf("unknown signature format: %s", signatureType)
			}
			if signatureFile.Size > maxIndexSignatureSize {
				return 0, fmt.Errorf("signature %s is %d bytes, more than the %d allowed", signatureFile.Name, signatureFile.Size, maxIndexSignatureSize)
			}
			signature, err := io.ReadAll(tarReader)
			if err != nil {
				return 0, fmt.Errorf("failed to read signature from repository index: %w", err)
			}
			sigs = append(sigs, Signature{
				KeyID:           keyfile,
				Signature:       signature,
				DigestAlgorithm: digestAlgorithm,
			})
		}
		if len(sigs) == 0 {
			return 0, fmt.Errorf("no signature with known key (one of: %v) found in repository index", slices.Collect(maps.Keys(keys)))
		}
		// Try the strongest digest first, so a legacy RSA/SHA-1 signature is
		// only relied on when nothing stronger verifies. The warning below
		// fires on the signature that actually verified, so it also covers
		// an index whose RSA256 signature is present but does not verify.
		sortSignaturesByStrength(sigs)
		// we now have the signature bytes and name, get the contents of the rest;
		// this should be everything else in the raw gzip file as is.
		allBytes := len(b)
		unreadBytes := buf.Len()
		readBytes := allBytes - unreadBytes
		indexData := b[readBytes:]
		indexDigest := make(map[crypto.Hash][]byte, len(keys))
		verified := false
		for _, sig := range sigs {
			// compute the digest if not already done
			if _, hasDigest := indexDigest[sig.DigestAlgorithm]; !hasDigest {
				h := sig.DigestAlgorithm.New()
				if n, err := h.Write(indexData); err != nil || n != len(indexData) {
					return 0, fmt.Errorf("unable to hash data: %w", err)
				}
				indexDigest[sig.DigestAlgorithm] = h.Sum(nil)
			}
			if err := sign.RSAVerifyDigest(indexDigest[sig.DigestAlgorithm], sig.DigestAlgorithm, sig.Signature, keys[sig.KeyID]); err == nil {
				if sig.DigestAlgorithm == crypto.SHA1 {
					clog.FromContext(ctx).Warnf("repository index verified with a legacy RSA/SHA-1 signature (key %s); publish an RSA256 signature as well", sig.KeyID)
				}
				verified = true
				break
			} else {
				clog.FromContext(ctx).Warnf("failed to verify signature for keyfile %s: %v", sig.KeyID, err)
			}
		}
		if !verified {
			return 0, errors.New("signature verification failed for repository index, for all provided keys")
		}
		return readBytes, nil
	}
	return 0, nil
}

// sortSignaturesByStrength orders signatures so the one with the largest
// digest is verified first. Signatures with the same digest keep their
// order in the index.
func sortSignaturesByStrength(sigs []Signature) {
	slices.SortStableFunc(sigs, func(a, b Signature) int {
		return cmp.Compare(b.DigestAlgorithm.Size(), a.DigestAlgorithm.Size())
	})
}

func parseRepositoryIndex(ctx context.Context, u string, keys map[string][]byte, arch string, b []byte, opts *indexOpts) (*APKIndex, error) {
	ctx, span := otel.Tracer("go-apk").Start(ctx, "parseRepositoryIndex")
	defer span.End()
	signedOffset, err := verifyIndexSignature(ctx, u, keys, arch, b, opts)
	if err != nil {
		return nil, err
	}
	// with a valid signature, convert the signed data to an ApkIndex
	var archiveOpts []IndexFromArchiveOption
	if opts.indexDecompressedMaxSize != 0 {
		archiveOpts = append(archiveOpts, WithDecompressedMaxSize(opts.indexDecompressedMaxSize))
	}
	// Share package payloads with other indexes carrying the same packages.
	// Only the repository-fetch path interns: index manipulation tooling
	// building on IndexFromArchive directly keeps exclusive ownership.
	index, err := indexFromArchive(io.NopCloser(bytes.NewReader(b[signedOffset:])), internedIndexRecord, archiveOpts...)
	if err != nil {
		return nil, fmt.Errorf("unable to read convert repository index bytes to index struct: %w", err)
	}
	if signedOffset > 0 {
		// Read the signature segment on its own to keep index.Signature.
		sigs, err := IndexFromArchive(io.NopCloser(bytes.NewReader(b[:signedOffset])), archiveOpts...)
		if err != nil {
			return nil, fmt.Errorf("unable to read signature segment of repository index: %w", err)
		}
		index.Signature = sigs.Signature
	}

	return index, err
}

type indexOpts struct {
	ignoreSignatures         bool
	noSignatureIndexes       []string
	httpClient               *http.Client
	auth                     auth.Authenticator
	indexDecompressedMaxSize int64
}

// authenticator returns the configured authenticator, defaulting to the
// ambient set when none was supplied. It deliberately does not memoize into o:
// GetRepositoryIndexes shares one indexOpts across a goroutine per repository,
// so writing the default back would be a data race.
func (o *indexOpts) authenticator() auth.Authenticator {
	if o.auth == nil {
		return auth.DefaultAuthenticators
	}
	return o.auth
}

type IndexOption func(*indexOpts)

func WithIgnoreSignatures(ignoreSignatures bool) IndexOption {
	return func(o *indexOpts) {
		o.ignoreSignatures = ignoreSignatures
	}
}

func WithIgnoreSignatureForIndexes(noSignatureIndexes ...string) IndexOption {
	return func(o *indexOpts) {
		o.noSignatureIndexes = append(o.noSignatureIndexes, noSignatureIndexes...)
	}
}

func WithHTTPClient(c *http.Client) IndexOption {
	return func(o *indexOpts) {
		o.httpClient = c
	}
}

func WithIndexAuthenticator(a auth.Authenticator) IndexOption {
	return func(o *indexOpts) {
		o.auth = a
	}
}

func WithIndexDecompressedMaxSize(size int64) IndexOption {
	return func(o *indexOpts) {
		o.indexDecompressedMaxSize = size
	}
}

// redact returns in with the password of any user info replaced, so that it
// is safe to log or to put in an error. Strings that do not parse as a URL
// have everything between "://" and the last "@" replaced.
func redact(in string) string {
	asURL, err := url.Parse(in)
	if err != nil && strings.Contains(in, "://") {
		// Not a local path, so do not reinterpret it as one: that would keep
		// any user info in the result.
		return redactUnparsed(in)
	}
	if err != nil {
		// Attempt to parse non-https elements into URI's so they are translated into
		// file:// URLs allowing them to parse into a url.URL{}
		asURL, err := url.Parse(string(fileURI(in)))
		if err != nil {
			return redactUnparsed(in)
		}

		return asURL.Redacted()
	}

	return asURL.Redacted()
}

// redactUnparsed strips user info from a string that url.Parse rejected. It
// replaces everything between "://" and the last "@", so it can over-redact
// when the path contains "@". It must not stop at the first "/", "?" or "#":
// those can appear in an unescaped password, which is why url.Parse failed.
func redactUnparsed(in string) string {
	scheme, rest, ok := strings.Cut(in, "://")
	if !ok {
		return in
	}
	_, host, ok := strings.CutLast(rest, "@")
	if !ok {
		return in
	}
	return scheme + "://xxxxx@" + host
}

// RedactRepository returns a repository entry, in either the "url" or the
// "@tag url" form, with any credentials in the URL redacted, so that it is safe
// to log or to put in an error.
func RedactRepository(repo string) string {
	if tag, rawURL, ok := strings.Cut(repo, " "); ok && strings.HasPrefix(tag, "@") {
		return tag + " " + redact(rawURL)
	}
	return redact(repo)
}

// redactRepositories applies RedactRepository to each entry of repos.
func redactRepositories(repos []string) []string {
	out := make([]string, len(repos))
	for i, repo := range repos {
		out[i] = RedactRepository(repo)
	}
	return out
}
