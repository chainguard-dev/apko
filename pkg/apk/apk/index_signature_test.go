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
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chainguard-dev/clog"
	"github.com/stretchr/testify/require"
)

func TestIndexCacheVerificationPolicy(t *testing.T) {
	key := newTestIndexKey(t)
	keys := map[string][]byte{key.name: key.pub}
	other := map[string][]byte{key.name: newTestIndexKey(t).pub}
	unsigned := unsignedTestIndex(t, scanTestPackages(1))
	signed := signTestIndex(t, key, unsigned)
	for _, local := range []bool{true, false} {
		for _, tc := range []struct {
			name       string
			body       []byte
			exempt     bool
			secondKeys map[string][]byte
			wantErr    string
		}{
			{"exemption", unsigned, true, keys, "failed to find key name"},
			{"rotated key", signed, false, other, "signature verification failed"},
		} {
			t.Run(fmt.Sprintf("local=%t/%s", local, tc.name), func(t *testing.T) {
				var repo string
				opts := &indexOpts{}
				if local {
					repo = t.TempDir()
					path := IndexURL(repo, "x86_64")
					require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
					require.NoError(t, os.WriteFile(path, tc.body, 0o600))
				} else {
					srv, _ := serveIndex(t, tc.body, "v1", "", "")
					repo, opts.httpClient = srv.URL, srv.Client()
				}
				cache := newIndexCache(4)
				if tc.exempt {
					opts.noSignatureIndexes = []string{repo}
				}
				_, err := cache.get(t.Context(), "", repo, keys, "x86_64", opts)
				require.NoError(t, err)
				opts.noSignatureIndexes = nil
				_, err = cache.get(t.Context(), "", repo, tc.secondKeys, "x86_64", opts)
				require.ErrorContains(t, err, tc.wantErr)
			})
		}
	}
}

func TestSortSignaturesByStrength(t *testing.T) {
	sigs := []Signature{
		{KeyID: "sha1-first", DigestAlgorithm: crypto.SHA1},
		{KeyID: "sha256-first", DigestAlgorithm: crypto.SHA256},
		{KeyID: "sha1-second", DigestAlgorithm: crypto.SHA1},
		{KeyID: "sha256-second", DigestAlgorithm: crypto.SHA256},
	}

	sortSignaturesByStrength(sigs)

	got := make([]string, 0, len(sigs))
	for _, s := range sigs {
		got = append(got, s.KeyID)
	}
	// SHA-256 signatures are tried before SHA-1 ones; ties keep index order.
	require.Equal(t, []string{"sha256-first", "sha256-second", "sha1-first", "sha1-second"}, got)
}

// signTestIndexWith prepends a signature segment carrying one entry per
// (name, digest) pair, each a PKCS#1 v1.5 signature over index by the corresponding signer.
// corrupt names the entries whose signature bytes are flipped.
func signTestIndexWith(t *testing.T, signers map[crypto.Hash]testIndexKey, index []byte, entries []crypto.Hash, corrupt map[crypto.Hash]struct{}) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, h := range entries {
		key := signers[h]
		hh := h.New()
		_, _ = hh.Write(index)
		sig, err := rsa.SignPKCS1v15(rand.Reader, key.priv, h, hh.Sum(nil))
		require.NoError(t, err)
		if _, ok := corrupt[h]; ok {
			sig[len(sig)/2] ^= 0xff
		}
		prefix := map[crypto.Hash]string{crypto.SHA1: ".SIGN.RSA.", crypto.SHA256: ".SIGN.RSA256.", crypto.SHA512: ".SIGN.RSA512."}[h]
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: prefix + key.name, Mode: 0o644, Size: int64(len(sig))}))
		_, err = tw.Write(sig)
		require.NoError(t, err)
	}
	require.NoError(t, tw.Flush())
	require.NoError(t, gw.Close())
	return append(buf.Bytes(), index...)
}

// TestVerifyIndexSignatureOrder checks the property behind the sort: an
// RSA256 signature is tried first and verifies silently, and a legacy
// RSA/SHA-1 signature is only relied on, with a warning, when nothing
// stronger verifies.
func TestVerifyIndexSignatureOrder(t *testing.T) {
	key := newTestIndexKey(t)
	keys := map[string][]byte{key.name: key.pub}
	unknown := newTestIndexKey(t)
	unknown.name = "unknown.rsa.pub"
	index := unsignedTestIndex(t, scanTestPackages(2))
	const u = "https://example.invalid/x86_64/APKINDEX.tar.gz"

	for name, tc := range map[string]struct {
		entries         []crypto.Hash
		corrupt         map[crypto.Hash]struct{}
		wantErr         bool
		wantWarn        bool
		attemptedRSA256 bool
		unknownRSA256   bool
	}{
		"rsa256 only":                {entries: []crypto.Hash{crypto.SHA256}},
		"sha1 listed first, both ok": {entries: []crypto.Hash{crypto.SHA1, crypto.SHA256}},
		"sha1 only":                  {entries: []crypto.Hash{crypto.SHA1}, wantWarn: true},
		"unknown rsa256, known sha1": {entries: []crypto.Hash{crypto.SHA256, crypto.SHA1}, unknownRSA256: true, wantWarn: true, attemptedRSA256: false},
		"rsa256 corrupt, sha1 ok":    {entries: []crypto.Hash{crypto.SHA256, crypto.SHA1}, corrupt: map[crypto.Hash]struct{}{crypto.SHA256: {}}, wantWarn: true, attemptedRSA256: true},
		"both corrupt":               {entries: []crypto.Hash{crypto.SHA256, crypto.SHA1}, corrupt: map[crypto.Hash]struct{}{crypto.SHA256: {}, crypto.SHA1: {}}, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			ctx := clog.WithLogger(t.Context(), clog.New(slog.NewTextHandler(&logs, nil)))

			signers := map[crypto.Hash]testIndexKey{crypto.SHA1: key, crypto.SHA256: key}
			if tc.unknownRSA256 {
				signers[crypto.SHA256] = unknown
			}
			signed := signTestIndexWith(t, signers, index, tc.entries, tc.corrupt)
			offset, err := verifyIndexSignature(ctx, u, keys, "x86_64", signed, &indexOpts{})
			if tc.unknownRSA256 {
				require.Contains(t, logs.String(), `missing keyfile: \"`+unknown.name+`\"`)
			}
			const event = "event=apk_index_sha1_accepted"
			if !tc.wantWarn {
				require.NotContains(t, logs.String(), event)
			}
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, index, signed[offset:], "the verified offset starts the index segment")
			if tc.wantWarn {
				require.Contains(t, logs.String(), "legacy RSA/SHA-1 signature")
				require.Equal(t, 1, strings.Count(logs.String(), event))
				require.Contains(t, logs.String(), fmt.Sprintf("rsa256_attempted=%t", tc.attemptedRSA256))
			} else {
				require.NotContains(t, logs.String(), "RSA/SHA-1", "a verified RSA256 signature must not warn about SHA-1")
			}
		})
	}
}

func TestVerifyIndexSignatureRSA512(t *testing.T) {
	key := newTestIndexKey(t)
	keys := map[string][]byte{key.name: key.pub}
	index := unsignedTestIndex(t, scanTestPackages(2))
	const u = "https://example.invalid/x86_64/APKINDEX.tar.gz"
	signers := map[crypto.Hash]testIndexKey{crypto.SHA256: key, crypto.SHA512: key}

	for name, entries := range map[string][]crypto.Hash{
		"rsa512 only":   {crypto.SHA512},
		"rsa512+rsa256": {crypto.SHA256, crypto.SHA512},
	} {
		t.Run(name, func(t *testing.T) {
			signed := signTestIndexWith(t, signers, index, entries, nil)
			offset, err := verifyIndexSignature(t.Context(), u, keys, "x86_64", signed, &indexOpts{})
			require.NoError(t, err)
			require.Equal(t, index, signed[offset:])
		})
	}

	t.Run("rsa512 corrupt", func(t *testing.T) {
		signed := signTestIndexWith(t, signers, index, []crypto.Hash{crypto.SHA512}, map[crypto.Hash]struct{}{crypto.SHA512: {}})
		_, err := verifyIndexSignature(t.Context(), u, keys, "x86_64", signed, &indexOpts{})
		require.Error(t, err)
	})
}
