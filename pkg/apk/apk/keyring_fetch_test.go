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
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	apkfs "chainguard.dev/apko/pkg/apk/fs"
)

// TestInitKeyringRejectsBadRemoteKeys covers the checks a key fetched over
// HTTP must pass before it is added to the in-memory keyring: a size limit
// and a parse as a PEM RSA public key.
func TestInitKeyringRejectsBadRemoteKeys(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecDER, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	require.NoError(t, err)
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecDER})

	for _, tc := range []struct {
		name    string
		body    []byte
		wantErr string
	}{{
		name:    "oversized body",
		body:    bytes.Repeat([]byte("A"), int(maxKeySize)+1),
		wantErr: "larger than",
	}, {
		name:    "not PEM",
		body:    []byte("<html>not a key</html>"),
		wantErr: "no PEM block",
	}, {
		name:    "PEM but not RSA",
		body:    ecPEM,
		wantErr: "expected RSA",
	}} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(tc.body)
			}))
			defer s.Close()

			src := apkfs.NewMemFS()
			a, err := New(t.Context(), WithFS(src), WithIgnoreMknodErrors(ignoreMknodErrors))
			require.NoError(t, err)

			err = a.InitKeyring(t.Context(), []string{s.URL + "/bad.rsa.pub"}, nil)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.wantErr)

			require.NotContains(t, a.keyringSnapshot(), "bad.rsa.pub",
				"rejected key must not be added to the in-memory keyring")
		})
	}

	// A valid key is accepted both at its natural size and padded to exactly
	// the limit (pem.Decode ignores what follows the block), so the cap is
	// "larger than", not "at least".
	atLimit := append([]byte(testDemoKey), bytes.Repeat([]byte("\n"), int(maxKeySize)-len(testDemoKey))...)
	require.Len(t, atLimit, int(maxKeySize))
	for name, body := range map[string][]byte{
		"valid key is accepted":              []byte(testDemoKey),
		"valid key at the limit is accepted": atLimit,
	} {
		t.Run(name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(body)
			}))
			defer s.Close()

			src := apkfs.NewMemFS()
			a, err := New(t.Context(), WithFS(src), WithIgnoreMknodErrors(ignoreMknodErrors))
			require.NoError(t, err)

			require.NoError(t, a.InitKeyring(t.Context(), []string{s.URL + "/good.rsa.pub"}, nil))
			keys := a.keyringSnapshot()
			require.Contains(t, keys, "good.rsa.pub")
			require.Equal(t, body, keys["good.rsa.pub"])
		})
	}
}

// TestFetchKeyBytesSizeLimit checks that FetchKeyBytes, which apko lock uses
// with a plain http.Client, applies the same size limit as InitKeyring.
func TestFetchKeyBytesSizeLimit(t *testing.T) {
	atLimit := append([]byte(testDemoKey), bytes.Repeat([]byte("\n"), int(maxKeySize)-len(testDemoKey))...)
	for _, tc := range []struct {
		name    string
		body    []byte
		wantErr string
	}{{
		name: "valid key",
		body: []byte(testDemoKey),
	}, {
		name: "valid key at the limit",
		body: atLimit,
	}, {
		name:    "one byte over the limit",
		body:    append(atLimit, '\n'),
		wantErr: "larger than",
	}, {
		name:    "large body",
		body:    bytes.Repeat([]byte("A"), 16<<20),
		wantErr: "larger than",
	}} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(tc.body)
			}))
			defer s.Close()

			b, err := FetchKeyBytes(t.Context(), &http.Client{}, nil, s.URL+"/key.rsa.pub")
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				require.Nil(t, b)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.body, b)
		})
	}
}

// countingBody counts bytes the caller pulls from a finite body.
type countingBody struct {
	r io.Reader
	n int64
}

func (c *countingBody) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// TestFetchKeyBytesStopsReadingAtLimit checks that an oversized key body is
// not read past maxKeySize+1 bytes. The body is finite so that a version that
// reads it all before checking the length fails the assertion rather than
// exhausting memory.
func TestFetchKeyBytesStopsReadingAtLimit(t *testing.T) {
	body := &countingBody{r: strings.NewReader(strings.Repeat("A", 16<<20))}
	client := &http.Client{Transport: discoverKeysRoundTripper(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Status: "200 OK", Header: http.Header{}, Body: io.NopCloser(body), Request: req}, nil
	})}
	_, err := FetchKeyBytes(t.Context(), client, nil, "https://keys.example/k.rsa.pub")
	require.ErrorContains(t, err, "larger than")
	require.LessOrEqual(t, body.n, maxKeySize+1, "read %d bytes of an oversized key body; want at most maxKeySize+1 = %d", body.n, maxKeySize+1)
}
