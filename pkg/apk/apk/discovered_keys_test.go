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
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	apkfs "chainguard.dev/apko/pkg/apk/fs"
)

const (
	discoveredRepoA = "https://repo-a.example/os"
	discoveredRepoB = "https://repo-b.example/os"
	sharedKeyName   = "shared.rsa.pub"
)

// jwksFor returns a JWKS body holding a fresh RSA key for each kid.
func jwksFor(t *testing.T, kids ...string) string {
	t.Helper()
	var set jose.JSONWebKeySet
	for _, kid := range kids {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: &k.PublicKey, KeyID: kid})
	}
	b, err := json.Marshal(set)
	require.NoError(t, err)
	return string(b)
}

// twoRepoAPK returns an APK whose two discovery repositories each serve the
// given JWKS body.
func twoRepoAPK(t *testing.T, jwksA, jwksB string) *APK {
	t.Helper()
	transport := discoverKeysRoundTripper(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case discoveredRepoA + "/apk-configuration":
			return discoveryHTTPResponse(req, http.StatusOK, `{"jwks_uri":"https://repo-a.example/jwks"}`, nil), nil
		case "https://repo-a.example/jwks":
			return discoveryHTTPResponse(req, http.StatusOK, jwksA, nil), nil
		case discoveredRepoB + "/apk-configuration":
			return discoveryHTTPResponse(req, http.StatusOK, `{"jwks_uri":"https://repo-b.example/jwks"}`, nil), nil
		case "https://repo-b.example/jwks":
			return discoveryHTTPResponse(req, http.StatusOK, jwksB, nil), nil
		default:
			return nil, fmt.Errorf("unexpected request to %s", req.URL)
		}
	})
	a, err := New(t.Context(), WithFS(apkfs.NewMemFS()), WithTransport(transport))
	require.NoError(t, err)
	return a
}

func TestAddDiscoveredKeyRefusesToReplaceADifferentKey(t *testing.T) {
	for _, runtime := range []bool{false, true} {
		t.Run(fmt.Sprintf("runtime=%t", runtime), func(t *testing.T) {
			a, err := New(t.Context(), WithFS(apkfs.NewMemFS()))
			require.NoError(t, err)
			held := func() []byte {
				if runtime {
					return a.runtimeKeys[sharedKeyName]
				}
				return a.keyringSnapshot()[sharedKeyName]
			}

			require.NoError(t, a.addDiscoveredKey(Key{ID: sharedKeyName, Bytes: []byte("first")}, runtime))
			require.NoError(t, a.addDiscoveredKey(Key{ID: sharedKeyName, Bytes: []byte("first")}, runtime), "an identical key is not a conflict")
			require.ErrorContains(t, a.addDiscoveredKey(Key{ID: sharedKeyName, Bytes: []byte("second")}, runtime), "conflicts with a different key")
			require.Equal(t, []byte("first"), held())
		})
	}
}

func TestDiscoveredKeyCannotReplaceAnotherRepositorysKey(t *testing.T) {
	a := twoRepoAPK(t, jwksFor(t, "shared"), jwksFor(t, "shared"))

	require.NoError(t, a.fetchChainguardKeys(t.Context(), false, discoveredRepoA))
	before := a.keyringSnapshot()[sharedKeyName]
	require.NotEmpty(t, before)

	require.ErrorContains(t, a.fetchChainguardKeys(t.Context(), false, discoveredRepoB), "conflicts with a different key")
	require.Equal(t, before, a.keyringSnapshot()[sharedKeyName])
}

func TestDiscoveredRuntimeKeyCannotReplaceAnotherRepositorysKey(t *testing.T) {
	a := twoRepoAPK(t, jwksFor(t, "shared"), jwksFor(t, "shared"))

	require.ErrorContains(t, a.InitRuntimeKeys(t.Context(), discoveredRepoA, discoveredRepoB), "conflicts with a different key")
	before := a.runtimeKeys[sharedKeyName]
	require.NotEmpty(t, before)

	// Runtime-only discovery is best effort: a conflict leaves out all of
	// that repository's keys and keeps the existing one.
	b := twoRepoAPK(t, jwksFor(t, "shared"), jwksFor(t, "other", "shared"))
	require.NoError(t, b.InitRuntimeOnlyKeys(t.Context(), discoveredRepoA))
	kept := b.runtimeKeys[sharedKeyName]
	require.NoError(t, b.InitRuntimeOnlyKeys(t.Context(), discoveredRepoB))
	require.Equal(t, kept, b.runtimeKeys[sharedKeyName])
	require.NotContains(t, b.runtimeKeys, "other.rsa.pub")
}

func TestDiscoverKeysRejectsDuplicateKeyIDs(t *testing.T) {
	a := twoRepoAPK(t, jwksFor(t, "shared", "shared"), "")

	_, err := a.DiscoverKeys(t.Context(), discoveredRepoA)
	require.ErrorContains(t, err, `duplicate "kid"`)
}

func TestConfiguredKeyStillOverridesDiscoveredKey(t *testing.T) {
	a, err := New(t.Context(), WithFS(apkfs.NewMemFS()))
	require.NoError(t, err)

	require.NoError(t, a.addDiscoveredKey(Key{ID: sharedKeyName, Bytes: []byte("discovered")}, false))
	a.addkey(Key{ID: sharedKeyName, Bytes: []byte("configured")})
	require.Equal(t, []byte("configured"), a.keyringSnapshot()[sharedKeyName])
}
