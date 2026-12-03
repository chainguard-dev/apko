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
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/chainguard-dev/clog"
	"github.com/stretchr/testify/require"

	"chainguard.dev/apko/pkg/apk/auth"
	apkfs "chainguard.dev/apko/pkg/apk/fs"
)

// secret is the password used in every credentialed URL below. No log line
// or error may contain it.
const secret = "SUPERSECRET"

// credentialedRepo is a repository URL with HTTP basic-auth credentials.
// Port 1 is never listening, so anything that tries to reach it fails fast.
const credentialedRepo = "https://apkuser:" + secret + "@127.0.0.1:1/os"

func captureLogs(level slog.Level) (context.Context, *bytes.Buffer) {
	var buf bytes.Buffer
	h := slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: level})
	return clog.WithLogger(context.Background(), clog.New(h)), &buf
}

func requireNoSecret(t *testing.T, what, s string) {
	t.Helper()
	require.NotContains(t, s, secret, "%s leaked credentials: %s", what, s)
}

func TestRedactRepository(t *testing.T) {
	for _, tc := range []struct {
		name, in, want string
	}{{
		name: "plain URL",
		in:   "https://user:" + secret + "@example.com/os",
		want: "https://user:xxxxx@example.com/os",
	}, {
		name: "tagged URL",
		in:   "@local https://user:" + secret + "@example.com/os",
		want: "@local https://user:xxxxx@example.com/os",
	}, {
		name: "URL that does not parse",
		in:   "https://user:" + secret + "%zz@example.com/os",
		want: "https://xxxxx@example.com/os",
	}, {
		name: "password with unescaped slash",
		in:   "https://user:pa/" + secret + "@example.com/os",
		want: "https://xxxxx@example.com/os",
	}, {
		name: "password with unescaped question mark",
		in:   "https://user:pa?" + secret + "@example.com/os",
		want: "https://xxxxx@example.com/os",
	}, {
		name: "password with unescaped hash",
		in:   "https://user:pa#" + secret + "@example.com/os",
		want: "https://xxxxx@example.com/os",
	}, {
		name: "tagged URL with unescaped slash in password",
		in:   "@local https://user:pa/" + secret + "@example.com/os",
		want: "@local https://xxxxx@example.com/os",
	}, {
		name: "no credentials",
		in:   "https://example.com/os",
		want: "https://example.com/os",
	}, {
		name: "local path",
		in:   "/var/lib/repo",
		want: "/var/lib/repo",
	}} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, RedactRepository(tc.in))
		})
	}
}

func TestSetRepositoriesRedactsCredentials(t *testing.T) {
	ctx, logs := captureLogs(slog.LevelDebug)
	src := apkfs.NewMemFS()
	a, err := New(ctx, WithFS(src), WithIgnoreMknodErrors(ignoreMknodErrors))
	require.NoError(t, err)
	require.NoError(t, src.MkdirAll("etc/apk", 0o755))

	require.NoError(t, a.SetRepositories(ctx, []string{credentialedRepo, "@tag " + credentialedRepo}))
	require.Contains(t, logs.String(), "setting apk repositories")
	requireNoSecret(t, "SetRepositories", logs.String())

	// The repositories file itself must still hold the credentials apk needs.
	written, err := src.ReadFile("etc/apk/repositories")
	require.NoError(t, err)
	require.Contains(t, string(written), secret)
}

func TestWriteRuntimeRepositoriesRedactsCredentials(t *testing.T) {
	ctx, logs := captureLogs(slog.LevelDebug)
	src := apkfs.NewMemFS()
	a, err := New(ctx, WithFS(src), WithIgnoreMknodErrors(ignoreMknodErrors))
	require.NoError(t, err)
	require.NoError(t, src.MkdirAll("etc/apk", 0o755))

	require.NoError(t, a.WriteRuntimeRepositories(ctx, []string{credentialedRepo, "@tag " + credentialedRepo}))
	require.Contains(t, logs.String(), "writing runtime apk repositories")
	requireNoSecret(t, "WriteRuntimeRepositories", logs.String())

	// The repositories file itself must still hold the credentials apk needs.
	written, err := src.ReadFile("etc/apk/repositories")
	require.NoError(t, err)
	require.Contains(t, string(written), secret)
}

func TestInitRuntimeOnlyKeysRedactsCredentials(t *testing.T) {
	a, _, err := testGetTestAPK()
	require.NoError(t, err)

	// Key discovery rejects URLs with user info, so this warns on every call.
	ctx, logs := captureLogs(slog.LevelInfo)
	require.NoError(t, a.InitRuntimeOnlyKeys(ctx, credentialedRepo))
	require.Contains(t, logs.String(), "key discovery for runtime-only repository")
	requireNoSecret(t, "InitRuntimeOnlyKeys", logs.String())
}

func TestFetchChainguardKeysRedactsCredentials(t *testing.T) {
	a, _, err := testGetTestAPK()
	require.NoError(t, err)

	ctx, logs := captureLogs(slog.LevelDebug)
	require.NoError(t, a.fetchChainguardKeys(ctx, false, credentialedRepo))
	require.Contains(t, logs.String(), "ignoring missing keys")
	requireNoSecret(t, "fetchChainguardKeys", logs.String())
}

// unavailableServer answers every request with 503 and returns its URL with
// credentials added. With a body, the range-retry transport turns the
// response into an error; without one, the caller sees the status itself.
func unavailableServer(t *testing.T, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return strings.Replace(srv.URL, "http://", "http://apkuser:"+secret+"@", 1)
}

func TestFetchPackageErrorRedactsCredentials(t *testing.T) {
	d := newDefaultPackageGetter(http.DefaultClient, nil, auth.DefaultAuthenticators)

	t.Run("status error", func(t *testing.T) {
		base := unavailableServer(t, "")
		_, err := d.fetchPackage(context.Background(), NewFetchablePackage("foo", base+"/x86_64/foo-1.0-r0.apk"))
		var statusErr *httpStatusError
		require.True(t, errors.As(err, &statusErr), "want httpStatusError, got %v", err)
		requireNoSecret(t, "httpStatusError", err.Error())
	})

	t.Run("transport error", func(t *testing.T) {
		base := unavailableServer(t, "unavailable")
		_, err := d.fetchPackage(context.Background(), NewFetchablePackage("foo", base+"/x86_64/foo-1.0-r0.apk"))
		require.Error(t, err)
		requireNoSecret(t, "fetchPackage", err.Error())
	})
}

func TestRangeRetryTransportErrorRedactsCredentials(t *testing.T) {
	base := unavailableServer(t, "unavailable")
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, base+"/x86_64/APKINDEX.tar.gz", nil)
	require.NoError(t, err)

	resp, err := NewRangeRetryTransport(http.DefaultTransport).RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
	}
	require.Error(t, err)
	requireNoSecret(t, "rangeRetryTransport", err.Error())
}

func TestFetchKeyBytesErrorRedactsCredentials(t *testing.T) {
	base := unavailableServer(t, "")
	_, err := FetchKeyBytes(context.Background(), http.DefaultClient, nil, base+"/key.rsa.pub")
	require.Error(t, err)
	requireNoSecret(t, "FetchKeyBytes", err.Error())
}

func TestAlpineKeyFetchErrorRedactsCredentials(t *testing.T) {
	err := &AlpineKeyFetchError{Repository: credentialedRepo, Version: "3.20", Err: errors.New("boom")}
	requireNoSecret(t, "AlpineKeyFetchError", err.Error())
}

func TestPackageRefsRedactsCredentials(t *testing.T) {
	repo := &RepositoryWithIndex{Repository: &Repository{URI: credentialedRepo + "/x86_64"}}
	pkg := NewRepositoryPackage(&Package{Name: "foo", Version: "1.0-r0"}, repo)
	requireNoSecret(t, "packageRefs", strings.Join(packageRefs([]*RepositoryPackage{pkg}), "\n"))
}
