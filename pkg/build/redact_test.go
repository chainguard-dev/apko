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

package build_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/chainguard-dev/clog"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"gopkg.in/yaml.v3"

	"chainguard.dev/apko/pkg/apk/fs"
	"chainguard.dev/apko/pkg/build"
	"chainguard.dev/apko/pkg/build/types"
)

// redactSecret is the password in every credentialed URL below. No log line
// or error from a build may contain it.
const redactSecret = "SUPERSECRET"

// credentialedBuild serves testdata/packages and returns a build whose
// repository, runtime-only repository and keyring URLs all carry
// redactSecret, with a context that logs everything at debug level into the
// returned buffer. failPackages makes every .apk download return 503, so the
// build goes through the fetch retry and error paths.
func credentialedBuild(t *testing.T, failPackages bool) (context.Context, *build.Context, *bytes.Buffer) {
	t.Helper()

	files := http.FileServer(http.Dir("testdata/packages"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failPackages && strings.HasSuffix(r.URL.Path, ".apk") {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		files.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	repo := strings.Replace(srv.URL, "http://", "http://apkuser:"+redactSecret+"@", 1)

	var logs bytes.Buffer
	h := slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})
	ctx := clog.WithLogger(context.Background(), clog.New(h))

	bc, err := build.New(ctx, fs.NewMemFS(), withIsolatedDirs(t,
		build.WithImageConfiguration(types.ImageConfiguration{
			Contents: types.ImageContents{
				Repositories:            []string{repo},
				RuntimeOnlyRepositories: []string{repo + "/runtime-only"},
				Keyring:                 []string{repo + "/melange.rsa.pub"},
				Packages:                []string{"pretend-baselayout"},
			},
			Archs: types.ParseArchitectures([]string{"amd64"}),
		}),
	)...)
	require.NoError(t, err)
	requireNoRedactSecret(t, "build.New", logs.String())

	return ctx, bc, &logs
}

// recordSpans installs a tracer provider that records every span the build
// starts, so tests can check span names and attributes for credentials too.
// Not safe for parallel tests: the tracer provider is global.
func recordSpans(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	rec := tracetest.NewSpanRecorder()
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec)))
	t.Cleanup(func() { otel.SetTracerProvider(prev) })
	return rec
}

// requireNoSecretInSpans checks the name and attributes of every span rec
// recorded.
func requireNoSecretInSpans(t *testing.T, rec *tracetest.SpanRecorder) {
	t.Helper()
	spans := rec.Ended()
	require.NotEmpty(t, spans, "no spans recorded")
	for _, s := range spans {
		requireNoRedactSecret(t, "span name", s.Name())
		for _, a := range s.Attributes() {
			requireNoRedactSecret(t, "span attribute "+string(a.Key), a.Value.String())
		}
	}
}

func requireNoRedactSecret(t *testing.T, what, s string) {
	t.Helper()
	require.NotContains(t, s, redactSecret, "%s leaked credentials: %s", what, s)
}

// TestBuildDoesNotLogCredentials builds an image end to end with credentialed
// repository and keyring URLs, so a new log line, error or trace span anywhere
// on the build path that prints a raw URL fails here, not only at the call sites
// that have their own tests.
func TestBuildDoesNotLogCredentials(t *testing.T) {
	spans := recordSpans(t)
	ctx, bc, logs := credentialedBuild(t, false)

	bc.Summarize(ctx)
	_, err := bc.BuildLayers(ctx)
	require.NoError(t, err)

	// Make sure the debug and runtime-only paths actually ran.
	require.Contains(t, logs.String(), "writing runtime apk repositories")
	require.Contains(t, logs.String(), "key discovery for runtime-only repository")
	requireNoRedactSecret(t, "BuildLayers", logs.String())
	requireNoSecretInSpans(t, spans)
}

// TestFailedBuildDoesNotLogCredentials covers the fetch retry logs and the
// error a build returns when the repository keeps failing.
func TestFailedBuildDoesNotLogCredentials(t *testing.T) {
	spans := recordSpans(t)
	ctx, bc, logs := credentialedBuild(t, true)

	_, err := bc.BuildLayers(ctx)
	require.Error(t, err)
	require.Contains(t, logs.String(), "retrying request")
	requireNoRedactSecret(t, "BuildLayers error", err.Error())
	requireNoRedactSecret(t, "BuildLayers", logs.String())
	requireNoSecretInSpans(t, spans)
}

// TestUnparseableCredentialedURLsDoNotLeak covers passwords that url.Parse
// rejects, such as base64 tokens with an unescaped "/". Go's parse errors
// quote the URL, and can quote part of the password even in their cause.
func TestUnparseableCredentialedURLsDoNotLeak(t *testing.T) {
	const repo = "https://apkuser:" + redactSecret + "/x@127.0.0.1:1/os"

	for _, tc := range []struct {
		name     string
		contents types.ImageContents
	}{{
		name:     "repository",
		contents: types.ImageContents{Repositories: []string{repo}, Packages: []string{"pretend-baselayout"}},
	}, {
		name:     "runtime-only repository",
		contents: types.ImageContents{RuntimeOnlyRepositories: []string{repo}},
	}, {
		name:     "keyring",
		contents: types.ImageContents{Keyring: []string{repo + "/melange.rsa.pub"}},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			h := slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})
			ctx := clog.WithLogger(context.Background(), clog.New(h))

			ic := types.ImageConfiguration{Contents: tc.contents, Archs: types.ParseArchitectures([]string{"amd64"})}
			bc, err := build.New(ctx, fs.NewMemFS(), withIsolatedDirs(t, build.WithImageConfiguration(ic))...)
			if err == nil {
				bc.Summarize(ctx)
				_, err = bc.BuildLayers(ctx)
			}
			require.Error(t, err)
			requireNoRedactSecret(t, "build error", err.Error())
			requireNoRedactSecret(t, "build", logs.String())

			_, err = yaml.Marshal(ic)
			if err != nil {
				requireNoRedactSecret(t, "yaml.Marshal error", err.Error())
			}
		})
	}
}
