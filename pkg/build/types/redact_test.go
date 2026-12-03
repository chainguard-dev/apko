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

package types

import (
	"bytes"
	"context"
	"log/slog"
	"testing"

	"github.com/chainguard-dev/clog"
	"github.com/stretchr/testify/require"
)

func TestSummarizeRedactsRepositoryCredentials(t *testing.T) {
	const secret = "SUPERSECRET"
	repo := "https://apkuser:" + secret + "@repo.example.com/os"

	var buf bytes.Buffer
	ctx := clog.WithLogger(context.Background(), clog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))

	ic := ImageConfiguration{}
	ic.Contents.BuildRepositories = []string{repo}
	ic.Contents.RuntimeOnlyRepositories = []string{"@runtime " + repo}
	ic.Contents.Repositories = []string{repo, "https://apkuser:" + secret + "%zz@repo.example.com/os"}
	ic.Contents.Keyring = []string{repo + "/key.rsa.pub", "/etc/apk/keys/my key.rsa.pub"}
	ic.Summarize(ctx)

	out := buf.String()
	require.Contains(t, out, "repositories:")
	require.Contains(t, out, "https://apkuser:xxxxx@repo.example.com/os")
	require.NotContains(t, out, secret)

	// Keyring entries are not repositories: a path with a space is logged
	// the way MarshalYAML writes it, not replaced with a placeholder.
	require.Contains(t, out, "/etc/apk/keys/my%20key.rsa.pub")

	// Summarize must not change the configuration it logs.
	require.Equal(t, repo, ic.Contents.Repositories[0])
}
