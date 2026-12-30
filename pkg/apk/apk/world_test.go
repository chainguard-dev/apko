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
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	apkfs "chainguard.dev/apko/pkg/apk/fs"
)

func TestGetWorld(t *testing.T) {
	src := apkfs.NewMemFS()
	err := src.MkdirAll("etc/apk", 0o755)
	require.NoError(t, err, "unable to mkdir /etc/apk")
	packages := []string{"package1", "package2", "package3"}
	err = src.WriteFile(worldFilePath, []byte(strings.Join(packages, "\n")), 0o644)
	require.NoError(t, err, "unable to write world file")
	a, err := New(t.Context(), WithFS(src), WithIgnoreMknodErrors(ignoreMknodErrors))
	require.NoError(t, err, "unable to create APK")
	pkgs, err := a.GetWorld()
	require.NoError(t, err, "unable to get world packages")
	require.Equal(t, strings.Join(packages, " "), strings.Join(pkgs, " "), "expected packages %v, got %v", packages, pkgs)
}

func TestWorldRepositoryTags(t *testing.T) {
	src := apkfs.NewMemFS()
	require.NoError(t, src.MkdirAll("etc/apk", 0o755))
	a, err := New(t.Context(), WithFS(src), WithIgnoreMknodErrors(ignoreMknodErrors))
	require.NoError(t, err)

	input := []string{"foo=1.0-r0@local", "bar@edge", "baz@my-repo>=2", "lib~3@edge", "plain=1"}
	require.NoError(t, a.SetWorld(t.Context(), input))
	require.Equal(t, "foo=1.0-r0@local", input[0])

	want := "bar@edge\nbaz@my-repo>=2\nfoo@local=1.0-r0\nlib@edge~3\nplain=1\n"
	for range 2 {
		data, err := src.ReadFile(worldFilePath)
		require.NoError(t, err)
		require.Equal(t, want, string(data))
		world, err := a.GetWorld()
		require.NoError(t, err)
		require.Equal(t, []string{"bar@edge", "baz>=2@my-repo", "foo=1.0-r0@local", "lib~3@edge", "plain=1"}, world)
		require.NoError(t, a.SetWorld(t.Context(), world))
	}
}
