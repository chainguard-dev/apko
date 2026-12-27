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
	"testing"

	"chainguard.dev/apko/pkg/apk/fs"
)

// UpdateLDSOCache is exported for tools that change an existing root; it must
// leave a root without ld.so.conf alone and otherwise write the cache.
func TestUpdateLDSOCacheExported(t *testing.T) {
	fsys := fs.NewMemFS()
	if err := UpdateLDSOCache(t.Context(), fsys); err != nil {
		t.Fatalf("no ld.so.conf should be a no-op: %v", err)
	}
	if _, err := fsys.Stat("etc/ld.so.cache"); err == nil {
		t.Fatal("cache written without ld.so.conf")
	}

	for _, d := range []string{"etc", "usr/lib"} {
		if err := fsys.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := fsys.WriteFile("etc/ld.so.conf", []byte("/usr/lib\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fsys.WriteFile("usr/lib/libfoo.so.1", []byte("\x7fELF"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := UpdateLDSOCache(t.Context(), fsys); err != nil {
		t.Fatal(err)
	}
	if _, err := fsys.Stat("etc/ld.so.cache"); err != nil {
		t.Fatalf("cache not written: %v", err)
	}
}
