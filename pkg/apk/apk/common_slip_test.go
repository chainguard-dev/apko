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
	"path/filepath"
	"testing"
)

func TestSanitizeArchivePathAndCacheEtagContainment(t *testing.T) {
	t.Run("sanitizeArchivePath rejects sibling prefix escape", func(t *testing.T) {
		for _, tc := range []struct{ dir, entry string }{
			{"/tmp/root", "../root-evil/pwn"},
			{"usr/bin", "../bin-evil/sh"},
			{"usr/bin", ".."},
		} {
			if got, err := sanitizeArchivePath(tc.dir, tc.entry); err == nil {
				t.Fatalf("sanitizeArchivePath(%q, %q) allowed escape: %q", tc.dir, tc.entry, got)
			}
		}
	})

	t.Run("sanitizeArchivePath allows valid entries", func(t *testing.T) {
		for _, tc := range []struct{ dir, entry, want string }{
			{"usr/bin", "busybox", filepath.Join("usr/bin", "busybox")},
			{"/", "etc/passwd", filepath.Join("/", "etc/passwd")},
			{"", "top.txt", "top.txt"},
		} {
			got, err := sanitizeArchivePath(tc.dir, tc.entry)
			if err != nil || got != tc.want {
				t.Fatalf("sanitizeArchivePath(%q, %q) = (%q, %v), want (%q, nil)", tc.dir, tc.entry, got, err, tc.want)
			}
		}
	})

	t.Run("cacheFileFromEtag rejects sibling prefix escape", func(t *testing.T) {
		if got, err := cacheFileFromEtag("/tmp/cache/pkg.apk", "../cache-evil/pwn"); err == nil {
			t.Fatalf("cacheFileFromEtag allowed sibling prefix escape: %q", got)
		}
		if got, err := cacheFileFromEtag("relative/cache/pkg.apk", "../cache-evil/pwn"); err == nil {
			t.Fatalf("cacheFileFromEtag allowed relative sibling prefix escape: %q", got)
		}
		if _, err := cacheFileFromEtag("/tmp/cache/pkg.apk", "ABC123"); err != nil {
			t.Fatalf("cacheFileFromEtag rejected valid etag: %v", err)
		}
	})
}
