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
	"runtime"
	"sync"
	"weak"
)

// Repository indexes overlap heavily: consecutive generations of one index
// share almost all of their packages, and indexes of related repositories
// carry large common subsets. Interning parsed packages lets all of them
// share a single Package per distinct package instead of a copy per index.
//
// Packages are interned by the exact text of the index record they were
// parsed from. A record seen before is not parsed again, and two records
// share a Package only when they are byte for byte identical, so a crafted
// index cannot donate any part of its records to another repository's
// packages. Entries hold weak pointers, so the table pins no Package, and an
// entry is removed once its Package has been collected.
//
// Sharing requires that packages parsed from repository indexes are never
// mutated; they are treated as immutable everywhere.
var packageInterner = struct {
	sync.Mutex
	m map[string]weak.Pointer[Package]
}{m: map[string]weak.Pointer[Package]{}}

// internedIndexRecord returns the Package for record, one stanza of an
// APKINDEX as handed out by parsePackageIndex: the live Package parsed from
// an identical record if there is one, or else a newly parsed Package that
// later identical records will share.
func internedIndexRecord(record []byte) (*Package, error) {
	packageInterner.Lock()
	wp, ok := packageInterner.m[string(record)]
	packageInterner.Unlock()
	if ok {
		if pkg := wp.Value(); pkg != nil {
			return pkg, nil
		}
	}

	// The Package's strings point into key, so the table key costs no
	// memory beyond what the Package already holds.
	key := string(record)
	pkg, err := parseIndexRecordString(key)
	if err != nil || pkg.Name == "" {
		return pkg, err
	}

	packageInterner.Lock()
	defer packageInterner.Unlock()
	if wp, ok := packageInterner.m[key]; ok {
		// Another parse of the same record may have won the race.
		if canonical := wp.Value(); canonical != nil {
			return canonical, nil
		}
	}
	packageInterner.m[key] = weak.Make(pkg)
	runtime.AddCleanup(pkg, forgetIndexRecord, key)
	return pkg, nil
}

// forgetIndexRecord removes the entry for record once its Package has been
// collected, unless the record has since been interned again.
func forgetIndexRecord(record string) {
	packageInterner.Lock()
	defer packageInterner.Unlock()
	if wp, ok := packageInterner.m[record]; ok && wp.Value() == nil {
		delete(packageInterner.m, record)
	}
}
