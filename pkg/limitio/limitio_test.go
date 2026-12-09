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

package limitio

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/klauspost/compress/gzip"
)

var errSource = errors.New("source failed")

// failingReader returns err from every Read.
type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }

func TestLimitedReader(t *testing.T) {
	const limit = 16
	data := bytes.Repeat([]byte{'a'}, limit)

	for _, tc := range []struct {
		name    string
		source  io.Reader
		limit   int64
		want    []byte
		wantErr error
	}{{
		name:   "exactly the limit, then the end",
		source: bytes.NewReader(data),
		limit:  limit,
		want:   data,
	}, {
		name:    "exactly the limit, then a source error",
		source:  io.MultiReader(bytes.NewReader(data), failingReader{errSource}),
		limit:   limit,
		want:    data,
		wantErr: errSource,
	}, {
		name:    "under the limit, then a source error",
		source:  io.MultiReader(bytes.NewReader(data[:limit-1]), failingReader{errSource}),
		limit:   limit,
		want:    data[:limit-1],
		wantErr: errSource,
	}, {
		name:    "one byte over the limit",
		source:  bytes.NewReader(append(data, 'b')),
		limit:   limit,
		want:    data,
		wantErr: &SizeLimitExceededError{Limit: limit},
	}, {
		name:   "no limit",
		source: bytes.NewReader(append(data, 'b')),
		limit:  -1,
		want:   append(data, 'b'),
	}} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := io.ReadAll(NewLimitedReader(tc.source, tc.limit))
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("ReadAll() (-want +got):\n%s", diff)
			}

			checkErr(t, err, tc.wantErr)
		})
	}
}

// TestLimitedReaderGzipTrailer reads a gzip stream that decompresses to
// exactly the limit and has a corrupt CRC-32. Flushing before closing puts the
// data and the end of the deflate stream in separate blocks, so the gzip reader
// returns the last bytes without an error and checks the trailer on the next
// read. LimitedReader makes that read to decide whether the limit was
// exceeded.
func TestLimitedReaderGzipTrailer(t *testing.T) {
	const limit = 1 << 10
	data := bytes.Repeat([]byte{'a'}, limit)

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gw.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}

	stream := buf.Bytes()
	// The trailer is the CRC-32 and then the uncompressed size, 4 bytes each.
	stream[len(stream)-8] ^= 0xff

	gr, err := gzip.NewReader(bytes.NewReader(stream))
	if err != nil {
		t.Fatal(err)
	}

	got, err := io.ReadAll(NewLimitedReader(gr, limit))
	if diff := cmp.Diff(data, got); diff != "" {
		t.Errorf("ReadAll() (-want +got):\n%s", diff)
	}

	checkErr(t, err, gzip.ErrChecksum)
}

// checkErr checks that err matches want, or that err is nil when want is.
func checkErr(t *testing.T, err, want error) {
	t.Helper()

	var sizeErr *SizeLimitExceededError
	switch {
	case want == nil:
		if err != nil {
			t.Errorf("ReadAll() error = %v, want nil", err)
		}
	case errors.As(want, &sizeErr):
		got, ok := errors.AsType[*SizeLimitExceededError](err)
		if !ok {
			t.Fatalf("ReadAll() error = %v, want a *SizeLimitExceededError", err)
		}
		if diff := cmp.Diff(sizeErr, got); diff != "" {
			t.Errorf("ReadAll() error (-want +got):\n%s", diff)
		}
	case !errors.Is(err, want):
		t.Errorf("ReadAll() error = %v, want %v", err, want)
	}
}
