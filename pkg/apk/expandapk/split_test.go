package expandapk

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"os"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"chainguard.dev/apko/pkg/limitio"
)

func TestSplit(t *testing.T) {
	file := "testdata/hello-wolfi-2.12.1-r0.apk"

	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	parts, err := Split(f)
	if err != nil {
		t.Fatal(err)
	}

	if got, want := len(parts), 3; got != want {
		t.Fatalf("len(Split()): %d != %d", got, want)
	}

	f2, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f2.Close()

	exp, err := ExpandApk(context.Background(), f2, "")
	if err != nil {
		t.Fatal(err)
	}
	defer exp.Close()

	checks := []string{exp.SignatureFile, exp.ControlFile, exp.PackageFile}

	for i, part := range parts {
		check, err := os.Open(checks[i])
		if err != nil {
			t.Fatal(err)
		}
		defer check.Close()

		want, err := io.ReadAll(check)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(part)
		if err != nil {
			t.Fatal(err)
		}

		if !bytes.Equal(got, want) {
			t.Errorf("Split() != ExpandAPK() for part %d (%d, %d)", i, len(got), len(want))
		}
	}
}

// bufioSize is the size of Split's bufio.Reader over its source.
const bufioSize = 4096

func TestSplitRefusesPaddedSection(t *testing.T) {
	const callerLimit = 64 << 10

	signature := storedGzip(signatureTar(t, randomBytes(256)), 65535, 0)
	control := storedGzip(randomBytes(1024), 65535, 0)
	data := gzipStream(t, randomBytes(1024), gzip.DefaultCompression)

	for _, tc := range []struct {
		name     string
		sections [][]byte
		opts     []Option
		// refused is the index of the refused section in sections.
		refused int
		// limit is the decompressed limit for the refused section.
		limit int64
	}{{
		name:     "control section",
		sections: [][]byte{signature, storedGzip(randomBytes(1024), 65535, paddingPast(DefaultMaxControlSize)), data},
		refused:  1,
		limit:    DefaultMaxControlSize,
	}, {
		name:     "signature section",
		sections: [][]byte{storedGzip(signatureTar(t, randomBytes(256)), 65535, paddingPast(DefaultMaxControlSize)), control, data},
		refused:  0,
		limit:    DefaultMaxControlSize,
	}, {
		name:     "control section with a caller-supplied limit",
		sections: [][]byte{signature, storedGzip(randomBytes(1024), 65535, paddingPast(callerLimit)), data},
		opts:     []Option{WithMaxControlSize(callerLimit)},
		refused:  1,
		limit:    callerLimit,
	}} {
		t.Run(tc.name, func(t *testing.T) {
			apk := bytes.Join(tc.sections, nil)
			src := &countingReader{r: bytes.NewReader(apk)}

			parts, err := SplitWithOptions(src, tc.opts...)
			if err == nil {
				t.Fatalf("SplitWithOptions(): got %d parts, want an error", len(parts))
			}
			got, ok := errors.AsType[*limitio.SizeLimitExceededError](err)
			if !ok {
				t.Fatalf("SplitWithOptions(): got %v, want a *limitio.SizeLimitExceededError", err)
			}
			want := &limitio.SizeLimitExceededError{Limit: maxCompressedSectionSize(tc.limit)}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("SplitWithOptions() error (-want +got):\n%s", diff)
			}

			offset := int64(len(bytes.Join(tc.sections[:tc.refused], nil)))
			if maxRead := offset + want.Limit + bufioSize; src.n > maxRead {
				t.Errorf("SplitWithOptions() read %d of %d bytes, want at most %d", src.n, len(apk), maxRead)
			}
		})
	}
}

func TestSplitAcceptsSectionAtLimit(t *testing.T) {
	const callerLimit = 64 << 10

	signature := storedGzip(signatureTar(t, randomBytes(256)), 65535, 0)
	control := storedGzip(randomBytes(1024), 65535, 0)
	data := gzipStream(t, randomBytes(1024), gzip.DefaultCompression)

	// zlib at memLevel 1 ends a deflate block every 127 bytes, so it stores
	// incompressible data with 5 bytes of overhead per 127.
	for _, tc := range []struct {
		name     string
		sections [][]byte
		opts     []Option
	}{{
		name:     "control section in 127-byte stored blocks",
		sections: [][]byte{signature, storedGzip(randomBytes(DefaultMaxControlSize), 127, 0), data},
	}, {
		name:     "control section from gzip.BestCompression",
		sections: [][]byte{signature, gzipStream(t, randomBytes(DefaultMaxControlSize), gzip.BestCompression), data},
	}, {
		name:     "signature section in 127-byte stored blocks",
		sections: [][]byte{storedGzip(signatureTar(t, randomBytes(DefaultMaxControlSize)), 127, 0), control, data},
	}, {
		name:     "control section in 127-byte stored blocks with a caller-supplied limit",
		sections: [][]byte{signature, storedGzip(randomBytes(callerLimit), 127, 0), data},
		opts:     []Option{WithMaxControlSize(callerLimit)},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			parts, err := SplitWithOptions(bytes.NewReader(bytes.Join(tc.sections, nil)), tc.opts...)
			if err != nil {
				t.Fatalf("SplitWithOptions(): %v", err)
			}

			got := make([][]byte, 0, len(parts))
			for _, part := range parts {
				b, err := io.ReadAll(part)
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, b)
			}
			if !slices.EqualFunc(got, tc.sections, bytes.Equal) {
				t.Errorf("SplitWithOptions() part sizes: got = %v, want = %v", lengths(got), lengths(tc.sections))
			}
		})
	}
}

// defaultSectionBound is the compressed bound for DefaultMaxControlSize.
const defaultSectionBound = 11207706

func TestSplitSectionAtBound(t *testing.T) {
	signature := storedGzip(signatureTar(t, randomBytes(256)), 65535, 0)
	control := storedGzip(randomBytes(1024), 65535, 0)
	data := gzipStream(t, randomBytes(1024), gzip.DefaultCompression)
	refused := &limitio.SizeLimitExceededError{Limit: defaultSectionBound}

	// A section of defaultSectionBound+4 bytes reaches the bound inside its
	// 8-byte gzip trailer. Split reads the trailer of a section at the
	// decompressed limit only when it checks for data past that limit.
	for _, tc := range []struct {
		name     string
		sections [][]byte
		opts     []Option
		// wantErr is nil when Split accepts the APK.
		wantErr *limitio.SizeLimitExceededError
	}{{
		name:     "control section at the bound",
		sections: [][]byte{signature, sizedGzip(randomBytes(1024), defaultSectionBound), data},
	}, {
		name:     "control section one byte over the bound",
		sections: [][]byte{signature, sizedGzip(randomBytes(1024), defaultSectionBound+1), data},
		wantErr:  refused,
	}, {
		name:     "control section at the decompressed limit and the bound",
		sections: [][]byte{signature, sizedGzip(randomBytes(DefaultMaxControlSize), defaultSectionBound), data},
	}, {
		name:     "control section at the decompressed limit with the bound inside its trailer",
		sections: [][]byte{signature, sizedGzip(randomBytes(DefaultMaxControlSize), defaultSectionBound+4), data},
		wantErr:  refused,
	}, {
		name:     "signature section at the decompressed limit and the bound",
		sections: [][]byte{sizedGzip(signatureTar(t, randomBytes(DefaultMaxControlSize)), defaultSectionBound), control, data},
	}, {
		name:     "signature section at the decompressed limit with the bound inside its trailer",
		sections: [][]byte{sizedGzip(signatureTar(t, randomBytes(DefaultMaxControlSize)), defaultSectionBound+4), control, data},
		wantErr:  refused,
	}, {
		// A limit of 0 would give a bound of 66586 bytes.
		name:     "control section of 100000 bytes with no limit",
		sections: [][]byte{signature, sizedGzip(randomBytes(1024), 100000), data},
		opts:     []Option{WithMaxControlSize(-1)},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			parts, err := SplitWithOptions(bytes.NewReader(bytes.Join(tc.sections, nil)), tc.opts...)
			if tc.wantErr != nil {
				got, ok := errors.AsType[*limitio.SizeLimitExceededError](err)
				if !ok {
					t.Fatalf("SplitWithOptions(): got %d parts and error %v, want a *limitio.SizeLimitExceededError", len(parts), err)
				}
				if diff := cmp.Diff(tc.wantErr, got); diff != "" {
					t.Errorf("SplitWithOptions() error (-want +got):\n%s", diff)
				}
				return
			}
			if err != nil {
				t.Fatalf("SplitWithOptions(): %v", err)
			}

			got := make([][]byte, 0, len(parts))
			for _, part := range parts {
				b, err := io.ReadAll(part)
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, b)
			}
			if !slices.EqualFunc(got, tc.sections, bytes.Equal) {
				t.Errorf("SplitWithOptions() part sizes: got = %v, want = %v", lengths(got), lengths(tc.sections))
			}
		})
	}
}

// storedGzip returns data as a gzip stream of deflate stored blocks of at most
// blockSize bytes, followed by padding empty stored blocks. gzip.Writer.Flush
// writes the same 5-byte empty block, which decompresses to nothing.
func storedGzip(data []byte, blockSize, padding int) []byte {
	return storedGzipWithExtra(data, blockSize, padding, nil)
}

// sizedGzip returns data as a gzip stream of 65535-byte stored blocks that is
// exactly size bytes long. Empty stored blocks and an FEXTRA field pad the
// stream to size.
func sizedGzip(data []byte, size int64) []byte {
	// FEXTRA adds a 2-byte length before its data.
	pad := size - int64(len(storedGzip(data, 65535, 0))) - 2
	return storedGzipWithExtra(data, 65535, int(pad/5), make([]byte, pad%5))
}

// storedGzipWithExtra is storedGzip with an FEXTRA field of extra in the gzip
// header, unless extra is nil.
func storedGzipWithExtra(data []byte, blockSize, padding int, extra []byte) []byte {
	var flags byte
	if extra != nil {
		flags = 4
	}

	var b bytes.Buffer
	b.Write([]byte{0x1f, 0x8b, 8, flags, 0, 0, 0, 0, 0, 0xff})
	if extra != nil {
		b.Write(binary.LittleEndian.AppendUint16(nil, uint16(len(extra))))
		b.Write(extra)
	}

	for chunk := range slices.Chunk(data, blockSize) {
		writeStoredBlock(&b, chunk, false)
	}
	for range padding {
		writeStoredBlock(&b, nil, false)
	}
	writeStoredBlock(&b, nil, true)

	b.Write(binary.LittleEndian.AppendUint32(nil, crc32.ChecksumIEEE(data)))
	b.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(data))))
	return b.Bytes()
}

// writeStoredBlock writes a deflate stored block after a byte-aligned block, so
// its three header bits take a whole byte.
func writeStoredBlock(b *bytes.Buffer, data []byte, final bool) {
	var header byte
	if final {
		header = 1
	}
	n := uint16(len(data))

	b.WriteByte(header)
	b.Write(binary.LittleEndian.AppendUint16(binary.LittleEndian.AppendUint16(nil, n), ^n))
	b.Write(data)
}

// paddingPast returns a count of empty stored blocks whose total size exceeds
// twice limit plus 128 KiB. That size is past the compressed bound for limit,
// and for a limit of 64 KiB it is well short of the default bound.
func paddingPast(limit int64) int {
	return int((2*limit+128<<10)/5) + 1
}

// signatureTar returns a signature section's tar, which has no end-of-archive
// blocks in an APK.
func signatureTar(t *testing.T, body []byte) []byte {
	t.Helper()

	return tarFile(t, ".SIGN.RSA256.test.rsa.pub", body)
}

// tarFile returns a tar of one regular file, with no end-of-archive blocks.
func tarFile(t *testing.T, name string, body []byte) []byte {
	t.Helper()

	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Flush(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func gzipStream(t *testing.T, data []byte, level int) []byte {
	t.Helper()

	var b bytes.Buffer
	gz, err := gzip.NewWriterLevel(&b, level)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gz.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// randomBytes returns n incompressible bytes from a fixed seed.
func randomBytes(n int64) []byte {
	b := make([]byte, n)
	_, _ = rand.NewChaCha8([32]byte{}).Read(b)
	return b
}

func lengths(parts [][]byte) []int {
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		out = append(out, len(p))
	}
	return out
}

// countingReader counts the bytes read from r.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
