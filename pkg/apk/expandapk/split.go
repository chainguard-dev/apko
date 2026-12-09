package expandapk

import (
	"archive/tar"
	"bufio"
	"bytes"
	"cmp"
	"fmt"
	"io"
	"strings"

	"github.com/klauspost/compress/gzip"

	"chainguard.dev/apko/pkg/limitio"
)

// Split takes an APK reader and splits it into its constituent parts.
//
// If the length of the returned slice is 3, the first part is the signature section.
// If the length of the returned slice is 2, the first part is the control section.
// The last part is the data section.
//
// These values are the compressed gzip streams, and should be decompressed before use.
//
// The signature and control sections are buffered in memory, while the data section is streamed
// from the input reader.
//
// Split returns a *limitio.SizeLimitExceededError when a signature or control section
// decompresses to more than the control size limit, or when its compressed size exceeds
// that limit plus the overhead of deflate and gzip.
func Split(source io.Reader) ([]io.Reader, error) {
	return SplitWithOptions(source)
}

// SplitWithOptions is like Split but accepts functional options to configure
// size limits for APK sections.
func SplitWithOptions(source io.Reader, opts ...Option) ([]io.Reader, error) {
	options := DefaultOptions()
	for _, opt := range opts {
		if err := opt(options); err != nil {
			return nil, fmt.Errorf("applying option: %w", err)
		}
	}

	return splitWithOptions(source, options)
}

func splitWithOptions(source io.Reader, options *Options) ([]io.Reader, error) {
	parts := []io.Reader{}

	br := bufio.NewReader(source)

	buf := bytes.Buffer{}
	tee := &teeByteReader{
		r:   br,
		w:   &buf,
		max: maxCompressedSectionSize(cmp.Or(options.MaxControlSize, DefaultMaxControlSize)),
	}

	gzi, err := gzip.NewReader(tee)
	if err != nil {
		return nil, fmt.Errorf("creating gzip reader: %w", err)
	}
	gzi.Multistream(false)

	tr := tar.NewReader(gzi)
	hdr, err := tr.Next()
	if err != nil {
		return nil, fmt.Errorf("reading first tar header: %w", err)
	}

	// Handle optional signature section.
	if strings.HasPrefix(hdr.Name, ".SIGN.") {
		if _, err := io.Copy(io.Discard, limitio.NewLimitedReaderWithDefault(gzi, options.MaxControlSize, DefaultMaxControlSize)); err != nil {
			return nil, fmt.Errorf("copying signature stream: %w", err)
		}
		if err := tee.errIfRefused(); err != nil {
			return nil, fmt.Errorf("copying signature stream: %w", err)
		}

		parts = append(parts, bytes.NewReader(buf.Bytes()))

		// Use a new buffer for the control section.
		buf = bytes.Buffer{}
		tee.w = &buf

		if err := gzi.Reset(tee); err != nil {
			return nil, fmt.Errorf("resetting gzip reader after signature: %w", err)
		}
		gzi.Multistream(false)
	}

	// There should always be a control section.
	if _, err := io.Copy(io.Discard, limitio.NewLimitedReaderWithDefault(gzi, options.MaxControlSize, DefaultMaxControlSize)); err != nil {
		return nil, fmt.Errorf("copying control stream: %w", err)
	}

	parts = append(parts, bytes.NewReader(buf.Bytes()))

	if err := gzi.Close(); err != nil {
		return nil, fmt.Errorf("closing gzip reader: %w", err)
	}
	if err := tee.errIfRefused(); err != nil {
		return nil, fmt.Errorf("copying control stream: %w", err)
	}

	// And the rest is the data section.
	dataReader := limitio.NewLimitedReaderWithDefault(br, options.MaxDataSize, DefaultMaxDataSize)
	parts = append(parts, dataReader)

	return parts, nil
}

// maxGzipHeaderSize is the largest gzip header size for the gzip reader: 10
// fixed bytes, FEXTRA's 2-byte length and up to 65535 bytes of data, FNAME and
// FCOMMENT of up to 512 bytes each including the NUL (the reader refuses longer
// ones), and FHCRC's 2 bytes.
const maxGzipHeaderSize = 10 + 2 + 65535 + 512 + 512 + 2

// gzipTrailerSize is the size of a gzip stream's trailer: its CRC-32 and ISIZE
// fields.
const gzipTrailerSize = 8

// maxCompressedSectionSize returns the limit on the compressed size of a
// signature or control section, given limit on its decompressed size, or -1
// for no limit.
//
// An encoder writes incompressible data as stored blocks, each with a 5-byte
// header. A stored block can contain 65535 bytes, but encoders end blocks
// sooner: zlib ends one every 16383 bytes by default and every 127 bytes at
// memLevel 1, which adds 3.9%. limit/16 (6.25%) covers that, 5 more bytes
// cover the final block, and the largest gzip header and the trailer come on
// top. Split reads a signature section's first tar header before it applies
// limit. In a real APK that header is under 2 KiB, and the gzip header
// allowance covers it.
func maxCompressedSectionSize(limit int64) int64 {
	if limit == -1 {
		return -1
	}

	limit = max(limit, 0)
	bound := limit + limit/16 + 5 + maxGzipHeaderSize + gzipTrailerSize
	if bound < limit {
		// The bound overflows int64, which no section can reach.
		return -1
	}

	return bound
}

// like io.TeeReader but also implements io.ByteReader for gzip.
//
// From gzip.Reader.Multistream:
//
// > If the underlying reader implements io.ByteReader,
// > it will be left positioned just after the gzip stream.
type teeByteReader struct {
	r interface {
		io.Reader
		io.ByteReader
	}

	w *bytes.Buffer

	// max limits the size of w, or is -1 for no limit. Reads ask the source
	// for no more than the room left in w, so w never grows past max.
	max int64

	// refused is true once a read has failed because w was full.
	refused bool
}

// room returns how many more bytes w may take, or -1 for no limit.
func (t *teeByteReader) room() int64 {
	if t.max == -1 {
		return -1
	}

	return t.max - int64(t.w.Len())
}

func (t *teeByteReader) refuse() error {
	t.refused = true
	return t.errFull()
}

func (t *teeByteReader) errFull() error {
	return fmt.Errorf("buffering compressed section: %w", &limitio.SizeLimitExceededError{Limit: t.max})
}

// errIfRefused returns errFull's error if t has refused a read.
//
// A refused read does not always reach the caller as an error. When a section
// decompresses to exactly its limit, limitio reads its gzip trailer while
// checking for more data and discards that read's error, and gzip.Reader.Close
// returns nil once deflate has ended. Check this after each section.
func (t *teeByteReader) errIfRefused() error {
	if !t.refused {
		return nil
	}

	return t.errFull()
}

func (t *teeByteReader) ReadByte() (byte, error) {
	if t.room() == 0 {
		return 0, t.refuse()
	}

	c, err := t.r.ReadByte()
	if err := t.w.WriteByte(c); err != nil {
		return c, err
	}
	return c, err
}

func (t *teeByteReader) Read(p []byte) (int, error) {
	room := t.room()
	if room == 0 {
		return 0, t.refuse()
	}
	if room > 0 {
		p = p[:min(int64(len(p)), room)]
	}

	n, err := t.r.Read(p)
	if n > 0 {
		if n, err := t.w.Write(p[:n]); err != nil {
			return n, err
		}
	}
	return n, err
}
