// Copyright 2027 Chainguard, Inc.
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
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strconv"

	"golang.org/x/sync/errgroup"

	"chainguard.dev/apko/pkg/build/types"
)

// verityBlockSize is the size of both data and hash blocks. It is EROFS's block
// size too, and the size the spec has consumers assume.
const verityBlockSize = 4096

// verityHashesPerBlock is how many hashes a block of the tree holds.
const verityHashesPerBlock = verityBlockSize / sha256.Size

// appendVerity appends a dm-verity superblock and hash tree (format 1, SHA-256)
// to the EROFS image at path, per §3.5 of the draft erofs/erofs-image-spec, and
// returns the descriptor annotations that locate and authenticate them. The
// layout is what `veritysetup format --hash-offset=<size of the image>` writes.
//
// There is no salt. It would have to be derived from the image to keep builds
// reproducible, which leaves it nothing to protect, and without one a consumer
// needs only the annotations to set the device up.
func appendVerity(path string) (_ map[string]string, err error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	if size == 0 || size%verityBlockSize != 0 {
		return nil, fmt.Errorf("%s has %d bytes, not a positive multiple of %d", path, size, verityBlockSize)
	}

	tree, root, err := verityTree(f, size/verityBlockSize)
	if err != nil {
		return nil, fmt.Errorf("hashing %s: %w", path, err)
	}
	if _, err := f.WriteAt(append(veritySuperblock(size/verityBlockSize, root), tree...), size); err != nil {
		return nil, err
	}
	return map[string]string{
		types.ErofsVerityHashOffsetAnnotation: strconv.FormatInt(size, 10),
		types.ErofsVerityRootDigestAnnotation: "sha256:" + hex.EncodeToString(root[:]),
	}, nil
}

// veritySuperblock returns the block that describes the hash tree after it, in
// the format of cryptsetup's struct verity_sb. The root hash does not cover it.
func veritySuperblock(dataBlocks int64, root [sha256.Size]byte) []byte {
	// The UUID only has to tell trees apart. Version 8 leaves its content to us.
	uuid := root[:16]
	uuid[6] = uuid[6]&0x0f | 0x80
	uuid[8] = uuid[8]&0x3f | 0x80

	b := make([]byte, 0, verityBlockSize)
	b = append(b, "verity\x00\x00"...)
	b = binary.LittleEndian.AppendUint32(b, 1) // superblock version
	b = binary.LittleEndian.AppendUint32(b, 1) // hash format
	b = append(b, uuid...)
	b = append(b, "sha256"...)
	b = append(b, make([]byte, 32-len("sha256"))...)
	b = binary.LittleEndian.AppendUint32(b, verityBlockSize) // data blocks
	b = binary.LittleEndian.AppendUint32(b, verityBlockSize) // hash blocks
	b = binary.LittleEndian.AppendUint64(b, uint64(dataBlocks))
	// What is left is the salt's size, the salt and padding, all zero.
	return b[:verityBlockSize]
}

// verityTree returns the hash tree over the first n blocks of r, top level
// first as the kernel reads it, and the root hash.
func verityTree(r io.ReaderAt, n int64) ([]byte, [sha256.Size]byte, error) {
	level, err := hashVerityBlocks(r, n)
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	if n == 1 {
		// The kernel compares a lone block with the root hash itself.
		return nil, [sha256.Size]byte(level), nil
	}
	tree := level
	for len(level) > verityBlockSize {
		level, err = hashVerityBlocks(bytes.NewReader(level), int64(len(level)/verityBlockSize))
		if err != nil {
			return nil, [sha256.Size]byte{}, err
		}
		tree = slices.Concat(level, tree)
	}
	return tree, sha256.Sum256(level), nil
}

// hashVerityBlocks returns the hashes of the first n blocks of r, padded with
// zeros to a whole number of blocks.
func hashVerityBlocks(r io.ReaderAt, n int64) ([]byte, error) {
	const chunk = 256 // blocks per read
	out := make([]byte, (n+verityHashesPerBlock-1)/verityHashesPerBlock*verityBlockSize)
	var g errgroup.Group
	g.SetLimit(runtime.GOMAXPROCS(0))
	for at := int64(0); at < n; at += chunk {
		g.Go(func() error {
			buf := make([]byte, min(chunk, n-at)*verityBlockSize)
			if _, err := io.ReadFull(io.NewSectionReader(r, at*verityBlockSize, int64(len(buf))), buf); err != nil {
				return err
			}
			hashes := out[at*sha256.Size:]
			for block := range slices.Chunk(buf, verityBlockSize) {
				sum := sha256.Sum256(block)
				hashes = hashes[copy(hashes, sum[:]):]
			}
			return nil
		})
	}
	return out, g.Wait()
}
