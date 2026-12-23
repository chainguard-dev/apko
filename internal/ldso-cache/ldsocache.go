// Copyright 2023, 2025 Chainguard, Inc.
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

package ldsocache

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"unsafe"

	"github.com/chainguard-dev/clog"

	"chainguard.dev/apko/pkg/elfmeta"
)

const debug = false

func debugf(format string, args ...any) {
	if !debug {
		return
	}
	clog.InfoContextf(context.Background(), format, args...)
}

const ldsoMagic = "glibc-ld.so.cache"
const ldsoVersion = "1.1"
const ldsoExtensionMagic = 0xEAA42174

const (
	FlagANY                 uint32 = 0xffff
	FlagTYPEMASK            uint32 = 0x00ff
	FlagLIBC4               uint32 = 0x0000
	FlagELF                 uint32 = 0x0001
	FlagELFLIBC5            uint32 = 0x0002
	FlagELFLIBC6            uint32 = 0x0003
	FlagREQUIREDMASK        uint32 = 0xff00
	FlagSPARCLIB64          uint32 = 0x0100
	FlagX8664LIB64          uint32 = 0x0300
	FlagS390LIB64           uint32 = 0x0400
	FlagPOWERPCLIB64        uint32 = 0x0500
	FlagMIPS64LIBN32        uint32 = 0x0600
	FlagMIPS64LIBN64        uint32 = 0x0700
	FlagX8664LIBX32         uint32 = 0x0800
	FlagARMLIBHF            uint32 = 0x0900
	FlagAARCH64LIB64        uint32 = 0x0a00
	FlagARMLIBSF            uint32 = 0x0b00
	FlagMIPSLIB32NAN2008    uint32 = 0x0c00
	FlagMIPS64LIBN32NAN2008 uint32 = 0x0d00
	FlagMIPS64LIBN64NAN2008 uint32 = 0x0e00
	FlagRISCVFLOATABISOFT   uint32 = 0x0f00
	FlagRISCVFLOATABIDOUBLE uint32 = 0x1000
	FlagLARCHFLOATABISOFT   uint32 = 0x1100
	FlagLARCHFLOATABIDOUBLE uint32 = 0x1200
)

type LDSORawCacheHeader struct {
	Magic   [17]byte
	Version [3]byte

	NumLibs      uint32
	StrTableSize uint32

	Flags   uint8
	Unused0 [3]byte

	ExtOffset uint32

	Unused1 [3]uint32
}

type LDSORawCacheEntry struct {
	Flags uint32

	// Offsets in string table.
	Key   uint32
	Value uint32

	OSVersionNeeded uint32
	HWCapNeeded     uint64
}

type LDSOCacheEntry struct {
	Flags uint32

	Name string

	OSVersionNeeded uint32
	HWCapNeeded     uint64
}

type LDSOCacheExtensionHeader struct {
	Magic uint32
	Count uint32
}

type LDSOCacheExtensionSectionHeader struct {
	Tag    uint32
	Flags  uint32
	Offset uint32
	Size   uint32
}

type LDSOCacheExtensionSection struct {
	Header LDSOCacheExtensionSectionHeader
	Data   []byte
}

type LDSOCacheFile struct {
	Header     LDSORawCacheHeader
	Entries    []LDSOCacheEntry
	Extensions []LDSOCacheExtensionSection
}

type elfInfo struct {
	Machine elf.Machine `yaml:"machine"`
	Sonames []string    `yaml:"sonames"`
}

func doGetElfInfo(libfReaderAt io.ReaderAt) (elfInfo, error) {
	info := elfInfo{}

	elflibf, err := elf.NewFile(libfReaderAt)
	if err != nil {
		return info, err
	}
	// FIXME: do we need to check for the ELF magic bytes?
	if elflibf.Type != elf.ET_DYN {
		return info, fmt.Errorf("not a dynamic object")
	}
	sonames, err := elflibf.DynString(elf.DT_SONAME)
	if err != nil {
		return info, err
	}
	info = elfInfo{
		Machine: elflibf.Machine,
		Sonames: sonames,
	}
	return info, nil
}

var (
	// allow mock implementations
	getElfInfo = doGetElfInfo
)

type libInfo struct {
	path string
	elf  elfInfo
}

func getLibInfo(fsys fs.FS, dir string, dirent fs.DirEntry) (libInfo, error) {
	li := libInfo{}
	realname := dirent.Name()
	fullpath := filepath.Join(dir, realname)
	mode := dirent.Type()
	isLink := (mode&fs.ModeSymlink != 0)

	if !mode.IsRegular() && !isLink {
		return li, fmt.Errorf("DEBUG: %s is neither a link nor a regular file", fullpath)
	}
	if isLink {
		// Stat follows symlinks
		info, err := fs.Stat(fsys, fullpath)
		if err != nil {
			return li, err
		}
		if !info.Mode().IsRegular() {
			return li, fmt.Errorf("DEBUG: %s is not a link to a regular file", fullpath)
		}
	}

	// Pre-computed metadata (see pkg/elfmeta) short-circuits the parse: a
	// package that stamped its ELF facts at build time hands them over here
	// and the scan never opens the library. Any miss or malformation falls
	// through to the parse below.
	if ei, err := stampedElfInfo(fsys, fullpath); err == nil {
		return finishLibInfo(fullpath, realname, ei), nil
	} else if errors.Is(err, errNotDyn) {
		return li, fmt.Errorf("not a dynamic object (pre-computed): %s", fullpath)
	}

	libf, err := fsys.Open(fullpath)
	if err != nil {
		return li, err
	}
	defer libf.Close()
	var libfReaderAt io.ReaderAt
	libfReaderAt, ok := libf.(io.ReaderAt)
	if !ok {
		// Ugly: Work around lack of ReaderAt support by
		// reading the entire file into memory
		buf, err := fs.ReadFile(fsys, fullpath)
		if err != nil {
			return li, err
		}
		libfReaderAt = bytes.NewReader(buf)
	}
	ei, err := getElfInfo(libfReaderAt)
	if err != nil {
		return li, err
	}
	return finishLibInfo(fullpath, realname, ei), nil
}

// finishLibInfo applies the no-SONAME fallback and assembles the result,
// identically for parsed and pre-computed metadata.
func finishLibInfo(fullpath, realname string, ei elfInfo) libInfo {
	// ldconfig will add an entry for a .so file even if it has
	// no SONAME. Observed with libR.so on Ubuntu.
	if len(ei.Sonames) == 0 && strings.HasSuffix(realname, ".so") {
		debugf("DEBUG: %s has no SONAME, using filename as an SONAME\n", realname)
		ei.Sonames = append(ei.Sonames, realname)
	}

	return libInfo{
		path: fullpath,
		elf:  ei,
	}
}

// errNotDyn reports pre-computed metadata that says "checked, not a dynamic
// object" — a skip, distinct from "no metadata" (which means parse).
var errNotDyn = errors.New("pre-computed metadata: not a dynamic object")

// stampedElfInfo reads pre-computed ELF metadata for the file, when the
// filesystem supports xattrs and the file carries one. GetXattr resolves
// symlinks like every other path operation, so a dirent that is a link
// hands back its target's stamp — the facts live on the regular file.
func stampedElfInfo(fsys fs.FS, fullpath string) (elfInfo, error) {
	xfs, ok := fsys.(interface {
		GetXattr(path string, attr string) ([]byte, error)
	})
	if !ok {
		return elfInfo{}, fmt.Errorf("filesystem carries no xattrs")
	}
	b, err := xfs.GetXattr(fullpath, elfmeta.Xattr)
	if err != nil {
		return elfInfo{}, err
	}
	info, err := elfmeta.Decode(b)
	if err != nil {
		return elfInfo{}, err
	}
	if !info.Dyn {
		return elfInfo{}, errNotDyn
	}
	return elfInfo{Machine: info.Machine, Sonames: info.Sonames}, nil
}

// accepts a library name and returns its name and a version
// ex: "libfoo.so.1" -> "libfoo", "1"
// ex: "libbar.so" -> "libbar", ""
//
// returns an error if realname doesn't comply w/ the name scheme
func ParseLibFilename(realname string) (string, string, error) {
	return elfmeta.ParseLibFilename(realname)
}

// Scan `libdir` for shared libraries. Adds a new entry into `entryMap` for
// any that don't already have an entry there.
func ldsoCacheEntriesForDir(fsys fs.FS, libdir string) ([]LDSOCacheEntry, error) {
	var err error
	entryMap := map[string]LDSOCacheEntry{}

	// fs.FS wants all file paths to be relative
	if filepath.IsAbs(libdir) {
		libdir, err = filepath.Rel("/", libdir)
		if err != nil {
			return nil, err
		}
	}
	dirents, err := fs.ReadDir(fsys, libdir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}

	for _, dirent := range dirents {
		// Check that it has a valid library name
		_, _, err := ParseLibFilename(dirent.Name())
		if err != nil {
			continue
		}
		li, err := getLibInfo(fsys, libdir, dirent)
		if err != nil {
			debugf("%s\n", err)
			continue
		}

		flags := uint32(0)
		flags |= FlagELF
		// FIXME: Shouldn't just assert this
		flags |= FlagELFLIBC6
		switch li.elf.Machine {
		case elf.EM_X86_64:
			flags |= FlagX8664LIB64
		case elf.EM_AARCH64:
			flags |= FlagAARCH64LIB64
		// FIXME: Add other architectures
		default:
			return nil, fmt.Errorf("%s: unknown machine type %v", li.path, li.elf.Machine)
		}

		for _, soname := range li.elf.Sonames {
			fname, _, err := ParseLibFilename(soname)
			if err != nil {
				continue
			}
			realname := dirent.Name()
			linkname := fname + ".so"
			if realname != soname && realname != linkname {
				debugf("DEBUG: Skipping %s because it doesn't match soname %s or linkname %s\n", realname, soname, linkname)
				continue
			}
			_, ok := entryMap[realname]
			if ok {
				continue
			}
			entryMap[realname] = LDSOCacheEntry{
				// fullpath is relative to "/"
				Name:            filepath.Join("/", li.path),
				Flags:           flags,
				OSVersionNeeded: 0,
				HWCapNeeded:     0,
			}
		}
	}

	keys := make([]string, 0, len(entryMap))
	for k := range entryMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	entries := make([]LDSOCacheEntry, 0, len(entryMap))
	for _, k := range keys {
		entries = append(entries, entryMap[k])
	}

	return entries, nil
}

func LDSOCacheEntriesForDirs(fsys fs.FS, libdirs []string) ([]LDSOCacheEntry, error) {
	allEntries := []LDSOCacheEntry{}

	for _, libdir := range libdirs {
		entries, err := ldsoCacheEntriesForDir(fsys, libdir)
		if err != nil {
			return nil, err
		}
		allEntries = append(allEntries, entries...)
	}

	// The dynamic linker binary-searches /etc/ld.so.cache using
	// _dl_cache_libcmp, so entries must be ordered by that same comparison or
	// ld.so may fail to find a library that is present in the cache (reporting
	// "cannot open shared object file"). This mirrors compare() in glibc's
	// elf/cache.c: descending _dl_cache_libcmp order, then descending flags.
	//
	// ld.so uses the first matching entry, and ldconfig inserts entries that
	// compare equal after the existing ones, so the first libdir to provide a
	// library wins. A stable sort preserves that libdir order.
	slices.SortStableFunc(allEntries, func(entry, other LDSOCacheEntry) int {
		if c := dlCacheLibcmp(filepath.Base(other.Name), filepath.Base(entry.Name)); c != 0 {
			return c
		}
		return cmp.Compare(other.Flags, entry.Flags)
	})

	return allEntries, nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// dlCacheLibcmp mirrors glibc's _dl_cache_libcmp (elf/dl-cache.c), the
// comparison the dynamic linker uses to binary-search /etc/ld.so.cache. Runs of
// digits are compared numerically, and a digit is considered greater than any
// non-digit at the same position. It returns a negative number, 0, or a
// positive number as libName is less than, equal to, or greater than otherName.
func dlCacheLibcmp(libName, otherName string) int {
	pos, otherPos := 0, 0
	for pos < len(libName) && otherPos < len(otherName) {
		switch char, otherChar := libName[pos], otherName[otherPos]; {
		case isDigit(char) && isDigit(otherChar):
			// Compare the two version-number runs numerically.
			var version, otherVersion int
			for ; pos < len(libName) && isDigit(libName[pos]); pos++ {
				version = version*10 + int(libName[pos]-'0')
			}
			for ; otherPos < len(otherName) && isDigit(otherName[otherPos]); otherPos++ {
				otherVersion = otherVersion*10 + int(otherName[otherPos]-'0')
			}
			if version != otherVersion {
				return cmp.Compare(version, otherVersion)
			}
		case isDigit(char):
			return 1 // a digit outranks a non-digit
		case isDigit(otherChar):
			return -1
		case char != otherChar:
			return cmp.Compare(char, otherChar)
		default:
			pos, otherPos = pos+1, otherPos+1
		}
	}
	// Whichever name still has characters left is the greater one.
	return cmp.Compare(len(libName)-pos, len(otherName)-otherPos)
}

func BuildCacheFileForDirs(fsys fs.FS, libdirs []string) (*LDSOCacheFile, error) {
	entries, err := LDSOCacheEntriesForDirs(fsys, libdirs)
	if err != nil {
		return nil, err
	}

	header := LDSORawCacheHeader{
		Magic:   [17]byte([]byte(ldsoMagic)),
		Version: [3]byte([]byte(ldsoVersion)),
		NumLibs: (uint32)(len(entries)),
	}

	cf := LDSOCacheFile{
		Header:  header,
		Entries: entries,
	}

	return &cf, nil
}

// LoadCacheFile attempts to load a cache file from disk.  When
// successful, it returns an LDSOCacheFile pointer which contains
// all relevant information from the cache file.
func LoadCacheFile(r io.ReadSeeker) (*LDSOCacheFile, error) {
	// TODO(kaniini): Use binary.BigEndian for BE targets.
	header := LDSORawCacheHeader{}
	if err := binary.Read(r, binary.LittleEndian, &header); err != nil {
		return nil, err
	}

	rawlibs := []LDSORawCacheEntry{}
	for i := uint32(0); i < header.NumLibs; i++ {
		rawlib := LDSORawCacheEntry{}
		if err := binary.Read(r, binary.LittleEndian, &rawlib); err != nil {
			return nil, err
		}

		rawlibs = append(rawlibs, rawlib)
	}

	pos, err := r.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, err
	}

	// The string table is a series of nul-terminated C strings.
	strtable := make([]byte, header.StrTableSize)
	if _, err := r.Read(strtable); err != nil {
		return nil, err
	}

	// Now build the cache index itself.
	entries := []LDSOCacheEntry{}
	for _, rawlib := range rawlibs {
		entry := LDSOCacheEntry{
			Flags:           rawlib.Flags,
			OSVersionNeeded: rawlib.OSVersionNeeded,
			HWCapNeeded:     rawlib.HWCapNeeded,
		}

		name := extractShlibName(strtable, rawlib.Value-uint32(pos))
		entry.Name = name

		entries = append(entries, entry)
	}

	// Extension data begins at the next 4-byte aligned position.
	pos, err = r.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, err
	}

	// Align to nearest 4 byte boundary.
	alignedPos := (pos & -16) + 8
	_, err = r.Seek(alignedPos, io.SeekStart)
	if err != nil {
		return nil, err
	}

	file := LDSOCacheFile{
		Header:  header,
		Entries: entries,
	}

	// Check for a cache extension section.
	extHeader := LDSOCacheExtensionHeader{}
	if err := binary.Read(r, binary.LittleEndian, &extHeader); err != nil {
		return &file, nil
	}
	if extHeader.Magic != ldsoExtensionMagic {
		return &file, nil
	}

	// Parse the extension chunks we understand.
	sections := []*LDSOCacheExtensionSection{}
	for i := uint32(0); i < extHeader.Count; i++ {
		sectionHeader := LDSOCacheExtensionSectionHeader{}
		if err := binary.Read(r, binary.LittleEndian, &sectionHeader); err != nil {
			return &file, nil
		}

		section := &LDSOCacheExtensionSection{Header: sectionHeader}
		sections = append(sections, section)
	}

	// Load extension data.
	for _, section := range sections {
		pos, err = r.Seek(int64(section.Header.Offset), io.SeekStart)
		if err != nil {
			return &file, nil
		}
		if pos != int64(section.Header.Offset) {
			return &file, nil
		}

		section.Data = make([]byte, section.Header.Size)
		if _, err := r.Read(section.Data); err != nil {
			return &file, nil
		}
	}

	for _, section := range sections {
		file.Extensions = append(file.Extensions, *section)
	}

	return &file, nil
}

// extractShlibName extracts a shared library from the string table.
func extractShlibName(strtable []byte, startIdx uint32) string {
	subset := strtable[startIdx:]
	name, _, _ := bytes.Cut(subset, []byte{0x0})
	return string(name)
}

func (cf *LDSOCacheFile) Write(w io.Writer) error {
	buf := &bytes.Buffer{}

	// Calculate the size of the file entry table for use
	// when calculating the file entry string table offsets.
	fileEntryTableSize := int(unsafe.Sizeof(LDSORawCacheHeader{}) + (uintptr(len(cf.Entries)) * unsafe.Sizeof(LDSORawCacheEntry{})))

	// Build the string table.
	lrcEntries := make([]LDSORawCacheEntry, 0, len(cf.Entries))
	stringTable := []byte{}
	for _, lib := range cf.Entries {
		cursor := uint32(fileEntryTableSize) + uint32(len(stringTable))
		entry := []byte(lib.Name)
		entry = append(entry, byte(0x0))
		stringTable = append(stringTable, entry...)

		lrcEntry := LDSORawCacheEntry{
			Flags:           lib.Flags,
			Key:             cursor + uint32(len(filepath.Dir(lib.Name))+1),
			Value:           cursor,
			OSVersionNeeded: lib.OSVersionNeeded,
			HWCapNeeded:     lib.HWCapNeeded,
		}

		lrcEntries = append(lrcEntries, lrcEntry)
	}

	// Write the header section.
	cf.Header.NumLibs = uint32(len(lrcEntries))
	cf.Header.StrTableSize = uint32(len(stringTable))
	if err := cf.Header.Write(buf); err != nil {
		return err
	}

	// Write the file entry table.
	if err := binary.Write(buf, binary.LittleEndian, &lrcEntries); err != nil {
		return err
	}

	// Write the string table.
	if _, err := buf.Write(stringTable); err != nil {
		return err
	}

	pos := buf.Len()
	alignedPos := (pos & ^(0x10 - 1)) + 0x10

	pad := make([]byte, alignedPos-pos)
	if _, err := buf.Write(pad); err != nil {
		return err
	}

	// Write the extension sections.
	if len(cf.Extensions) > 0 {
		ehdr := LDSOCacheExtensionHeader{
			Magic: ldsoExtensionMagic,
			Count: uint32(len(cf.Extensions)),
		}

		if err := binary.Write(buf, binary.LittleEndian, &ehdr); err != nil {
			return err
		}

		for _, ext := range cf.Extensions {
			if err := binary.Write(buf, binary.LittleEndian, ext.Header); err != nil {
				return err
			}
		}

		for _, ext := range cf.Extensions {
			if _, err := buf.Write(ext.Data); err != nil {
				return err
			}
		}
	}

	_, err := io.Copy(w, buf)
	return err
}

// Write writes a header for a cache file to disk.
func (hdr *LDSORawCacheHeader) Write(w io.Writer) error {
	if err := binary.Write(w, binary.LittleEndian, hdr); err != nil {
		return err
	}

	return nil
}

// Parse an ld.so.conf file, following include directives and globs
// Return a slice of directory paths
func ParseLDSOConf(fsys fs.FS, ldsoconf string) ([]string, error) {
	conf, err := fsys.Open(ldsoconf)
	if err != nil {
		debugf("Warning: Could not open config file %s\n", ldsoconf)
		return nil, err
	}
	defer conf.Close()

	scanner := bufio.NewScanner(conf)
	libpaths := []string{}

	for scanner.Scan() {
		line := scanner.Text()
		line, _, _ = strings.Cut(line, "#") // remove comments
		line = strings.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		glob, isInclude := strings.CutPrefix(line, "include ")
		if isInclude {
			glob = strings.TrimSpace(glob)
			glob = strings.TrimLeft(glob, "/")
			matches, err := fs.Glob(fsys, glob)
			if err != nil {
				debugf("Warning: glob error in %s: %s", ldsoconf, glob)
				continue
			}
			if len(matches) == 0 {
				debugf("Warning: No matches for glob %s in %s\n", glob, ldsoconf)
			}

			for _, match := range matches {
				incpaths, err := ParseLDSOConf(fsys, match)
				if err != nil {
					debugf("Warning: Could not parse config file %s\n", match)
					continue
				}
				for _, incpath := range incpaths {
					if !slices.Contains(libpaths, incpath) {
						libpaths = append(libpaths, incpath)
					}
				}
			}
			continue
		}

		libpath := line
		if slices.Contains(libpaths, libpath) {
			debugf("Warning: Skipping %s because we've already seen it\n", libpath)
			continue
		}
		libpaths = append(libpaths, libpath)
	}
	return libpaths, scanner.Err()
}
