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
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // this is what apk tools is using
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"slices"
	"strings"

	"go.opentelemetry.io/otel"
)

// writeOneFile writes one file from the APK given the tar header and tar reader.
func (a *APK) writeOneFile(header *tar.Header, r io.Reader, allowOverwrite bool) error {
	// check if the file exists; allow override if the origin i
	// Lstat, not Stat: an existing symlink (possibly dangling, or pointing
	// outside the root) is an existing file that must be handled, not skipped.
	if fi, err := a.fs.Lstat(header.Name); err == nil {
		if !fi.Mode().IsRegular() {
			if !allowOverwrite {
				return FileExistsError{Path: header.Name}
			}
		} else if !allowOverwrite {
			// get the sum of the file, so we can compare it to the new file
			//
			// SHA-1 is deliberate: it is apk's Q1 file checksum, the format
			// apk-tools records in the installed database and in tar headers,
			// and it is only used to tell whether an existing file is the one a
			// package shipped. Package contents are authenticated before this
			// point by the signed APKINDEX and the .apk signature, so a SHA-1
			// collision here changes nothing about what gets installed.
			w := sha1.New() //nolint:gosec // apk's Q1 checksum format is SHA-1
			f, err := a.fs.Open(header.Name)
			if err != nil {
				return fmt.Errorf("unable to open existing file to calculate sum %s: %w", header.Name, err)
			}
			defer f.Close()
			if _, err := io.Copy(w, f); err != nil {
				return fmt.Errorf("unable to calculate sum of existing file %s: %w", header.Name, err)
			}
			return FileExistsError{Path: header.Name, Sha1: w.Sum(nil)}
		}
		// allowOverwrite, so remove the file
		if err := a.fs.Remove(header.Name); err != nil {
			return fmt.Errorf("unable to remove existing file %s: %w", header.Name, err)
		}
	}
	f, err := a.fs.OpenFile(header.Name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, header.FileInfo().Mode())
	if err != nil {
		return fmt.Errorf("error creating file %s: %w", header.Name, err)
	}
	defer f.Close()

	if _, err := io.CopyN(f, r, header.Size); err != nil {
		return fmt.Errorf("unable to write content for %s: %w", header.Name, err)
	}
	// override one of the
	return nil
}

// isProtectedPath reports whether name is a config file apk-tools would not
// overwrite. Like apk-tools it defaults to everything under etc/, and
// /etc/apk/protected_paths.d/*.list entries adjust that: "+path" protects,
// "-path" (or "!path") exempts.
func (a *APK) isProtectedPath(name string) bool {
	name = strings.TrimPrefix(path.Clean(name), "/")
	protected := strings.HasPrefix(name, "etc/")
	entries, err := a.fs.ReadDir("etc/apk/protected_paths.d")
	if err != nil {
		return protected
	}
	var rules []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".list") {
			continue
		}
		data, err := a.fs.ReadFile(path.Join("etc/apk/protected_paths.d", e.Name()))
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(data), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				rules = append(rules, l)
			}
		}
	}
	if len(rules) == 0 {
		return protected
	}
	protected = false
	for _, r := range rules {
		mode, p := byte('+'), r
		if r[0] == '+' || r[0] == '-' || r[0] == '@' || r[0] == '!' {
			mode, p = r[0], strings.TrimSpace(r[1:])
		}
		p = strings.TrimPrefix(path.Clean(p), "/")
		if name == p || strings.HasPrefix(name, p+"/") {
			protected = mode == '+' || mode == '@'
		}
	}
	return protected
}

// writeAPKNew writes the package's version of a protected file as
// <name>.apk-new, with the metadata the package asked for.
func (a *APK) writeAPKNew(header *tar.Header, r io.Reader) error {
	nh := *header
	nh.Name = header.Name + ".apk-new"
	if err := a.writeOneFile(&nh, r, true); err != nil {
		return err
	}
	if err := a.fs.Chown(nh.Name, nh.Uid, nh.Gid); err != nil {
		return fmt.Errorf("error setting owner on %s: %w", nh.Name, err)
	}
	if mode := nh.FileInfo().Mode(); mode&^fs.ModePerm != 0 {
		if err := a.fs.Chmod(nh.Name, mode&^fs.ModeType); err != nil {
			return fmt.Errorf("error setting mode on %s: %w", nh.Name, err)
		}
	}
	return a.fs.Chtimes(nh.Name, nh.AccessTime, nh.ModTime)
}

// replaceExistingLive, in live-root mode, removes a non-directory that already
// exists at name so a symlink or hardlink can be created there. Files owned by
// a different installed package are only replaced under the same rules as
// regular files (same origin, or an explicit replaces).
func (a *APK) replaceExistingLive(name string, pkg *Package) error {
	if !a.liveRoot {
		return nil
	}
	fi, err := a.fs.Lstat(name)
	if err != nil || fi.IsDir() {
		return nil
	}
	if owner, ok := a.installedFiles[name]; ok && owner.Name != pkg.Name {
		if !slices.Contains(owner.Replaces, pkg.Name) && !slices.Contains(pkg.Replaces, owner.Name) && (pkg.Origin == "" || owner.Origin != pkg.Origin) {
			return FileConflictError{Path: name, Origins: map[string]string{owner.Name: owner.Origin, pkg.Name: pkg.Origin}}
		}
	}
	if err := a.fs.Remove(name); err != nil {
		return fmt.Errorf("unable to remove existing file %s: %w", name, err)
	}
	return nil
}

// installRegularFile handles the various error modes of writing a regular file
func (a *APK) installRegularFile(header *tar.Header, tr *tar.Reader, tmpDir string, pkg *Package) (bool, error) {
	checksum, err := checksumFromHeader(header)
	if err != nil {
		return false, err
	}

	replaceMap := map[string]struct{}{}
	for _, r := range pkg.Replaces {
		replaceMap[r] = struct{}{}
	}

	var r io.Reader = tr

	if checksum == nil {
		// There was no checksum header, which is unexpected, but we can just recalculate it.
		// SHA-1 is the Q1 checksum format apk-tools fixes for this record; see writeOneFile.

		w := sha1.New() //nolint:gosec // apk's Q1 checksum format is SHA-1
		tee := io.TeeReader(tr, w)

		// we need to calculate the checksum of the file, and then pass it to the writeOneFile,
		// so we save it to a tempdir and then remove it
		f, err := os.CreateTemp(tmpDir, "apk-file")
		if err != nil {
			return false, fmt.Errorf("error creating temporary file: %w", err)
		}

		if _, err := io.Copy(f, tee); err != nil {
			return false, fmt.Errorf("error copying file %s: %w", header.Name, err)
		}
		offset, err := f.Seek(0, io.SeekStart)
		if err != nil {
			return false, fmt.Errorf("error seeking to start of temp file for %s: %w", header.Name, err)
		}
		if offset != 0 {
			return false, fmt.Errorf("error seeking to start of temp file for %s: offset is %d", header.Name, offset)
		}
		checksum = w.Sum(nil)

		r = f
	}

	if err := a.writeOneFile(header, r, false); err != nil {
		// If the error is something other than the file exists, return the error.
		var fileExistsError FileExistsError
		if !errors.As(err, &fileExistsError) || pkg.Origin == "" {
			return false, err
		}

		// If the two files are identical, no need to overwrite, but we will keep the first one
		// that wrote it, which might be the base system or an earlier package.
		if bytes.Equal(checksum, fileExistsError.Sha1) {
			if _, owned := a.installedFiles[header.Name]; a.liveRoot && !owned {
				// Nothing owns this file yet (an upgrade just forgot the old
				// version, or it was put there by hand) and it already has the
				// right content. The package must still record it, or it
				// would not own its own files.
				goto written
			}
			return false, nil
		}

		// If the files are not identical, then we can overwrite the file in two situations:
		// 1. One of the packages replaces the other.
		// 2. The packages are in the same origin.

		// If the existing file's package replaces the package we want to install, we don't need to write this file.
		pk, ok := a.installedFiles[header.Name]
		if !ok {
			if a.liveRoot {
				if a.isProtectedPath(header.Name) {
					// A config file that is already there and differs: keep
					// it and put the package's version beside it, as
					// apk-tools does.
					if err := a.writeAPKNew(header, r); err != nil {
						return false, err
					}
					if header.PAXRecords == nil {
						header.PAXRecords = make(map[string]string)
					}
					header.PAXRecords[paxRecordsChecksumKey] = fmt.Sprintf("Q1%s", base64.StdEncoding.EncodeToString(checksum))
					a.installedFiles[header.Name] = pkg
					// Nothing was installed at header.Name, so the caller
					// must not apply ownership or mode to the user's file.
					return false, nil
				}
				// Nothing owns it: replace it, as apk-tools does.
				if err := a.writeOneFile(header, r, true); err != nil {
					return false, err
				}
				goto written
			}
			return false, fmt.Errorf("found existing file we did not install (this should never happen): %s", header.Name)
		}

		if slices.Contains(pk.Replaces, pkg.Name) {
			return false, nil
		}

		// Otherwise, we can only overwrite the file if it's in the same origin or if it replaces the existing package.
		_, isReplaced := replaceMap[pk.Name]
		if pk.Origin != pkg.Origin && !isReplaced {
			return false, FileConflictError{
				Path: header.Name,
				Origins: map[string]string{
					pk.Name:  pk.Origin,
					pkg.Name: pkg.Origin,
				},
			}
		}

		if err := a.writeOneFile(header, r, true); err != nil {
			return false, err
		}
	}

written:
	// we need to save this somewhere. The output expects []tar.Header, so we need to override that.
	// Reusing a field should be good enough, provided that we know it is not getting in the way of
	// anything downstream. Since we know it is not, this is good enough.
	if header.PAXRecords == nil {
		header.PAXRecords = make(map[string]string)
	}
	// apk installed db uses this format
	header.PAXRecords[paxRecordsChecksumKey] = fmt.Sprintf("Q1%s", base64.StdEncoding.EncodeToString(checksum))

	// xattrs
	for k, v := range header.PAXRecords {
		if !strings.HasPrefix(k, xattrTarPAXRecordsPrefix) {
			continue
		}
		attrName := strings.TrimPrefix(k, xattrTarPAXRecordsPrefix)
		if err := a.fs.SetXattr(header.Name, attrName, []byte(v)); err != nil {
			return false, fmt.Errorf("error setting xattr %s on %s: %w", attrName, header.Name, err)
		}
	}
	return true, nil
}

// checkOwner rejects a header whose uid or gid does not fit a uint32.
// archive/tar decodes PAX and GNU base-256 numbers into an int, so a crafted
// APK can carry -1 or 2^32 in these fields. Everything downstream that stores
// an owner, EROFS inodes included, holds a uint32, where those become
// 4294967295 and 0 -- a root-owned file the package never declared, and with
// setuid set, a root shell.
//
// This is the range check on its own, for a header whose fields the caller
// supplied. A header that archive/tar decoded has to go through
// checkArchiveOwner instead.
//
// The int64 casts are only what lets the comparison compile where int is 32
// bits; math.MaxUint32 is an untyped constant that overflows such an int.
func checkOwner(h *tar.Header) error {
	if h.Uid < 0 || int64(h.Uid) > math.MaxUint32 {
		return fmt.Errorf("invalid uid %d for %s: must be between 0 and %d", h.Uid, h.Name, uint32(math.MaxUint32))
	}
	if h.Gid < 0 || int64(h.Gid) > math.MaxUint32 {
		return fmt.Errorf("invalid gid %d for %s: must be between 0 and %d", h.Gid, h.Name, uint32(math.MaxUint32))
	}
	return nil
}

// checkArchiveOwner is checkOwner for a header that came out of archive/tar,
// where the range check alone cannot be trusted.
//
// None of it can be enforced unless an int holds every uint32. On a 32-bit
// platform archive/tar does not reject an over-large owner, it truncates one:
// mergePAX does hdr.Uid = int(id64) and readHeader does
// int(p.parseNumeric(...)), both marked "Integer overflow possible" in the
// stdlib. A declared uid of 2^32 therefore arrives as 0 and would satisfy every
// bound in checkOwner, and what it was narrowed from is unrecoverable -- a GNU
// base-256 owner carries no PAX record to re-read, and an expanded APK keeps
// the narrowed value. Refuse outright rather than vouch for an owner that was
// never checked. goreleaser ships linux/386, so this is a reachable build.
//
// The guard belongs here and not in checkOwner because AddInstalledPackage
// range-checks headers a caller handed it, which need not have come from a tar
// at all. Refusing those on a 32-bit build would reject ownership the decoder
// never touched -- and it would catch nothing extra, because on such a build
// the install paths below already refuse, so no decoded header ever reaches the
// installed-database writer.
func checkArchiveOwner(h *tar.Header) error {
	if math.MaxInt < math.MaxUint32 {
		return fmt.Errorf("cannot validate the owner of %s: archive/tar truncates uid/gid to an int, "+
			"so on this platform a declared value above %d is silently narrowed and an out-of-range "+
			"owner cannot be detected; validating package ownership requires a 64-bit build", h.Name, math.MaxInt)
	}
	return checkOwner(h)
}

// installAPKFiles install the files from the APK and return the list of installed files
// and their permissions. Returns a tar.Header because it is a convenient existing
// struct that has all of the fields we need.
func (a *APK) installAPKFiles(ctx context.Context, in io.Reader, pkg *Package) ([]tar.Header, error) {
	if err := a.installAborted(); err != nil {
		return nil, err
	}
	files, err := a.doInstallAPKFiles(ctx, in, pkg)
	if err != nil {
		a.abortInstalls(err)
		return nil, err
	}
	return files, nil
}

func (a *APK) doInstallAPKFiles(ctx context.Context, in io.Reader, pkg *Package) ([]tar.Header, error) {
	_, span := otel.Tracer("go-apk").Start(ctx, "installAPKFiles")
	defer span.End()

	var files []tar.Header
	tmpDir, err := os.MkdirTemp("", "apk-install")
	if err != nil {
		return nil, fmt.Errorf("failed to create temporary directory: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	// per https://git.alpinelinux.org/apk-tools/tree/src/extract_v2.c?id=337734941831dae9a6aa441e38611c43a5fd72c0#n120
	//  * APKv1.0 compatibility - first non-hidden file is
	//  * considered to start the data section of the file.
	//  * This does not make any sense if the file has v2.0
	//  * style .PKGINFO
	var startedDataSection bool
	tr := tar.NewReader(in)
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		// Validate before anything else in the loop: this must precede the
		// hidden-file skip below, every a.fs mutation, and the header.Name[0]
		// index on the next line. installAPKFiles streams the archive, so unlike
		// lazilyInstallAPKFiles it cannot validate every entry up front.
		if err := validateEntryName(pkg.Name, header.Name); err != nil {
			return nil, err
		}
		// if it was a hidden file and not a directory and we have not yet started the data section,
		// so skip this file
		if !startedDataSection && header.Name[0] == '.' && !strings.Contains(header.Name, "/") {
			continue
		}
		// whatever it is now, it is in the data section
		startedDataSection = true

		if err := checkArchiveOwner(header); err != nil {
			return nil, err
		}

		switch header.Typeflag {
		case tar.TypeDir:
			// special case, if the target already exists, and it is a symlink to a directory, we can accept it as is
			// otherwise, we need to create the directory.
			// Whether it already exists also decides if we get to set its
			// metadata below, so keep the error from this one Lstat. It has
			// to be Lstat: Stat follows the link, so its mode could never
			// carry ModeSymlink and the special case would never apply.
			// Stat on the same path then follows the link, resolving a
			// relative target against the link's own directory, which a Stat
			// of the raw Readlink value would not. The entry's mode, owner
			// and xattrs belong to the link's path, not to the directory it
			// points at, so none of them are applied to the target.
			existing, statErr := a.fs.Lstat(header.Name)
			if statErr == nil && existing.Mode()&os.ModeSymlink != 0 {
				if fi, err := a.fs.Stat(header.Name); err == nil && fi.IsDir() {
					// "break" rather than "continue", so that any handling outside of this switch statement is processed
					break
				}
			}
			mode := header.FileInfo().Mode()
			if err := a.fs.MkdirAll(header.Name, mode.Perm()); err != nil {
				return nil, fmt.Errorf("error creating directory %s: %w", header.Name, err)
			}
			if statErr != nil {
				// MkdirAll carries only permission bits, so setuid/setgid/sticky
				// need a separate Chmod. Restrict both of these to directories we
				// just created: InitDB creates /tmp as 1777 before any package
				// installs, and packages ship a tmp header without the sticky bit.
				//
				// Chown comes first, as it must for a regular file (see below).
				// Directories are exempt from that clearing, but the two paths
				// disagreeing on the order would invite a cleanup that breaks
				// the one where it matters.
				if err := a.fs.Chown(header.Name, header.Uid, header.Gid); err != nil {
					return nil, fmt.Errorf("error setting owner on directory %s: %w", header.Name, err)
				}
				if err := a.fs.Chmod(header.Name, mode&^fs.ModeType); err != nil {
					return nil, fmt.Errorf("error setting mode on directory %s: %w", header.Name, err)
				}
			}
			// xattrs
			for k, v := range header.PAXRecords {
				if !strings.HasPrefix(k, xattrTarPAXRecordsPrefix) {
					continue
				}
				attrName := strings.TrimPrefix(k, xattrTarPAXRecordsPrefix)
				if err := a.fs.SetXattr(header.Name, attrName, []byte(v)); err != nil {
					return nil, fmt.Errorf("error setting xattr %s on %s: %w", attrName, header.Name, err)
				}
			}

		case tar.TypeReg:
			installed, err := a.installRegularFile(header, tr, tmpDir, pkg)
			if err != nil {
				return nil, err
			}

			if installed {
				a.installedFiles[header.Name] = pkg

				// Nothing on this path applies the header's ownership, so
				// without this every installed file comes out 0:0 — which for a
				// setgid binary means setgid to root rather than to the group
				// the package asked for.
				//
				// Chown MUST come before Chmod, and the order is load-bearing:
				// chown(2) on a regular file clears setuid/setgid, for root as
				// well, so chowning after restoring those bits would drop them
				// again on any filesystem that writes through to disk. The
				// in-memory overrides would still say otherwise, which is what
				// makes the loss silent. TestInstallAPKFilesMetadataOrder pins
				// this.
				if err := a.fs.Chown(header.Name, header.Uid, header.Gid); err != nil {
					return nil, fmt.Errorf("error setting owner on %s: %w", header.Name, err)
				}
				// The mode passed to OpenFile only reaches the in-memory
				// metadata; an on-disk write drops setuid/setgid/sticky, both
				// because *os.Root refuses them in OpenFile and because Linux
				// clears them on write for unprivileged processes. Chmod after
				// the content is written, and only when there is something
				// beyond the permission bits to restore.
				mode := header.FileInfo().Mode()
				if mode&^fs.ModePerm != 0 {
					if err := a.fs.Chmod(header.Name, mode&^fs.ModeType); err != nil {
						return nil, fmt.Errorf("error setting mode on %s: %w", header.Name, err)
					}
				}

				if err := a.fs.Chtimes(header.Name, header.AccessTime, header.ModTime); err != nil {
					return nil, fmt.Errorf("chtimes for %s: %w", header.Name, err)
				}
			}

		case tar.TypeSymlink:
			// header.Linkname is deliberately not passed through
			// validateEntryName, even though header.Name above is.
			//
			// The check exists to stop a name reaching the installed database,
			// which is written from Name only: a link target never becomes an F:
			// or R: value, so it cannot forge a record. apk-tools draws the same
			// line -- contains_control_character has exactly one call site,
			// database.c:2518, and it is on ae->name. Rejecting link targets
			// would therefore refuse packages that "apk add" installs, which is
			// the divergence this check was written to avoid, in the other
			// direction.
			//
			// The bytes do survive into the produced image's tar Linkname field.
			// That is a separate question from record forging and is tracked
			// separately rather than settled here by inventing a rule upstream
			// does not have.
			//
			// some underlying filesystems and some memfs that we use in tests do not support symlinks.
			// attempt it, and if it fails, just copy it.
			// if it already exists, pointing to the same target, we can ignore it
			if target, err := a.fs.Readlink(header.Name); err == nil && target == header.Linkname {
				if _, owned := a.installedFiles[header.Name]; a.liveRoot && !owned {
					// Already correct but owned by nothing (see installRegularFile):
					// record it as this package's.
					a.installedFiles[header.Name] = pkg
					files = append(files, *header)
				}
				continue
			}
			if err := a.replaceExistingLive(header.Name, pkg); err != nil {
				return nil, err
			}
			if err := a.fs.Symlink(header.Linkname, header.Name); err != nil {
				return nil, fmt.Errorf("unable to install symlink from %s -> %s: %w", header.Name, header.Linkname, err)
			}
		case tar.TypeLink:
			if err := a.replaceExistingLive(header.Name, pkg); err != nil {
				return nil, err
			}
			if err := a.fs.Link(header.Linkname, header.Name); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("unsupported file type %s %v", header.Name, header.Typeflag)
		}

		files = append(files, *header)
	}

	return files, nil
}

func checksumFromHeader(header *tar.Header) ([]byte, error) {
	pax := header.PAXRecords
	if pax == nil {
		return nil, nil
	}

	hexsum, ok := pax[paxRecordsChecksumKey]
	if !ok {
		return nil, nil
	}

	if b64, ok := strings.CutPrefix(hexsum, "Q1"); ok {
		// This is nonstandard but something we did at one point, handle it.
		// In other contexts, this Q1 prefix means "this is sha1 not md5".
		checksum, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("decoding base64 checksum from header for %q: %w", header.Name, err)
		}

		return checksum, nil
	}

	checksum, err := hex.DecodeString(hexsum)
	if err != nil {
		return nil, fmt.Errorf("decoding hex checksum from header for %q: %w", header.Name, err)
	}

	return checksum, nil
}

// lazilyInstallAPKFiles avoids actually writing anything to disk, instead relying on the
// contents' filesystem to provide much cheaper access to the file data when we read it later.
//
// This is an optimizing fastpath for when a.fs is a specific implementation that supports it.
func (a *APK) lazilyInstallAPKFiles(ctx context.Context, wh WriteHeaderer, entries []tar.Header, src fs.FS, pkg *Package) ([]tar.Header, error) {
	if err := a.installAborted(); err != nil {
		return nil, err
	}
	files, err := a.doLazilyInstallAPKFiles(ctx, wh, entries, src, pkg)
	if err != nil {
		a.abortInstalls(err)
		return nil, err
	}
	return files, nil
}

func (a *APK) doLazilyInstallAPKFiles(ctx context.Context, wh WriteHeaderer, entries []tar.Header, src fs.FS, pkg *Package) ([]tar.Header, error) {
	_, span := otel.Tracer("go-apk").Start(ctx, "lazilyInstallAPKFiles")
	defer span.End()

	// Validate every entry before writing any of them. Unlike installAPKFiles,
	// which streams the archive, the whole entry list is already materialised
	// here, so a package with a bad name anywhere in it can be rejected without
	// having written part of it first.
	for i := range entries {
		if err := validateEntryName(pkg.Name, entries[i].Name); err != nil {
			return nil, err
		}
	}

	files := make([]tar.Header, 0, len(entries))

	var startedDataSection bool
	for _, hdr := range entries {
		// per https://git.alpinelinux.org/apk-tools/tree/src/extract_v2.c?id=337734941831dae9a6aa441e38611c43a5fd72c0#n120
		//  * APKv1.0 compatibility - first non-hidden file is
		//  * considered to start the data section of the file.
		//  * This does not make any sense if the file has v2.0
		//  * style .PKGINFO
		if !startedDataSection && hdr.Name[0] == '.' && !strings.Contains(hdr.Name, "/") {
			continue
		}
		// whatever it is now, it is in the data section
		startedDataSection = true

		// Same check as the streaming path. memFS.WriteHeader happens not to
		// copy the header's owner onto the node today, but the headers returned
		// here go straight to AddInstalledPackage, which writes them into the
		// installed database, and anything that wires ownership through -- the
		// natural completion of the mode/ownership work -- lands on a uint32.
		if err := checkArchiveOwner(&hdr); err != nil {
			return nil, err
		}

		installed, err := wh.WriteHeader(hdr, src, pkg)
		if err != nil {
			return nil, err
		}

		if installed && hdr.Typeflag == tar.TypeReg {
			a.installedFiles[hdr.Name] = pkg
		}

		files = append(files, hdr)
	}

	return files, nil
}

// abortInstalls records that an install failed, so that no further install or
// record write happens against this APK.
//
// A failed installAPKFiles has already written the entries preceding the bad one
// to a.fs and claimed them in a.installedFiles, and those writes cannot be
// safely unwound -- some of the directories it "created" were already there.
// The instance is therefore left claiming ownership on behalf of a package that
// has no installed-database record.
//
// Leaving that in place is what makes it dangerous, because two later readers
// trust it: installRegularFile's conflict branch, and the owner filter in
// InstallPackages that decides which files go into each package's record. A
// subsequent package shipping one of the same paths can have its R: line
// dropped, leaving a file that is physically present recorded against no
// package and absent from the SBOM.
//
// apko itself aborts the build on any install error, so this only changes
// behaviour for a library consumer that catches the error and carries on --
// which InvalidEntryNameError's own documentation invites. Refusing is the
// honest answer: the instance's view of the filesystem is no longer accurate,
// and continuing produces a wrong image rather than a failed one.
//
// Installs run sequentially (see InstallPackages, which fetches concurrently but
// installs from a single goroutine), so this needs no more synchronisation than
// a.installedFiles already has.
func (a *APK) abortInstalls(cause error) {
	if a.installAbortedErr == nil {
		a.installAbortedErr = cause
	}
}

// installAborted returns a non-nil error if a previous install failed. The
// result wraps both ErrInstallAborted and the original cause, so a caller can
// match either.
func (a *APK) installAborted() error {
	if a.installAbortedErr == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrInstallAborted, a.installAbortedErr)
}
