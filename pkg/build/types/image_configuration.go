// Copyright 2022, 2023 Chainguard, Inc.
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

package types

import (
	"context"
	"fmt"
	"hash"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/google/go-cmp/cmp"
	"gopkg.in/yaml.v3"

	"github.com/chainguard-dev/clog"

	"chainguard.dev/apko/pkg/paths"
	"chainguard.dev/apko/pkg/vcs"
)

// Regex for valid certificate names. Since the name of the certificate is used
// as a filename, we restrict it to a safe subset of characters. Note the first
// character must NOT be a period (.) to avoid creating hidden files and
// directory traversal.
var certNameRegex = regexp.MustCompile(`^[a-zA-Z0-9_-]+[a-zA-Z0-9_.-]*$`)

// ProbeVCSUrl attempts to probe an upstream VCS URL if known.
func (ic *ImageConfiguration) ProbeVCSUrl(ctx context.Context, imageConfigPath string) {
	log := clog.FromContext(ctx)

	url, err := vcs.ProbeDirFromPath(imageConfigPath)
	if err != nil {
		log.Debugf("failed to probe VCS URL: %v", err)
		return
	}

	if url != "" {
		ic.VCSUrl = url
		log.Debugf("detected %s as VCS URL", ic.VCSUrl)
	}
}

// Parse a configuration blob into an ImageConfiguration struct.
func (ic *ImageConfiguration) parse(ctx context.Context, configData []byte, includePaths []string, configHasher hash.Hash, includeStack []string) error {
	log := clog.FromContext(ctx)
	configHasher.Write(configData)
	dec := yaml.NewDecoder(strings.NewReader(string(configData)))
	dec.KnownFields(true)
	if err := dec.Decode(ic); err != nil {
		return fmt.Errorf("failed to parse image configuration: %w", err)
	}

	if ic.Include != "" {
		log.Infof("including %s for configuration", ic.Include)

		included := &ImageConfiguration{}

		if err := included.load(ctx, ic.Include, includePaths, configHasher, includeStack); err != nil {
			return fmt.Errorf("failed to read include file: %w", err)
		}

		if err := included.MergeInto(ic); err != nil {
			return fmt.Errorf("failed to merge included configuration: %w", err)
		}
	}

	// Check accounts on the merged result, so an include cannot contribute a
	// user the top-level configuration would have been refused for.
	if err := ic.Accounts.validate(); err != nil {
		return err
	}

	ic.Contents.BuildRepositories = trimRepos(ic.Contents.BuildRepositories)
	ic.Contents.RuntimeOnlyRepositories = trimRepos(ic.Contents.RuntimeOnlyRepositories)
	ic.Contents.Repositories = trimRepos(ic.Contents.Repositories)

	// The top level components restriction is on the conservative side. Some of them would probably work out of the box.
	// If someone needs any of them, it should be a matter of testing and hopefully doing minor changes.
	if ic.Contents.BaseImage != nil {
		if !cmp.Equal((ImageEntrypoint{}), ic.Entrypoint) ||
			ic.Cmd != "" ||
			ic.StopSignal != "" ||
			ic.WorkDir != "" ||
			!cmp.Equal((ImageAccounts{}), ic.Accounts) ||
			len(ic.Environment) != 0 ||
			len(ic.Paths) != 0 ||
			len(ic.Annotations) != 0 {
			return fmt.Errorf("when using base image, the only supported image specification are: contents, archs and includes")
		}
	}

	return nil
}

func trimRepos(repos []string) []string {
	result := make([]string, 0, len(repos))
	for _, repo := range repos {
		repo = strings.TrimRight(repo, "/")
		result = append(result, repo)
	}
	return result
}

// Merge this configuration into the target, with the target taking precedence.
func (ic *ImageConfiguration) MergeInto(target *ImageConfiguration) error {
	if reflect.ValueOf(target.Entrypoint).IsZero() {
		target.Entrypoint = ic.Entrypoint
	}
	if target.Cmd == "" {
		target.Cmd = ic.Cmd
	}
	if target.StopSignal == "" {
		target.StopSignal = ic.StopSignal
	}
	if target.WorkDir == "" {
		target.WorkDir = ic.WorkDir
	}
	if target.Layering == nil {
		target.Layering = ic.Layering
	}
	if target.Format == "" {
		target.Format = ic.Format
	}
	if target.Certificates == nil {
		target.Certificates = ic.Certificates
	}
	if len(target.Archs) == 0 {
		target.Archs = ic.Archs
	}
	if err := ic.Accounts.MergeInto(&target.Accounts); err != nil {
		return err
	}
	if target.Environment == nil && ic.Environment != nil {
		target.Environment = maps.Clone(ic.Environment)
	} else {
		for k, v := range ic.Environment {
			if _, ok := target.Environment[k]; !ok {
				target.Environment[k] = v
			}
		}
	}
	target.Paths = slices.Concat(ic.Paths, target.Paths)
	if target.Annotations == nil && ic.Annotations != nil {
		target.Annotations = maps.Clone(ic.Annotations)
	} else {
		for k, v := range ic.Annotations {
			if _, ok := target.Annotations[k]; !ok {
				target.Annotations[k] = v
			}
		}
	}

	target.Volumes = slices.Concat(ic.Volumes, target.Volumes)

	// Update the contents.
	return ic.Contents.MergeInto(&target.Contents)
}

// validate rejects users and groups that must never reach /etc/passwd and
// /etc/group. It runs both when a configuration is loaded (after includes
// are merged) and in Validate, and does not mutate the accounts.
func (a *ImageAccounts) validate() error {
	for _, u := range a.Users {
		if u.UserName == "" {
			return fmt.Errorf("configured user %v has no configured user name", u)
		}

		if u.UID == 0 {
			return fmt.Errorf("configured user %v has UID 0 (to run as root, use `run-as: 0`)", u)
		}
	}

	for _, g := range a.Groups {
		if g.GroupName == "" {
			return fmt.Errorf("configured group %v has no configured group name", g)
		}
	}
	return nil
}

func (a *ImageAccounts) MergeInto(target *ImageAccounts) error {
	if target.RunAs == "" {
		target.RunAs = a.RunAs
	}
	target.Users = slices.Concat(a.Users, target.Users)
	target.Groups = slices.Concat(a.Groups, target.Groups)
	return nil
}

func (i *ImageContents) MergeInto(target *ImageContents) error {
	target.Keyring = slices.Concat(i.Keyring, target.Keyring)
	// Load-bearing: the locked config is produced via input.MergeInto, so a
	// field omitted here is silently dropped from the dedup key and /etc/apko.json.
	target.RuntimeKeyring = slices.Concat(i.RuntimeKeyring, target.RuntimeKeyring)
	target.BuildRepositories = slices.Concat(i.BuildRepositories, target.BuildRepositories)
	target.RuntimeOnlyRepositories = slices.Concat(i.RuntimeOnlyRepositories, target.RuntimeOnlyRepositories)
	target.Repositories = slices.Concat(i.Repositories, target.Repositories)
	target.Packages = slices.Concat(i.Packages, target.Packages)
	if target.BaseImage == nil {
		target.BaseImage = i.BaseImage
	}
	return nil
}

// Load - loads an image configuration given a configuration file path.
// Populates configHasher with the configuration data loaded from the imageConfigPath and the other referenced files.
// You can pass any dummy hasher (like fnv.New32()), if you don't care about the hash of the configuration.
//
// Deprecated: This will be removed in a future release.
func (ic *ImageConfiguration) Load(ctx context.Context, imageConfigPath string, includePaths []string, configHasher hash.Hash) error {
	return ic.load(ctx, imageConfigPath, includePaths, configHasher, nil)
}

func (ic *ImageConfiguration) load(ctx context.Context, imageConfigPath string, includePaths []string, configHasher hash.Hash, includeStack []string) error {
	resolvedPath, err := paths.ResolvePath(imageConfigPath, includePaths)
	if err != nil {
		return err
	}

	canonicalPath, err := filepath.Abs(resolvedPath)
	if err != nil {
		return err
	}
	if evaluatedPath, err := filepath.EvalSymlinks(canonicalPath); err == nil {
		canonicalPath = evaluatedPath
	}

	if slices.Contains(includeStack, canonicalPath) {
		cycle := append(slices.Clone(includeStack), canonicalPath)
		return fmt.Errorf("recursive include detected: %s", strings.Join(cycle, " -> "))
	}

	data, err := os.ReadFile(resolvedPath)
	if err != nil {
		return err
	}

	return ic.parse(ctx, data, includePaths, configHasher, append(includeStack, canonicalPath))
}

// Do preflight checks and mutations on an image configuration.
func (ic *ImageConfiguration) Validate() error {
	if ic.Entrypoint.Type == "service-bundle" {
		if err := ic.ValidateServiceBundle(); err != nil {
			return err
		}
	}

	if err := ic.Accounts.validate(); err != nil {
		return err
	}

	for i, u := range ic.Accounts.Users {
		if u.HomeDir == "" {
			ic.Accounts.Users[i].HomeDir = "/home/" + u.UserName
		}
	}

	if ic.Format != "" && !ic.Format.Valid() {
		return fmt.Errorf("invalid layer format %q (must be %q or %q)", ic.Format, LayerFormatTar, LayerFormatErofs)
	}

	if ic.Certificates != nil {
		for _, additional := range ic.Certificates.Additional {
			if additional.Name == "" {
				return fmt.Errorf("configured additional certificate has no name")
			}
			if !certNameRegex.MatchString(additional.Name) {
				return fmt.Errorf("configured additional certificate %q has an invalid name, it must match %s", additional.Name, certNameRegex.String())
			}
		}
	}
	seen := make(map[string]struct{}, len(ic.Contents.RuntimeKeyring))
	for _, key := range ic.Contents.RuntimeKeyring {
		if key.Name == "" {
			return fmt.Errorf("configured runtime_keyring entry has no name")
		}
		if key.Content == "" {
			return fmt.Errorf("runtime_keyring entry %q has no content", key.Name)
		}
		if !certNameRegex.MatchString(key.Name) {
			return fmt.Errorf("runtime_keyring entry %q has an invalid name, it must match %s", key.Name, certNameRegex.String())
		}
		if _, dup := seen[key.Name]; dup {
			return fmt.Errorf("runtime_keyring entry %q is a duplicate", key.Name)
		}
		seen[key.Name] = struct{}{}
	}
	return nil
}

// Do preflight checks and mutations on an image configured to manage
// a service bundle.
func (ic *ImageConfiguration) ValidateServiceBundle() error {
	ic.Entrypoint.Command = "/bin/s6-svscan /sv"

	// Leave an existing s6 entry alone, so an exact pin keeps the package
	// list fully pinned and running Validate again changes nothing.
	hasS6 := slices.ContainsFunc(ic.Contents.Packages, func(pkg string) bool {
		name, _, _ := strings.Cut(pkg, "@")
		if i := strings.IndexAny(name, "=<>~"); i >= 0 {
			name = name[:i]
		}
		return name == "s6"
	})
	if !hasS6 {
		ic.Contents.Packages = append(ic.Contents.Packages, "s6")
	}

	return nil
}

func (ic *ImageConfiguration) Summarize(ctx context.Context) {
	log := clog.FromContext(ctx)

	log.Infof("image configuration:")
	log.Infof("  contents:")
	log.Infof("    build repositories: %v", redactedRepositories(ic.Contents.BuildRepositories))
	log.Infof("    runtime repositories: %v", redactedRepositories(ic.Contents.RuntimeOnlyRepositories))
	log.Infof("    repositories: %v", redactedRepositories(ic.Contents.Repositories))
	log.Infof("    keyring:      %v", redactedKeyring(ic.Contents.Keyring))
	log.Infof("    packages:     %v", ic.Contents.Packages)
	if ic.Entrypoint.Type != "" || ic.Entrypoint.Command != "" || len(ic.Entrypoint.Services) != 0 {
		log.Infof("  entrypoint:")
		log.Infof("    type:    %s", ic.Entrypoint.Type)
		log.Infof("    command:     %s", ic.Entrypoint.Command)
		log.Infof("    service: %v", ic.Entrypoint.Services)
		log.Infof("    shell fragment: %v", ic.Entrypoint.ShellFragment)
	}
	if ic.Cmd != "" {
		log.Infof("  cmd: %s", ic.Cmd)
	}
	if ic.StopSignal != "" {
		log.Infof("  stop signal: %s", ic.StopSignal)
	}

	if ic.Accounts.RunAs != "" || len(ic.Accounts.Users) != 0 || len(ic.Accounts.Groups) != 0 {
		log.Infof("  accounts:")
		log.Infof("    runas:  %s", ic.Accounts.RunAs)
		log.Infof("    users:")
		for _, u := range ic.Accounts.Users {
			log.Infof("      - uid=%d(%s) gid=%d", u.UID, u.UserName, gidToInt(u.GID))
		}
		log.Infof("    groups:")
		for _, g := range ic.Accounts.Groups {
			log.Infof("      - gid=%d(%s) members=%v", g.GID, g.GroupName, g.Members)
		}
	}
	if len(ic.Annotations) > 0 {
		log.Infof("    annotations:")
		for k, v := range ic.Annotations {
			log.Infof("      %s: %s", k, v)
		}
	}
}

func gidToInt(gid GID) uint32 {
	if gid == nil {
		return 0
	}
	return *gid
}
