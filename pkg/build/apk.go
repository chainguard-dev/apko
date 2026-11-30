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

package build

import (
	"context"
	"fmt"

	"go.opentelemetry.io/otel"
	"golang.org/x/sync/errgroup"
	"k8s.io/apimachinery/pkg/util/sets"
)

func dedup(lists ...[]string) []string {
	seen := sets.New[string]()
	out := make([]string, 0)
	for _, list := range lists {
		for _, item := range list {
			if !seen.Has(item) {
				seen.Insert(item)
				out = append(out, item)
			}
		}
	}
	return out
}

func (bc *Context) postBuildSetApk(ctx context.Context) error {
	// When building on top of base image, we add "artificial" apkindex to repositories that is
	// stored in some temp path. After build is done we need to bring the repositories file to
	// clean state so that image builds are byte identical.
	//
	// We do not include the build-time repositories here, because this is
	// what defines the /etc/apk/repositories file in the final image.
	runtimeRepos := dedup(
		bc.ic.Contents.Repositories,
		bc.ic.Contents.RuntimeOnlyRepositories,
		bc.o.ExtraRepos,
	)
	if err := bc.apk.SetRepositories(ctx, runtimeRepos); err != nil {
		return fmt.Errorf("failed to set apk repositories: %w", err)
	}

	regularRuntimeRepos := dedup(bc.ic.Contents.Repositories, bc.o.ExtraRepos)
	if err := bc.apk.InitRuntimeKeys(ctx, regularRuntimeRepos...); err != nil {
		return fmt.Errorf("failed to initialize runtime repository keys: %w", err)
	}

	// Runtime-only repositories are not needed to build the image. Their key
	// discovery must not make builds fail or wait through the retry policy used
	// for build-time repositories.
	regularRuntimeRepoSet := sets.New(regularRuntimeRepos...)
	var runtimeOnlyRepos []string
	for _, repo := range dedup(bc.ic.Contents.RuntimeOnlyRepositories) {
		if regularRuntimeRepoSet.Has(repo) {
			continue
		}
		runtimeOnlyRepos = append(runtimeOnlyRepos, repo)
	}
	if err := bc.apk.InitRuntimeOnlyKeys(ctx, runtimeOnlyRepos...); err != nil {
		return fmt.Errorf("failed to initialize runtime-only repository keys: %w", err)
	}

	if len(runtimeRepos) > 0 {
		keyring := sets.List(sets.New(bc.ic.Contents.Keyring...).Insert(bc.o.ExtraKeyFiles...))
		if err := bc.apk.AddRuntimeKeysFromKeyring(keyring...); err != nil {
			return fmt.Errorf("failed to add configured runtime repository keys: %w", err)
		}
	}

	if err := bc.apk.WriteRuntimeKeys(); err != nil {
		return fmt.Errorf("failed to write runtime repository keys: %w", err)
	}
	// TODO(sfc-gh-mhazy) Handle the rest of apk files (scripts, triggers)
	return nil
}

func (bc *Context) initializeApk(ctx context.Context) error {
	ctx, span := otel.Tracer("apko").Start(ctx, "initializeApk")
	defer span.End()

	// We set the repositories file to be the union of all of the
	// repositories when we initialize things, and we overwrite it
	// with just the runtime repositories when we are done.
	//
	// We do not include the runtime-only repositories here, because those repos
	// should not be used at build time.
	buildRepos := dedup(
		bc.ic.Contents.BuildRepositories,
		bc.ic.Contents.Repositories,
		bc.o.ExtraBuildRepos,
		bc.o.ExtraRepos,
	)
	if err := bc.apk.InitDB(ctx, buildRepos...); err != nil {
		return fmt.Errorf("failed to initialize apk database: %w", err)
	}

	var eg errgroup.Group

	eg.Go(func() error {
		keyring := sets.List(sets.New(bc.ic.Contents.Keyring...).Insert(bc.o.ExtraKeyFiles...))
		if err := bc.apk.InitKeyring(ctx, keyring, nil); err != nil {
			return fmt.Errorf("failed to initialize apk keyring: %w", err)
		}
		return nil
	})

	eg.Go(func() error {
		// We add auxiliary repository to resolve packages from the base image.
		if bc.baseimg != nil {
			buildRepos = append(buildRepos, bc.baseimg.APKIndexPath())
		}
		if err := bc.apk.SetRepositories(ctx, buildRepos); err != nil {
			return fmt.Errorf("failed to initialize apk repositories: %w", err)
		}
		return nil
	})

	eg.Go(func() error {
		packages := sets.List(sets.New(bc.ic.Contents.Packages...).Insert(bc.o.ExtraPackages...))
		// Get all packages from base image and merge them into the desired world.
		if bc.baseimg != nil {
			basePkgs := bc.baseimg.InstalledPackages()
			basePkgsNames := make([]string, 0, len(basePkgs))
			for _, basePkg := range basePkgs {
				basePkgsNames = append(basePkgsNames, fmt.Sprintf("%s=%s", basePkg.Name, basePkg.Version))
			}
			packages = append(packages, basePkgsNames...)
		}
		if err := bc.apk.SetWorld(ctx, packages); err != nil {
			return fmt.Errorf("failed to initialize apk world: %w", err)
		}
		return nil
	})

	if err := eg.Wait(); err != nil {
		return err
	}

	return nil
}
