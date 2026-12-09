package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/chainguard-dev/clog"
	"github.com/spf13/cobra"

	"chainguard.dev/apko/pkg/apk/apk"
)

const apkKeysDir = "/etc/apk/keys"

func installKeys() *cobra.Command {
	var jwksAllowedOrigins []string

	cmd := &cobra.Command{
		Use:     "install-keys",
		Example: `apko install-keys`,
		Short:   "Discover and install keys for all repositories",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			log := clog.FromContext(ctx)

			a, err := apk.New(ctx, apk.WithJWKSAllowedOrigins(jwksAllowedOrigins...))
			if err != nil {
				return err
			}
			repos, err := a.GetRepositories()
			if err != nil {
				return err
			}
			for _, repo := range repos {
				keys, err := a.DiscoverKeys(ctx, repo)
				if err != nil {
					return err
				}

				if err := writeDiscoveredKeys(apkKeysDir, keys, log.With("repo", repo)); err != nil {
					return err
				}
			}
			return nil
		},
	}
	addJWKSAllowedOriginFlag(cmd, &jwksAllowedOrigins)
	return cmd
}

// writeDiscoveredKeys installs keys found by key discovery into dir.
//
// A discovered key must never replace a key that is already trusted: the
// filename comes from the repository's JWKS "kid", so one repository could
// otherwise swap out another repository's trust anchor. A file that already
// holds the same bytes is left alone, so re-running install-keys is safe. Any
// other existing entry, including a symlink, is an error.
//
// Writes go through os.Root with O_EXCL, so a key can't be written outside
// dir or through a symlink, even if the entry appears after the check.
func writeDiscoveredKeys(dir string, keys []apk.Key, log *clog.Logger) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()

	for _, key := range keys {
		fi, err := root.Lstat(key.ID)
		switch {
		case err == nil:
			if fi.Mode().IsRegular() {
				existing, err := root.ReadFile(key.ID)
				if err != nil {
					return fmt.Errorf("failed to read existing key %s: %w", key.ID, err)
				}
				if bytes.Equal(existing, key.Bytes) {
					log.Infof("%s already installed", filepath.Join(dir, key.ID))
					continue
				}
			}
			return fmt.Errorf("refusing to overwrite existing key %s in %s with a different discovered key", key.ID, dir)
		case !errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("failed to stat key %s: %w", key.ID, err)
		}

		f, err := root.OpenFile(key.ID, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return fmt.Errorf("failed to write key %s: %w", key.ID, err)
		}
		if _, err := f.Write(key.Bytes); err != nil {
			f.Close()
			return fmt.Errorf("failed to write key %s: %w", key.ID, err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("failed to write key %s: %w", key.ID, err)
		}
		log.Infof("wrote %s", filepath.Join(dir, key.ID))
	}
	return nil
}
