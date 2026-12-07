# Apko Release Process

## Automated releases

Apko uses an automated release process via GitHub Actions. Releases are handled by the [`Release` action](https://github.com/chainguard-dev/apko/actions/workflows/release.yaml).

### Tag-driven releases

A release is cut when a version tag (`vX.Y.Z`) is pushed. Tags are pushed by
mono's publish. The tag push starts the workflow, which re-runs itself on `main`
so release artifacts are signed as `release.yaml@refs/heads/main`. The workflow
does not create tags.

### Manual releases

To build a release for a tag that has no release yet, for example after a failed
run:

1. Go to the [Release workflow](https://github.com/chainguard-dev/apko/actions/workflows/release.yaml)
2. Click **"Run workflow"**
3. Select the `main` branch
4. Enter the tag, for example `v1.2.3`
5. Click **"Run workflow"**

The tag must already exist and be on `main`. If a failed run left a draft
release for the tag, delete the draft first. Releases are immutable, so a tag
that already has a published release cannot be rebuilt.

### Monitor the release automation

The release job takes 20 to 30 minutes to execute and will:
- Generate release notes
- Build and sign release artifacts with Cosign
- Publish the release to GitHub

Once the `Release` action has completed successfully, find your release on
the [releases page](https://github.com/chainguard-dev/apko/releases)

You can make editorial changes to the release notes after automation completes if needed.

### Update dependents

Apko is used as a library in [Melange](https://github.com/chainguard-dev/melange), [`wolfictl`](https://wolfi.dev/wolifctl), and [`terraform-provider-apko`](https://github.com/chainguard-dev/terraform-provider-apko), among others.

When you cut a release of Apko, particularly when it's to update a vulnerable dependency, you'll probably also want to pick up those changes in Apko's dependents.

## Minor releases

Occasionally there are large or breaking changes to Apko that we want to highlight with a new minor release.
A minor release should be cut shortly after a breaking change is made, so that regular patch releases don't release breaking changes.

The process for cutting a release is exactly the same as above, except that the tag is a new minor version.

For example, if the latest version is `v0.11.5`, create a minor release `v0.12.0`.

### Release [`terraform-provider-apko`](https://github.com/chainguard-dev/terraform-provider-apko)

For consistency, we prefer to keep minor releases of Apko in-line with minor releases of the Terraform provider.

This means that when you cut `v0.12.0`, we should also cut a release of tf-apko to `v0.12.0`.

We don't bother trying to keep patch releases in-sync between these repos, so you don't have to do this on every new patch release.
