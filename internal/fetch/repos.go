package fetch

import (
	"context"
	"os"
	"path/filepath"
)

// Repos are the repositories of the scheduled scan. Umono, Compono, the CLI and release-checker are
// public and fetched over HTTPS. Registry and ops are private and fetched over SSH
// with their own read-only deploy keys; github-registry and github-ops are host
// aliases in the SSH config of the VPS (see README). Only Umono has a Dockerfile,
// so only its refs have their Alpine branch checked.
var Repos = []Repo{
	{Name: "umono", URL: "https://github.com/umono-cms/umono.git", Dockerfile: true},
	{Name: "compono", URL: "https://github.com/umono-cms/compono.git"},
	{Name: "cli", URL: "https://github.com/umono-cms/cli.git"},
	{Name: "release-checker", URL: "https://github.com/umono-cms/release-checker.git"},
	{Name: "registry", URL: "git@github-registry:umono-cms/registry.git"},
	{Name: "ops", URL: "git@github-ops:umono-cms/ops.git"},
}

// Result is the outcome of fetching one repository.
type Result struct {
	Repo Repo
	Refs []Ref
	Err  error
}

// FetchAll fetches every repository in order. A repository that fails gets its
// error in its Result and does not stop the others.
func (f *Fetcher) FetchAll(ctx context.Context, repos []Repo) []Result {
	results := make([]Result, 0, len(repos))
	for _, repo := range repos {
		refs, err := f.Fetch(ctx, repo)
		results = append(results, Result{Repo: repo, Refs: refs, Err: err})
	}
	return results
}

// DefaultRoot is the directory of the clones on the VPS: ops under the user's cache directory.
func DefaultRoot() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "ops"), nil
}
