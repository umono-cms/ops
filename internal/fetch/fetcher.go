package fetch

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/umono-cms/ops/internal/command"
)

// Repo is a repository the scan fetches.
type Repo struct {
	Name       string // directory name, for example "umono"
	URL        string
	Dockerfile bool // the Alpine branch of the base image of its Dockerfile is checked
}

// Ref is a ref of a repository checked out into its own directory.
type Ref struct {
	Name   string // "main" or a release tag such as "v0.9.3"
	Commit string // full commit hash
	Dir    string
}

// Fetcher keeps a bare clone of each repository under Root/git/<name>.git
// and checks out its refs under Root/refs/<name>/<ref>.
type Fetcher struct {
	Root    string
	Timeout time.Duration // limit for each git command; no limit when zero
	Git     string        // git binary; "git" when empty
}

// git runs git with args and returns its trimmed standard output.
// extraEnv entries are added to the environment.
func (f *Fetcher) git(ctx context.Context, extraEnv []string, args ...string) (string, error) {
	gitBinary := f.Git
	if gitBinary == "" {
		gitBinary = "git"
	}

	env := []string{
		"GIT_TERMINAL_PROMPT=0",
		"GIT_SSH_COMMAND=ssh -o BatchMode=yes",
	}
	env = append(env, extraEnv...)

	out, err := command.Run(ctx, f.Timeout, "", env, gitBinary, args...)
	if err != nil {
		return "", fmt.Errorf("git %s: %w", args[0], err)
	}

	return strings.TrimSpace(string(out)), nil
}

// Fetch updates the clone of repo and checks out its main branch and its latest release tag.
// A repository without a release tag returns only main.
func (f *Fetcher) Fetch(ctx context.Context, repo Repo) ([]Ref, error) {
	bare := filepath.Join(f.Root, "git", repo.Name+".git")
	if _, err := os.Stat(bare); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("fetch %s: %w", repo.Name, err)
		}
		if err := os.MkdirAll(filepath.Dir(bare), 0o755); err != nil {
			return nil, fmt.Errorf("fetch %s: %w", repo.Name, err)
		}
		if _, err := f.git(ctx, nil, "clone", "--quiet", "--bare", repo.URL, bare); err != nil {
			_ = os.RemoveAll(bare)
			return nil, fmt.Errorf("fetch %s: %w", repo.Name, err)
		}
	}

	// The address is given on every fetch: the origin of an older clone may be an address
	// that is no longer in Repos.
	if _, err := f.git(ctx, nil,
		"--git-dir="+bare,
		"fetch",
		"--quiet",
		"--prune",
		"--prune-tags",
		"--force",
		repo.URL,
		"+refs/heads/*:refs/heads/*",
		"+refs/tags/*:refs/tags/*",
	); err != nil {
		return nil, fmt.Errorf("fetch %s: %w", repo.Name, err)
	}

	tagsOutput, err := f.git(ctx, nil, "--git-dir="+bare, "for-each-ref", "--format=%(refname:lstrip=2)", "refs/tags")
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", repo.Name, err)
	}

	type namedRef struct {
		name    string
		fullRef string
	}
	refs := []namedRef{{name: "main", fullRef: "refs/heads/main"}}
	if tag := latestTag(strings.Fields(tagsOutput)); tag != "" {
		refs = append(refs, namedRef{name: tag, fullRef: "refs/tags/" + tag})
	}

	refsDir := filepath.Join(f.Root, "refs", repo.Name)
	if err := os.RemoveAll(refsDir); err != nil {
		return nil, fmt.Errorf("fetch %s: %w", repo.Name, err)
	}
	if err := os.MkdirAll(refsDir, 0o755); err != nil {
		return nil, fmt.Errorf("fetch %s: %w", repo.Name, err)
	}

	result := make([]Ref, 0, len(refs))
	for _, ref := range refs {
		commit, err := f.git(ctx, nil, "--git-dir="+bare, "rev-parse", "--verify", ref.fullRef+"^{commit}")
		if err != nil {
			return nil, fmt.Errorf("fetch %s: %w", repo.Name, err)
		}

		dir := filepath.Join(refsDir, ref.name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("fetch %s: %w", repo.Name, err)
		}
		index := filepath.Join(refsDir, "."+ref.name+".index")
		if _, err := f.git(ctx, []string{"GIT_INDEX_FILE=" + index},
			"--git-dir="+bare,
			"--work-tree="+dir,
			"checkout",
			"--quiet",
			"--force",
			commit,
			"--",
			".",
		); err != nil {
			return nil, fmt.Errorf("fetch %s: %w", repo.Name, err)
		}
		if err := os.Remove(index); err != nil {
			return nil, fmt.Errorf("fetch %s: %w", repo.Name, err)
		}

		result = append(result, Ref{Name: ref.name, Commit: commit, Dir: dir})
	}

	return result, nil
}
