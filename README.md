# ops

Infrastructure jobs of Umono that run on the VPS. The first job is the scheduled `govulncheck` scan of Umono's repositories.

## Files on the VPS

### Clones

The scan keeps its clones under `~/.cache/ops/` (`$XDG_CACHE_HOME/ops/` when `XDG_CACHE_HOME` is set):

- `git/<repo>.git`: a bare clone of each scanned repository. The first run clones it, later runs only fetch. The fetch mirrors the remote, so deleted and moved tags are followed.
- `refs/<repo>/<ref>`: the tree of `main` and of the latest release tag of the repository. These directories are recreated on every run.

The whole directory can be deleted. The next run clones the repositories again.

### Go and govulncheck

Each ref is scanned with `govulncheck -format json` and the Go of the `toolchain` line of its `go.mod`, set through `GOTOOLCHAIN`. A ref without a `toolchain` line is scanned with the toolchain of ops's own `go.mod`.

- Go is installed for the user that runs the scan. The `go` command downloads the toolchain of each ref into the module cache (`~/go/pkg/mod/`) on first use.
- `govulncheck` is installed with the version in the CI workflow (`.github/workflows/ci.yml`): `go install golang.org/x/vuln/cmd/govulncheck@<version>`. It lands in `~/go/bin/`.
- The scan needs to reach `proxy.golang.org` for toolchains and modules and `vuln.go.dev` for the vulnerability database.

### SSH

Umono, Compono and the CLI are fetched over HTTPS. Registry and ops are private and are fetched over SSH, each with its own read-only deploy key. Because the keys are different, the clone URLs use the host aliases `github-registry` and `github-ops` (`git@github-registry:umono-cms/registry.git`), which `~/.ssh/config` defines:

```
Host github-registry
	HostName github.com
	User git
	IdentityFile ~/.ssh/ops_registry
	IdentitiesOnly yes

Host github-ops
	HostName github.com
	User git
	IdentityFile ~/.ssh/ops_ops
	IdentitiesOnly yes
```

- `~/.ssh/ops_registry` and `~/.ssh/ops_ops` are the private keys. Their public keys are added to the registry and ops repositories as read-only deploy keys.
- Git runs with `GIT_TERMINAL_PROMPT=0` and SSH with `BatchMode=yes`, so nothing is asked during a run. GitHub's host keys must therefore already be in `~/.ssh/known_hosts`. Check them against the fingerprints GitHub publishes.
