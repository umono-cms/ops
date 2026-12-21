# ops

Infrastructure jobs of Umono that run on the VPS. The first job is the scheduled `govulncheck` scan of Umono's repositories.

ops is Umono's own infrastructure and is not written to be run for other projects: the scanned repositories, the e-mails and the files on the VPS are Umono's. It is public so that the code of the scan that the `SECURITY.md` of [Umono](https://github.com/umono-cms/umono/blob/main/SECURITY.md) and of [Compono](https://github.com/umono-cms/compono/blob/main/SECURITY.md) describe can be read.

## Commands

- `ops run` is the run of the timer. It fetches and scans the repositories and sends at most one e-mail. Its sections are the new vulnerabilities, the vulnerabilities whose fixed version is seen for the first time, the deprecated modules and retracted versions seen for the first time, the Go versions near or past the end of their support seen for the first time, the Alpine branches near or past the end of their support seen for the first time, the refs that could not be fetched or scanned, the other errors of the run and, when it is due, the weekly summary. An empty section is left out, and a run with nothing to show sends no e-mail. The subject names the sections with fixed text and counts only, for example `[ops] 5 new vulnerabilities, weekly summary`. The vulnerability IDs are in the body.
- `ops summary` scans and sends the summary now. It does not change the time of the weekly summary, so the weekly summary keeps its day.

Every vulnerability is written as the same block: its ID, a link to `pkg.go.dev` when the ID is one of the Go vulnerability database, and for each affected ref the repo, the ref, the module and the fixed version, or that there is none yet. A summary sent in the same e-mail as new notifications does not write their vulnerabilities again.

Every scanned ref also reads its whole build list, direct and indirect modules, with `go list -m -u -json -mod=readonly all` and the same Go as its scan. A module that its owner marked as deprecated in its `go.mod`, and a version that its owner retracted, are reported with the repo, the ref, the module, the version used and the owner's message. A deprecated module is reported once, whatever its version, and a retracted version once per version. The weekly summary lists those that a ref still uses, and one that no ref uses any more drops out of it. A module whose owner did not mark it is not seen. When the build list of a ref cannot be read, this is an error of the run and its vulnerabilities still count.

The `toolchain` line of every scanned ref is compared with the Go versions that Go supports, read once per run from `https://go.dev/dl/?mode=json` (its stable releases). Go supports each minor until two newer minors are released. When a newer minor than the ref's is released, the ref is reported with its support ending with the next minor; when its minor is no longer supported, it is reported again with its support ended. Each stage of a minor is reported once, whatever the patch, with the repo, the ref, the `toolchain` and the supported versions. The weekly summary lists the refs that are still in one of the stages. A ref without a `toolchain` line, scanned with ops's own toolchain, is not checked. When `go.dev` cannot be reached, this is an error of the run and the summary says that the Go versions were not checked.

The `Dockerfile` of every scanned Umono ref is checked against the support of its Alpine branch. Only Umono has a `Dockerfile`, so the other repositories are not checked. The branch is read from the image of the last `FROM` line, the base of the image: `FROM alpine:3.25@sha256:<digest>` is the branch `3.25`, and a tag with a patch such as `alpine:3.25.1` is its branch too. The end of support is that of the branch's `main` repository, read once per run from `https://alpinelinux.org/releases.json`, which Alpine publishes. The shorter support of the `community` repository is not followed. When the support ends within three months, the ref is reported with the day it ends; when the support has ended, it is reported again. Each stage of a branch is reported once, with the repo, the ref, the branch, the day its support ends and the branches whose support goes on. The weekly summary lists the refs that are still in one of the stages. A ref without a `Dockerfile` is not checked. A `FROM` line that does not name an Alpine branch, for example `alpine:latest`, `alpine:edge` or another image, and a branch that Alpine does not list are errors of the run. When `alpinelinux.org` cannot be reached, this is an error of the run and the summary says that the Alpine branches were not checked.

Only one run works at a time: a run started by hand while the timer's run works waits for it (`~/.local/state/ops/lock`). Any error ends the command with code 1 and is written to stderr, so `systemctl --user status ops` shows the run as failed and the journal holds the error. An e-mail that could not be sent is reported only there: no separate failure e-mail is sent over the same SMTP. Each git command has a limit of 2 minutes, each `govulncheck` run 10 minutes, each `go list` run 2 minutes, the request to `go.dev` 1 minute, the request to `alpinelinux.org` 1 minute and each e-mail 1 minute.

## Installation on the VPS

ops is installed from its latest release tag for the user that runs the scan. No root is needed except for `loginctl enable-linger`.

1. Install Go in `~/.local/go/` and `govulncheck` (see *Go and govulncheck* below), then ops itself: `GOPRIVATE=github.com/umono-cms/ops go install github.com/umono-cms/ops@<tag>`. Both land in `~/go/bin/`. The private repository is fetched over SSH, for example with `git config --global url."git@github-ops:umono-cms/ops".insteadOf https://github.com/umono-cms/ops`.
2. Create the files of *Files on the VPS*: the SMTP settings and password and the SSH configuration.
3. Install the units and start the timer:

   ```
   mkdir -p ~/.config/systemd/user
   cp systemd/ops.service systemd/ops.timer ~/.config/systemd/user/
   systemctl --user daemon-reload
   systemctl --user enable --now ops.timer
   ```

4. Let the user's units run without a login: `sudo loginctl enable-linger <user>`. Without it the timer stops when the user logs out.

The units are in `systemd/`:

- `ops.timer` runs the scan at 00:00, 06:00, 12:00 and 18:00 (`OnCalendar=*-*-* 00/6:00:00`). `Persistent=true` makes up for a run missed while the VPS was off.
- `ops.service` runs `~/go/bin/ops run` with `PATH` set to `~/go/bin`, `~/.local/go/bin` and the system directories, because the `PATH` of a user service is limited and `govulncheck` runs `go` from `PATH`. `TimeoutStartSec=4h` stops a run that hangs, because the timer never starts a service that is still running.

Check the timer with `systemctl --user list-timers ops.timer` and the last run with `systemctl --user status ops` and `journalctl --user -u ops`.

## Files on the VPS

### Clones

The scan keeps its clones under `~/.cache/ops/` (`$XDG_CACHE_HOME/ops/` when `XDG_CACHE_HOME` is set):

- `git/<repo>.git`: a bare clone of each scanned repository. The first run clones it, later runs only fetch. The fetch mirrors the remote, so deleted and moved tags are followed.
- `refs/<repo>/<ref>`: the tree of `main` and of the latest release tag of the repository. These directories are recreated on every run.

The whole directory can be deleted. The next run clones the repositories again.

### State

What earlier e-mails reported is kept in `~/.local/state/ops/state.json` (`$XDG_STATE_HOME/ops/state.json` when `XDG_STATE_HOME` is set). For each vulnerability ID it lists the modules and the fixed version reported for each one (`""` while there is none). `deprecated` lists the deprecated modules and `retracted` the retracted versions (`module@version`) that were reported. `go_ending` lists the Go minors (`go1.26`) whose support was reported to end with the next minor and `go_ended` those whose end of support was reported. `alpine_ending` lists the Alpine branches (`3.21`) whose support was reported to end within three months and `alpine_ended` those whose end of support was reported. All six are left out while they are empty. `summary` is when the last weekly summary was sent:

```json
{
  "vulns": {
    "GO-2023-2102": {
      "golang.org/x/net": "v0.17.0",
      "stdlib": "v1.21.3"
    }
  },
  "deprecated": [
    "github.com/golang/protobuf"
  ],
  "retracted": [
    "example.com/mod@v1.2.0"
  ],
  "go_ending": [
    "go1.26"
  ],
  "go_ended": [
    "go1.25"
  ],
  "alpine_ending": [
    "3.21"
  ],
  "alpine_ended": [
    "3.20"
  ],
  "summary": "2026-11-18T06:00:03Z"
}
```

- The file is written to a temporary file in the same directory and renamed, so it is never half written.
- The notifications of a run, its deprecated modules and retracted versions, its stages of the Go support and of the Alpine support and the time of its summary are recorded only after the run's e-mail is sent. When the e-mail cannot be sent, the file does not change and the next run sends the same notifications and the summary again. When the e-mail is sent but the file cannot be written, the error goes to the journal and the next run sends them again too.
- The weekly summary is sent by the first run on a UTC date at least 7 days after the date of `summary`, or by the first run when `summary` is missing. A summary asked for by hand does not change `summary`.
- A missing file is the first run. A file that cannot be read or parsed stops the run before the scan, and the run's e-mail holds only that error. Do not delete or reset it: every vulnerability would be reported again.
- The file is read strictly: an unknown field, data after the object and a missing or `null` `vulns` are errors. The empty state is `{"vulns": {}}`. `deprecated`, `retracted`, `go_ending`, `go_ended`, `alpine_ending` and `alpine_ended` are optional, so the file of v0.1.0 still loads.

### Go and govulncheck

Each ref is scanned with `govulncheck -format json`, and its build list is read with `go list -m -u`, with the Go of the `toolchain` line of its `go.mod`, set through `GOTOOLCHAIN`. A ref without a `toolchain` line is scanned with the toolchain of ops's own `go.mod`.

- Go is installed for the user that runs the scan, in `~/.local/go/` (its `go` command is `~/.local/go/bin/go`). The `go` command downloads the toolchain of each ref into the module cache (`~/go/pkg/mod/`) on first use.
- The minor of the Go on the VPS is the minor of the `toolchain` line of ops's own `go.mod`. When that line moves to a new minor, the Go on the VPS moves to it too, and `govulncheck` is installed again with it: `govulncheck` cannot read a `go` line newer than the Go that built it, and fails with "package requires newer Go version".
- `govulncheck` is installed with the version in the CI workflow (`.github/workflows/ci.yml`): `go install golang.org/x/vuln/cmd/govulncheck@<version>`. It lands in `~/go/bin/`.
- The scan needs to reach `proxy.golang.org` for toolchains, modules and the deprecations and retractions of the modules, `vuln.go.dev` for the vulnerability database, `go.dev` for the supported Go versions and `alpinelinux.org` for the end of support of the Alpine branches.

### SMTP

E-mails are sent from an account that is used only for sending. The settings are in `~/.config/ops/smtp.json` (`$XDG_CONFIG_HOME/ops/smtp.json` when `XDG_CONFIG_HOME` is set):

```json
{
  "host": "smtp.example.com",
  "port": 465,
  "username": "ops@example.com",
  "from": "ops <ops@example.com>",
  "to": "security@example.org"
}
```

- `port` is `465` (direct TLS) or `587` (STARTTLS). Other ports are an error. On `587` a server that does not offer STARTTLS gets neither the password nor the e-mail.
- The certificate of the server is verified with the system's CA certificates.
- Fields that ops does not know are an error, so the password cannot be put into this file by mistake.

The password is alone in `~/.config/ops/smtp-password`, next to the settings. One trailing line break is ignored. The file is read only when its mode is `600`. Create it without the password in the shell history, for example with `install -m 600 /dev/null ~/.config/ops/smtp-password` and an editor.

### SSH

Umono, Compono, the CLI and release-checker are fetched over HTTPS. Registry and ops are private and are fetched over SSH, each with its own read-only deploy key. Because the keys are different, the clone URLs use the host aliases `github-registry` and `github-ops` (`git@github-registry:umono-cms/registry.git`), which `~/.ssh/config` defines:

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

## Releases

A release is opened by `.github/workflows/release.yml` when a `vMAJOR.MINOR.PATCH` tag is pushed. Tag `main` while its CI is green and push the tag, for example `git tag v0.2.0 main` and `git push origin v0.2.0`.

- The workflow first runs the tests and `govulncheck`, the same jobs as the CI. If either fails, no release is opened. The tag stays and still counts as the latest release tag, which the VPS runs and the scan scans, so tag only a green `main`.
- GoReleaser then opens the release. Its notes are written from the commits since the previous tag, grouped as Features (`feat`), Bug Fixes (`fix`) and Others.
- The release has no files: no binary, archive or checksum. The VPS installs ops with `go install` from the tag (see *Installation on the VPS*), which Go's checksum database verifies.
- GoReleaser is downloaded at a fixed version and checked against its SHA-256, and a hash that does not match opens no release. To update it, change `GORELEASER_VERSION` and take `GORELEASER_SHA256` from the line of `goreleaser_Linux_x86_64.tar.gz` in the `checksums.txt` of that GoReleaser release.
- The workflow uses no secret of its own, only the `GITHUB_TOKEN` that GitHub gives it. Only the job that opens the release can write to the repository.

## License

[MIT](LICENSE)
