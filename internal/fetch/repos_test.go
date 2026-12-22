package fetch

import "testing"

// TestReposCheckTheDockerfileOfUmonoOnly checks that only Umono has its
// Dockerfile checked, because only Umono has a Dockerfile.
func TestReposCheckTheDockerfileOfUmonoOnly(t *testing.T) {
	for _, repo := range Repos {
		want := repo.Name == "umono"
		if repo.Dockerfile != want {
			t.Errorf("Repos repo %q Dockerfile = %v, want %v", repo.Name, repo.Dockerfile, want)
		}
	}
}

// TestReposFetchReleaseCheckerOverHTTPS checks that release-checker is
// fetched over HTTPS and that it has no Dockerfile checked.
func TestReposFetchReleaseCheckerOverHTTPS(t *testing.T) {
	var found []Repo
	for _, repo := range Repos {
		if repo.Name == "release-checker" {
			found = append(found, repo)
		}
	}
	if len(found) != 1 {
		t.Fatalf("Repos has %d entries named %q, want 1", len(found), "release-checker")
	}
	if want := "https://github.com/umono-cms/release-checker.git"; found[0].URL != want {
		t.Errorf("Repos repo %q URL = %q, want %q", found[0].Name, found[0].URL, want)
	}
	if found[0].Dockerfile {
		t.Errorf("Repos repo %q Dockerfile = true, want false", found[0].Name)
	}
}

// TestReposFetchOnlyRegistryOverSSH checks that every repo but registry is
// fetched over HTTPS and that registry is fetched over SSH.
func TestReposFetchOnlyRegistryOverSSH(t *testing.T) {
	for _, repo := range Repos {
		want := "https://github.com/umono-cms/" + repo.Name + ".git"
		if repo.Name == "registry" {
			want = "git@github-registry:umono-cms/registry.git"
		}
		if repo.URL != want {
			t.Errorf("Repos repo %q URL = %q, want %q", repo.Name, repo.URL, want)
		}
	}
}
