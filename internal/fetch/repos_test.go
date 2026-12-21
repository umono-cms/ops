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
