package fetch

import "testing"

func TestLatestTag(t *testing.T) {
	tests := []struct {
		name string
		tags []string
		want string
	}{
		{
			name: "numeric patch",
			tags: []string{"v0.9.9", "v0.9.10", "v0.9.2"},
			want: "v0.9.10",
		},
		{
			name: "numeric minor",
			tags: []string{"v0.10.0", "v0.9.99"},
			want: "v0.10.0",
		},
		{
			name: "major",
			tags: []string{"v0.99.99", "v1.0.0"},
			want: "v1.0.0",
		},
		{
			name: "pre-release and other tags are ignored",
			tags: []string{"v0.9.0", "v1.0.0-rc.1", "v1.0", "1.2.0", "v01.2.0", "latest", "v1.2.0+build"},
			want: "v0.9.0",
		},
		{
			name: "no release tag",
			tags: []string{"latest", "v1.0.0-rc.1"},
			want: "",
		},
		{
			name: "no tags",
			tags: nil,
			want: "",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := latestTag(test.tags); got != test.want {
				t.Errorf("latestTag() = %q, want %q", got, test.want)
			}
		})
	}
}
