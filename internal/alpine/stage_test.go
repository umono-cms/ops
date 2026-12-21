package alpine

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// branches are the release branches used by the tests of this file.
var branches = []Branch{
	{Name: "3.25", EOL: time.Date(2028, time.November, 1, 0, 0, 0, 0, time.UTC)},
	{Name: "3.21", EOL: time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)},
}

func TestCheck(t *testing.T) {
	tests := []struct {
		name string
		now  time.Time
		want Stage
	}{
		{"3.21", time.Date(2026, time.July, 31, 23, 59, 59, 0, time.UTC), Current},
		{"3.21", time.Date(2026, time.August, 1, 0, 0, 0, 0, time.UTC), Ending},
		{"3.21", time.Date(2026, time.October, 31, 23, 59, 59, 0, time.UTC), Ending},
		{"3.21", time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC), Ended},
		{"3.25", time.Date(2026, time.December, 21, 0, 0, 0, 0, time.UTC), Current},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			branch, got, err := Check(tt.name, branches, tt.now)
			if err != nil {
				t.Fatalf("Check(%q): %v", tt.name, err)
			}
			if got != tt.want {
				t.Errorf("Check(%q) = %v, want %v", tt.name, got, tt.want)
			}
			if branch.Name != tt.name {
				t.Errorf("Check(%q) returned the branch %q", tt.name, branch.Name)
			}
			if want := branches[0]; tt.name == "3.25" && branch != want {
				t.Errorf("Check(%q) = %v, want %v", tt.name, branch, want)
			}
		})
	}
}

func TestCheckEOL(t *testing.T) {
	now := time.Date(2026, time.July, 31, 23, 59, 59, 0, time.UTC)

	got, _, err := Check("3.21", branches, now)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}

	want := Branch{Name: "3.21", EOL: time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)}
	if got != want {
		t.Errorf("Check = %v, want %v", got, want)
	}
}

func TestCheckInvalid(t *testing.T) {
	now := time.Date(2026, time.December, 21, 0, 0, 0, 0, time.UTC)

	_, _, err := Check("3.19", branches, now)
	if err == nil {
		t.Fatal("Check returned no error")
	}
	if !strings.Contains(err.Error(), "3.19") {
		t.Errorf("error %q does not contain %q", err, "3.19")
	}
}

func TestSupported(t *testing.T) {
	tests := []struct {
		name string
		now  time.Time
		want []string
	}{
		{
			"one branch",
			time.Date(2026, time.December, 21, 0, 0, 0, 0, time.UTC),
			[]string{"3.25"},
		},
		{
			"two branches",
			time.Date(2026, time.October, 1, 0, 0, 0, 0, time.UTC),
			[]string{"3.25", "3.21"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Supported(branches, tt.now)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Supported = %v, want %v", got, tt.want)
			}
		})
	}
}
