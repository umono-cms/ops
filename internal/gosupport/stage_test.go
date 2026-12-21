package gosupport

import (
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	supported := []string{"go1.27.5", "go1.26.12"}

	tests := []struct {
		toolchain string
		want      Stage
	}{
		{"go1.27.5", Current},
		{"go1.27.1", Current},
		{"go1.28rc1", Current},
		{"go1.26.12", Ending},
		{"go1.26.0", Ending},
		{"go1.25.8", Ended},
		{"go1.21.0", Ended},
	}

	for _, tt := range tests {
		t.Run(tt.toolchain, func(t *testing.T) {
			got, err := Check(tt.toolchain, supported)
			if err != nil {
				t.Fatalf("Check(%q): %v", tt.toolchain, err)
			}
			if got != tt.want {
				t.Errorf("Check(%q) = %v, want %v", tt.toolchain, got, tt.want)
			}
		})
	}
}

func TestCheckOrder(t *testing.T) {
	supported := []string{"go1.26.12", "go1.27.5"}

	tests := []struct {
		toolchain string
		want      Stage
	}{
		{"go1.26.0", Ending},
		{"go1.27.5", Current},
		{"go1.25.8", Ended},
	}

	for _, tt := range tests {
		t.Run(tt.toolchain, func(t *testing.T) {
			got, err := Check(tt.toolchain, supported)
			if err != nil {
				t.Fatalf("Check(%q): %v", tt.toolchain, err)
			}
			if got != tt.want {
				t.Errorf("Check(%q) = %v, want %v", tt.toolchain, got, tt.want)
			}
		})
	}
}

func TestCheckNoSupported(t *testing.T) {
	got, err := Check("go1.26.11", nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if got != Current {
		t.Errorf("Check = %v, want %v", got, Current)
	}
}

func TestCheckInvalid(t *testing.T) {
	supported := []string{"go1.27.5", "go1.26.12"}

	_, err := Check("devel", supported)
	if err == nil {
		t.Fatal("Check returned no error")
	}
	if !strings.Contains(err.Error(), "devel: not a Go version") {
		t.Errorf("error %q does not contain %q", err, "devel: not a Go version")
	}
}
