package mail

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestLoadConfig(t *testing.T) {
	tests := []struct {
		name string
		port int
	}{
		{name: "TLS", port: 465},
		{name: "STARTTLS", port: 587},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "smtp.json")
			content := `{"host":"smtp.example.com","port":` + strconv.Itoa(test.port) +
				`,"username":"ops@example.com","from":"Ops <ops@example.com>","to":"dev@example.org"}`
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatalf("WriteFile() error = %v", err)
			}

			got, err := LoadConfig(path)
			if err != nil {
				t.Fatalf("LoadConfig() error = %v", err)
			}

			want := Config{
				Host:     "smtp.example.com",
				Port:     test.port,
				Username: "ops@example.com",
				From:     "Ops <ops@example.com>",
				To:       "dev@example.org",
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("LoadConfig() = %+v, want %+v", got, want)
			}
		})
	}
}

func TestLoadConfigRejects(t *testing.T) {
	tests := []struct {
		name    string
		content string
		missing bool
	}{
		{
			name:    "port 25",
			content: `{"host":"smtp.example.com","port":25,"username":"ops@example.com","from":"Ops <ops@example.com>","to":"dev@example.org"}`,
		},
		{
			name:    "port 0",
			content: `{"host":"smtp.example.com","port":0,"username":"ops@example.com","from":"Ops <ops@example.com>","to":"dev@example.org"}`,
		},
		{
			name:    "missing host",
			content: `{"port":465,"username":"ops@example.com","from":"Ops <ops@example.com>","to":"dev@example.org"}`,
		},
		{
			name:    "host with CRLF",
			content: `{"host":"smtp.example.com\r\nX","port":465,"username":"ops@example.com","from":"Ops <ops@example.com>","to":"dev@example.org"}`,
		},
		{
			name:    "empty username",
			content: `{"host":"smtp.example.com","port":465,"username":"","from":"Ops <ops@example.com>","to":"dev@example.org"}`,
		},
		{
			name:    "from that is not an address",
			content: `{"host":"smtp.example.com","port":465,"username":"ops@example.com","from":"not an address","to":"dev@example.org"}`,
		},
		{
			name:    "empty to",
			content: `{"host":"smtp.example.com","port":465,"username":"ops@example.com","from":"Ops <ops@example.com>","to":""}`,
		},
		{
			name:    "password in the settings file",
			content: `{"host":"smtp.example.com","port":465,"username":"ops@example.com","from":"Ops <ops@example.com>","to":"dev@example.org","password":"secret"}`,
		},
		{
			name:    "invalid JSON",
			content: `{`,
		},
		{
			name:    "missing file",
			missing: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "smtp.json")
			if !test.missing {
				if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
					t.Fatalf("WriteFile() error = %v", err)
				}
			}

			if _, err := LoadConfig(path); err == nil {
				t.Error("LoadConfig() error = nil, want an error")
			}
		})
	}
}

func TestReadPassword(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{name: "line feed", content: "s3cret\n"},
		{name: "carriage return and line feed", content: "s3cret\r\n"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "smtp-password")
			if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
				t.Fatalf("WriteFile() error = %v", err)
			}
			if err := os.Chmod(path, 0o600); err != nil {
				t.Fatalf("Chmod() error = %v", err)
			}

			got, err := ReadPassword(path)
			if err != nil {
				t.Fatalf("ReadPassword() error = %v", err)
			}
			if want := "s3cret"; got != want {
				t.Errorf("ReadPassword() = %q, want %q", got, want)
			}
		})
	}
}

func TestReadPasswordRejectsMode(t *testing.T) {
	modes := []os.FileMode{0o644, 0o640, 0o400, 0o700}

	for _, mode := range modes {
		t.Run(mode.String(), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "smtp-password")
			if err := os.WriteFile(path, []byte("s3cret\n"), 0o600); err != nil {
				t.Fatalf("WriteFile() error = %v", err)
			}
			if err := os.Chmod(path, mode); err != nil {
				t.Fatalf("Chmod() error = %v", err)
			}

			_, err := ReadPassword(path)
			if err == nil {
				t.Fatal("ReadPassword() error = nil, want an error")
			}
			if strings.Contains(err.Error(), "s3cret") {
				t.Errorf("ReadPassword() error = %q, want it to not hold the password", err)
			}
		})
	}
}

func TestReadPasswordRejects(t *testing.T) {
	t.Run("directory", func(t *testing.T) {
		if _, err := ReadPassword(t.TempDir()); err == nil {
			t.Error("ReadPassword() error = nil, want an error")
		}
	})

	t.Run("empty file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "smtp-password")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatalf("Chmod() error = %v", err)
		}

		if _, err := ReadPassword(path); err == nil {
			t.Error("ReadPassword() error = nil, want an error")
		}
	})

	t.Run("missing file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "smtp-password")

		if _, err := ReadPassword(path); err == nil {
			t.Error("ReadPassword() error = nil, want an error")
		}
	})
}

func TestDefaultPaths(t *testing.T) {
	t.Run("XDG_CONFIG_HOME", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", "/config")

		config, err := DefaultConfigPath()
		if err != nil {
			t.Fatalf("DefaultConfigPath() error = %v", err)
		}
		if want := "/config/ops/smtp.json"; config != want {
			t.Errorf("DefaultConfigPath() = %q, want %q", config, want)
		}

		password, err := DefaultPasswordPath()
		if err != nil {
			t.Fatalf("DefaultPasswordPath() error = %v", err)
		}
		if want := "/config/ops/smtp-password"; password != want {
			t.Errorf("DefaultPasswordPath() = %q, want %q", password, want)
		}
	})

	t.Run("home directory", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", "relative")
		t.Setenv("HOME", "/home/user")

		config, err := DefaultConfigPath()
		if err != nil {
			t.Fatalf("DefaultConfigPath() error = %v", err)
		}
		if want := "/home/user/.config/ops/smtp.json"; config != want {
			t.Errorf("DefaultConfigPath() = %q, want %q", config, want)
		}

		password, err := DefaultPasswordPath()
		if err != nil {
			t.Fatalf("DefaultPasswordPath() error = %v", err)
		}
		if want := "/home/user/.config/ops/smtp-password"; password != want {
			t.Errorf("DefaultPasswordPath() = %q, want %q", password, want)
		}
	})
}
