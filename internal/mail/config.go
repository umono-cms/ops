package mail

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
)

// Config is the SMTP settings file on the VPS. The password is not in it:
// it is in a separate file that ReadPassword reads.
type Config struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	From     string `json:"from"`
	To       string `json:"to"`
}

// configDir returns the directory of the configuration files of ops on the
// VPS: ops under $XDG_CONFIG_HOME, or under ~/.config when XDG_CONFIG_HOME
// is unset or not absolute.
func configDir() (string, error) {
	if dir := os.Getenv("XDG_CONFIG_HOME"); filepath.IsAbs(dir) {
		return filepath.Join(dir, "ops"), nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("home directory: %w", err)
	}

	return filepath.Join(home, ".config", "ops"), nil
}

// DefaultConfigPath is the SMTP settings file on the VPS: ops/smtp.json under
// $XDG_CONFIG_HOME, or under ~/.config when XDG_CONFIG_HOME is unset or not
// absolute.
func DefaultConfigPath() (string, error) {
	dir, err := configDir()
	if err != nil {
		return "", err
	}

	return filepath.Join(dir, "smtp.json"), nil
}

// DefaultPasswordPath is the SMTP password file on the VPS: ops/smtp-password
// under $XDG_CONFIG_HOME, or under ~/.config when XDG_CONFIG_HOME is unset or
// not absolute.
func DefaultPasswordPath() (string, error) {
	dir, err := configDir()
	if err != nil {
		return "", err
	}

	return filepath.Join(dir, "smtp-password"), nil
}

// LoadConfig reads and checks the SMTP settings file. A field that is not
// known is an error, so a password put into the settings file is not ignored
// silently.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read %s: %w", path, err)
	}

	var config Config
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return Config{}, fmt.Errorf("parse %s: %w", path, err)
	}

	if config.Host == "" {
		return Config{}, fmt.Errorf("%s: host is empty", path)
	}
	if strings.ContainsAny(config.Host, "\r\n/: ") {
		return Config{}, fmt.Errorf("%s: host %q has an invalid character", path, config.Host)
	}

	switch config.Port {
	case 465, 587:
	default:
		return Config{}, fmt.Errorf("%s: port %d is not 465 (TLS) or 587 (STARTTLS)", path, config.Port)
	}

	if config.Username == "" {
		return Config{}, fmt.Errorf("%s: username is empty", path)
	}

	if _, err := mail.ParseAddress(config.From); err != nil {
		return Config{}, fmt.Errorf("%s: parse from %q: %w", path, config.From, err)
	}
	if _, err := mail.ParseAddress(config.To); err != nil {
		return Config{}, fmt.Errorf("%s: parse to %q: %w", path, config.To, err)
	}

	return config, nil
}

// ReadPassword reads the SMTP password file. The file must be a regular file
// with mode 600, or it is not read: the password must not be readable by
// other users of the VPS. No error holds the password.
func ReadPassword(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	if info.Mode().Perm() != 0o600 {
		return "", fmt.Errorf("%s has mode %o, want 600", path, info.Mode().Perm())
	}

	data, err := io.ReadAll(file)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}

	password := strings.TrimSuffix(string(data), "\n")
	password = strings.TrimSuffix(password, "\r")
	if password == "" {
		return "", fmt.Errorf("%s is empty", path)
	}

	return password, nil
}
