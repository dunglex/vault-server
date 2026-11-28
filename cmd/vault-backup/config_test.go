package main

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func validArguments() Arguments {
	return Arguments{
		Url:          "https://vault.example/api",
		Token:        "managed-token",
		SecretName:   "kv",
		SecretPath:   "app/database",
		OutputMode:   "file",
		OutputFormat: "env",
		OutputPath:   "backup.env",
	}
}

func TestValidateArgumentsAcceptsValidTokenBackup(t *testing.T) {
	if err := validateArguments(validArguments()); err != nil {
		t.Fatal(err)
	}
}

func TestValidateArgumentsRejectsInvalidConfiguration(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Arguments)
		want   string
	}{
		{"missing URL", func(a *Arguments) { a.Url = "" }, "url is required"},
		{"relative URL", func(a *Arguments) { a.Url = "vault.example/api" }, "absolute http or https URL"},
		{"unsupported URL scheme", func(a *Arguments) { a.Url = "ftp://vault.example" }, "absolute http or https URL"},
		{"missing authentication", func(a *Arguments) { a.Token = "" }, "either token or user/pass is required"},
		{"partial user authentication", func(a *Arguments) { a.Token = ""; a.User = "admin" }, "user and pass must be provided together"},
		{"mixed authentication", func(a *Arguments) { a.User = "admin"; a.Pass = "password" }, "token cannot be combined"},
		{"missing certificate", func(a *Arguments) { a.ClientCert = "client.pem" }, "client_cert and client_key"},
		{"insecure custom CA", func(a *Arguments) { a.Insecure = true; a.CACert = "ca.pem" }, "insecure cannot be combined"},
		{"missing mount", func(a *Arguments) { a.SecretName = "" }, "secret_name is required"},
		{"missing secret path", func(a *Arguments) { a.SecretPath = "" }, "secret_path is required"},
		{"invalid output mode", func(a *Arguments) { a.OutputMode = "tar" }, "output_mode must be one of"},
		{"invalid output format", func(a *Arguments) { a.OutputFormat = "toml" }, "output_format must be one of"},
		{"missing output path", func(a *Arguments) { a.OutputPath = "" }, "output_path is required"},
		{"missing restore input", func(a *Arguments) {
			a.RestoreMode = true
			a.InputPath = ""
		}, "input_path is required"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			arguments := validArguments()
			test.change(&arguments)
			err := validateArguments(arguments)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("validateArguments() error = %v, want substring %q", err, test.want)
			}
		})
	}
}

func TestValidateArgumentsAcceptsUserPassword(t *testing.T) {
	arguments := validArguments()
	arguments.Token = ""
	arguments.User = "admin"
	arguments.Pass = "password"
	if err := validateArguments(arguments); err != nil {
		t.Fatal(err)
	}
}

func TestParseArgumentsAppliesEnvironmentAndFlagPrecedence(t *testing.T) {
	clearBackupConfigEnvironment(t)
	t.Setenv("VAULT_URL", "https://from-env.example/api")
	t.Setenv("VAULT_TOKEN", "from-env")
	t.Setenv("VAULT_SECRET_NAME", "env-mount")
	t.Setenv("VAULT_SECRET_PATH", "env/path")
	t.Setenv("VAULT_OUTPUT_FORMAT", ".YAML")
	t.Setenv("VAULT_INSECURE", "true")

	arguments, err := parseArgumentsFrom([]string{
		"-h", "https://from-flag.example/api",
		"-t", "from-flag",
		"--secret_name", "/v1/kv/",
		"--secret_path", "/app/database",
		"--output_format", ".ENV",
		"--insecure=false",
	})
	if err != nil {
		t.Fatal(err)
	}
	if arguments.Url != "https://from-flag.example/api" ||
		arguments.Token != "from-flag" ||
		arguments.SecretName != "kv" ||
		arguments.SecretPath != "app/database" ||
		arguments.OutputFormat != "env" {
		t.Fatalf("parsed arguments = %#v", arguments)
	}
	if arguments.Insecure {
		t.Fatal("command-line false did not override VAULT_INSECURE=true")
	}
	if arguments.OutputMode != "all" || arguments.OutputPath != "." {
		t.Fatalf("defaults = mode %q, path %q", arguments.OutputMode, arguments.OutputPath)
	}
}

func TestParseArgumentsAcceptsRestoreFromEnvironment(t *testing.T) {
	clearBackupConfigEnvironment(t)
	t.Setenv("VAULT_URL", "https://vault.example/api")
	t.Setenv("VAULT_TOKEN", "managed-token")
	t.Setenv("VAULT_SECRET_NAME", "kv")
	t.Setenv("VAULT_RESTORE", "true")
	t.Setenv("VAULT_INPUT_PATH", "backup.json")

	arguments, err := parseArgumentsFrom(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !arguments.RestoreMode || arguments.InputPath != "backup.json" {
		t.Fatalf("restore arguments = %#v", arguments)
	}
}

func TestParseArgumentsReportsHelpAndParseErrors(t *testing.T) {
	clearBackupConfigEnvironment(t)
	_, err := parseArgumentsFrom([]string{"--help"})
	if !errors.Is(err, errHelpRequested) {
		t.Fatalf("help error = %v", err)
	}

	_, err = parseArgumentsFrom([]string{"--unknown"})
	if err == nil || !strings.Contains(err.Error(), "parse command-line arguments") {
		t.Fatalf("parse error = %v", err)
	}
}

func clearBackupConfigEnvironment(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"VAULT_URL",
		"VAULT_USER",
		"VAULT_PASS",
		"VAULT_TOKEN",
		"VAULT_SECRET_NAME",
		"VAULT_SECRET_PATH",
		"VAULT_OUTPUT_MODE",
		"VAULT_OUTPUT_FORMAT",
		"VAULT_OUTPUT_PATH",
		"VAULT_INSECURE",
		"VAULT_RESTORE",
		"VAULT_INPUT_PATH",
		"VAULT_CA_CERT",
		"VAULT_CLIENT_CERT",
		"VAULT_CLIENT_KEY",
		"VAULT_TLS_SERVER_NAME",
	} {
		value, exists := os.LookupEnv(key)
		key := key
		t.Cleanup(func() {
			if exists {
				_ = os.Setenv(key, value)
			} else {
				_ = os.Unsetenv(key)
			}
		})
		_ = os.Unsetenv(key)
	}
}
