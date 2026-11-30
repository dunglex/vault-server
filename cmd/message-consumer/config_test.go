package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadConfigParsesRequiredOptionsAndDefaults(t *testing.T) {
	unsetConfigEnvironment(t)
	config, err := loadConfigWithoutEnv([]string{
		"--kafka-brokers", "kafka-a:9092, kafka-b:9092",
		"--kafka-topic", "incoming",
		"--kafka-group", "vault-writer",
		"--vault-url", "https://vault.example/api",
		"--vault-token", "managed-token",
		"--vault-mount", "apps",
		"--vault-prefix", "services",
		"--name-paths", "name,metadata.secret_name",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(config.consumer.Brokers) != 2 || config.consumer.Brokers[1] != "kafka-b:9092" {
		t.Fatalf("brokers = %#v", config.consumer.Brokers)
	}
	if strings.Join(config.consumer.NamePaths, ",") != "name,metadata.secret_name" {
		t.Fatalf("name paths = %#v", config.consumer.NamePaths)
	}
	if config.consumer.SessionTimeout != 30*time.Second ||
		config.consumer.HeartbeatInterval != 3*time.Second ||
		config.probe != 10*time.Second ||
		config.health != "127.0.0.1:8081" {
		t.Fatalf("unexpected defaults: %#v", config)
	}
}

func TestLoadConfigRejectsInvalidOrIncompleteOptions(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "missing required fields",
			want: "kafka-brokers is required",
		},
		{
			name: "HTTP requires explicit opt in",
			args: []string{
				"--kafka-brokers", "kafka:9092", "--kafka-topic", "incoming",
				"--kafka-group", "writer", "--vault-url", "http://vault/api",
				"--vault-token", "token", "--vault-mount", "kv", "--name-paths", "name",
			},
			want: "must use HTTPS",
		},
		{
			name: "invalid mount",
			args: []string{
				"--kafka-brokers", "kafka:9092", "--kafka-topic", "incoming",
				"--kafka-group", "writer", "--vault-url", "https://vault/api",
				"--vault-token", "token", "--vault-mount", "kv/data_", "--name-paths", "name",
			},
			want: "vault-mount",
		},
		{
			name: "non-numeric broker port",
			args: []string{
				"--kafka-brokers", "kafka:unknown", "--kafka-topic", "incoming",
				"--kafka-group", "writer", "--vault-url", "https://vault/api",
				"--vault-token", "token", "--vault-mount", "kv", "--name-paths", "name",
			},
			want: "host:port",
		},
		{
			name: "heartbeat cannot exceed session",
			args: []string{
				"--kafka-brokers", "kafka:9092", "--kafka-topic", "incoming",
				"--kafka-group", "writer", "--kafka-session-timeout", "3s",
				"--kafka-heartbeat-interval", "3s", "--vault-url", "https://vault/api",
				"--vault-token", "token", "--vault-mount", "kv", "--name-paths", "name",
			},
			want: "kafka-heartbeat-interval",
		},
		{
			name: "unexpected positional argument",
			args: []string{"stray"},
			want: "unexpected positional arguments",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			unsetConfigEnvironment(t)
			_, err := loadConfigWithoutEnv(test.args)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("loadConfig error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestLoadConfigReportsHelp(t *testing.T) {
	unsetConfigEnvironment(t)
	_, err := loadConfigWithoutEnv([]string{"--help"})
	if !errors.Is(err, errHelpRequested) {
		t.Fatalf("loadConfig error = %v, want help request", err)
	}
}

func TestLoadConfigRejectsInvalidEnvironmentDuration(t *testing.T) {
	unsetConfigEnvironment(t)
	t.Setenv("MESSAGE_CONSUMER_KAFKA_SESSION_TIMEOUT", "soon")
	_, err := loadConfigWithoutEnv(nil)
	if err == nil || !strings.Contains(err.Error(), "MESSAGE_CONSUMER_KAFKA_SESSION_TIMEOUT") {
		t.Fatalf("loadConfig error = %v, want invalid env duration", err)
	}
}

func TestLoadConfigReadsEnvFileWithExpectedPrecedence(t *testing.T) {
	unsetConfigEnvironment(t)
	envFile := filepath.Join(t.TempDir(), "consumer.env")
	content := strings.Join([]string{
		"MESSAGE_CONSUMER_KAFKA_BROKERS=kafka-file:9092",
		"MESSAGE_CONSUMER_KAFKA_TOPIC=file-topic",
		"MESSAGE_CONSUMER_KAFKA_GROUP=file-group",
		"MESSAGE_CONSUMER_VAULT_URL=https://vault.example/api",
		"MESSAGE_CONSUMER_VAULT_TOKEN=file-token",
		"MESSAGE_CONSUMER_VAULT_MOUNT=kv",
		`export MESSAGE_CONSUMER_VAULT_PREFIX="file-prefix"`,
		"MESSAGE_CONSUMER_NAME_PATHS=name",
	}, "\n")
	if err := os.WriteFile(envFile, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MESSAGE_CONSUMER_KAFKA_GROUP", "process-group")

	config, err := loadConfig([]string{"--env-file", envFile, "--kafka-topic", "cli-topic"})
	if err != nil {
		t.Fatal(err)
	}
	if config.consumer.Brokers[0] != "kafka-file:9092" ||
		config.consumer.Topic != "cli-topic" ||
		config.consumer.GroupID != "process-group" ||
		config.consumer.VaultPrefix != "file-prefix" {
		t.Fatalf("configuration precedence failed: %#v", config)
	}
}

func TestLoadConfigRejectsDuplicateEnvFileKeys(t *testing.T) {
	unsetConfigEnvironment(t)
	envFile := filepath.Join(t.TempDir(), "consumer.env")
	content := strings.Join([]string{
		"MESSAGE_CONSUMER_KAFKA_TOPIC=file-topic",
		"export MESSAGE_CONSUMER_KAFKA_TOPIC=duplicate-topic",
	}, "\n")
	if err := os.WriteFile(envFile, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MESSAGE_CONSUMER_KAFKA_TOPIC", "process-topic")

	_, err := loadConfig([]string{"--env-file", envFile})
	if err == nil ||
		!strings.Contains(err.Error(), "MESSAGE_CONSUMER_KAFKA_TOPIC") ||
		!strings.Contains(err.Error(), "line 2") ||
		!strings.Contains(err.Error(), "line 1") {
		t.Fatalf("loadConfig error = %v, want duplicate-key error with both line numbers", err)
	}
	if strings.Contains(err.Error(), "duplicate-topic") {
		t.Fatalf("duplicate-key error must not include the configured value: %v", err)
	}
}

func TestLoadConfigRejectsMissingExplicitEnvFile(t *testing.T) {
	unsetConfigEnvironment(t)
	_, err := loadConfig([]string{"--env-file", filepath.Join(t.TempDir(), "missing.env")})
	if err == nil || !strings.Contains(err.Error(), "open message-consumer env file") {
		t.Fatalf("loadConfig error = %v, want missing env file error", err)
	}
}

func loadConfigWithoutEnv(args []string) (appConfig, error) {
	return loadConfig(append([]string{"--env-file="}, args...))
}

func unsetConfigEnvironment(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"MESSAGE_CONSUMER_KAFKA_BROKERS", "MESSAGE_CONSUMER_KAFKA_TOPIC",
		"MESSAGE_CONSUMER_KAFKA_GROUP", "MESSAGE_CONSUMER_KAFKA_SESSION_TIMEOUT",
		"MESSAGE_CONSUMER_KAFKA_HEARTBEAT_INTERVAL", "MESSAGE_CONSUMER_KAFKA_TLS",
		"MESSAGE_CONSUMER_KAFKA_CA_CERT", "MESSAGE_CONSUMER_KAFKA_CLIENT_CERT",
		"MESSAGE_CONSUMER_KAFKA_CLIENT_KEY", "MESSAGE_CONSUMER_KAFKA_SASL_USERNAME",
		"MESSAGE_CONSUMER_KAFKA_SASL_PASSWORD", "MESSAGE_CONSUMER_VAULT_URL",
		"MESSAGE_CONSUMER_ENV_FILE",
		"MESSAGE_CONSUMER_VAULT_TOKEN", "MESSAGE_CONSUMER_VAULT_MOUNT",
		"MESSAGE_CONSUMER_VAULT_PREFIX", "MESSAGE_CONSUMER_NAME_PATHS",
		"MESSAGE_CONSUMER_ALLOW_VAULT_HTTP", "MESSAGE_CONSUMER_VAULT_CA_CERT",
		"MESSAGE_CONSUMER_VAULT_CLIENT_CERT", "MESSAGE_CONSUMER_VAULT_CLIENT_KEY",
		"MESSAGE_CONSUMER_HEALTH_ADDR", "MESSAGE_CONSUMER_HEALTH_PROBE_INTERVAL",
	} {
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
}
