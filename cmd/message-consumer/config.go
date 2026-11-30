package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"vault-server/internal/messageconsumer"
)

var errHelpRequested = errors.New("help requested")

type appConfig struct {
	consumer messageconsumer.Config
	health   string
	probe    time.Duration
}

const maxKafkaTimeout = time.Duration((1<<31)-1) * time.Millisecond

func loadConfig(args []string) (appConfig, error) {
	envFilePath, envFileExplicit := envFileFromArgs(args)
	if err := loadDotEnv(envFilePath, envFileExplicit); err != nil {
		return appConfig{}, err
	}
	if err := validateEnvironment(); err != nil {
		return appConfig{}, err
	}
	config := appConfig{}
	flags := flag.NewFlagSet("message-consumer", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)

	flags.StringVar(&envFilePath, "env-file", envFilePath, "configuration file to load (default: .env) [env: MESSAGE_CONSUMER_ENV_FILE]")
	brokers := flags.String("kafka-brokers", envDefault("MESSAGE_CONSUMER_KAFKA_BROKERS", ""), "comma-separated Kafka broker addresses [env: MESSAGE_CONSUMER_KAFKA_BROKERS]")
	flags.StringVar(&config.consumer.Topic, "kafka-topic", envDefault("MESSAGE_CONSUMER_KAFKA_TOPIC", ""), "Kafka topic [env: MESSAGE_CONSUMER_KAFKA_TOPIC]")
	flags.StringVar(&config.consumer.GroupID, "kafka-group", envDefault("MESSAGE_CONSUMER_KAFKA_GROUP", ""), "Kafka consumer group ID [env: MESSAGE_CONSUMER_KAFKA_GROUP]")
	flags.DurationVar(&config.consumer.SessionTimeout, "kafka-session-timeout", envDuration("MESSAGE_CONSUMER_KAFKA_SESSION_TIMEOUT", 30*time.Second), "Kafka group session timeout [env: MESSAGE_CONSUMER_KAFKA_SESSION_TIMEOUT]")
	flags.DurationVar(&config.consumer.HeartbeatInterval, "kafka-heartbeat-interval", envDuration("MESSAGE_CONSUMER_KAFKA_HEARTBEAT_INTERVAL", 3*time.Second), "Kafka group heartbeat interval [env: MESSAGE_CONSUMER_KAFKA_HEARTBEAT_INTERVAL]")
	flags.BoolVar(&config.consumer.KafkaTLS, "kafka-tls", envBool("MESSAGE_CONSUMER_KAFKA_TLS", false), "enable TLS for Kafka connections [env: MESSAGE_CONSUMER_KAFKA_TLS]")
	flags.StringVar(&config.consumer.KafkaCA, "kafka-ca-cert", envDefault("MESSAGE_CONSUMER_KAFKA_CA_CERT", ""), "Kafka TLS CA certificate PEM [env: MESSAGE_CONSUMER_KAFKA_CA_CERT]")
	flags.StringVar(&config.consumer.KafkaClientCert, "kafka-client-cert", envDefault("MESSAGE_CONSUMER_KAFKA_CLIENT_CERT", ""), "Kafka TLS client certificate PEM [env: MESSAGE_CONSUMER_KAFKA_CLIENT_CERT]")
	flags.StringVar(&config.consumer.KafkaClientKey, "kafka-client-key", envDefault("MESSAGE_CONSUMER_KAFKA_CLIENT_KEY", ""), "Kafka TLS client private key PEM [env: MESSAGE_CONSUMER_KAFKA_CLIENT_KEY]")
	flags.StringVar(&config.consumer.SASLUsername, "kafka-sasl-username", envDefault("MESSAGE_CONSUMER_KAFKA_SASL_USERNAME", ""), "Kafka SASL/PLAIN username [env: MESSAGE_CONSUMER_KAFKA_SASL_USERNAME]")
	flags.StringVar(&config.consumer.SASLPassword, "kafka-sasl-password", envDefault("MESSAGE_CONSUMER_KAFKA_SASL_PASSWORD", ""), "Kafka SASL/PLAIN password [env: MESSAGE_CONSUMER_KAFKA_SASL_PASSWORD]")

	flags.StringVar(&config.consumer.VaultURL, "vault-url", envDefault("MESSAGE_CONSUMER_VAULT_URL", ""), "Vault API URL, including /api for vault-server [env: MESSAGE_CONSUMER_VAULT_URL]")
	flags.StringVar(&config.consumer.VaultToken, "vault-token", envDefault("MESSAGE_CONSUMER_VAULT_TOKEN", ""), "Managed Vault API token [env: MESSAGE_CONSUMER_VAULT_TOKEN]")
	flags.StringVar(&config.consumer.VaultMount, "vault-mount", envDefault("MESSAGE_CONSUMER_VAULT_MOUNT", ""), "Vault KV v2 mount [env: MESSAGE_CONSUMER_VAULT_MOUNT]")
	flags.StringVar(&config.consumer.VaultPrefix, "vault-prefix", envDefault("MESSAGE_CONSUMER_VAULT_PREFIX", ""), "Optional secret path prefix [env: MESSAGE_CONSUMER_VAULT_PREFIX]")
	namePaths := flags.String("name-paths", envDefault("MESSAGE_CONSUMER_NAME_PATHS", ""), "comma-separated ordered dotted JSON paths to the secret name [env: MESSAGE_CONSUMER_NAME_PATHS]")
	flags.BoolVar(&config.consumer.AllowVaultHTTP, "allow-vault-http", envBool("MESSAGE_CONSUMER_ALLOW_VAULT_HTTP", false), "allow an unencrypted HTTP Vault URL [env: MESSAGE_CONSUMER_ALLOW_VAULT_HTTP]")
	flags.StringVar(&config.consumer.VaultCA, "vault-ca-cert", envDefault("MESSAGE_CONSUMER_VAULT_CA_CERT", ""), "Vault TLS CA certificate PEM [env: MESSAGE_CONSUMER_VAULT_CA_CERT]")
	flags.StringVar(&config.consumer.VaultClientCert, "vault-client-cert", envDefault("MESSAGE_CONSUMER_VAULT_CLIENT_CERT", ""), "Vault TLS client certificate PEM [env: MESSAGE_CONSUMER_VAULT_CLIENT_CERT]")
	flags.StringVar(&config.consumer.VaultClientKey, "vault-client-key", envDefault("MESSAGE_CONSUMER_VAULT_CLIENT_KEY", ""), "Vault TLS client private key PEM [env: MESSAGE_CONSUMER_VAULT_CLIENT_KEY]")

	flags.StringVar(&config.health, "health-addr", envDefault("MESSAGE_CONSUMER_HEALTH_ADDR", "127.0.0.1:8081"), "health HTTP listen address [env: MESSAGE_CONSUMER_HEALTH_ADDR]")
	flags.DurationVar(&config.probe, "health-probe-interval", envDuration("MESSAGE_CONSUMER_HEALTH_PROBE_INTERVAL", 10*time.Second), "Kafka broker health probe interval [env: MESSAGE_CONSUMER_HEALTH_PROBE_INTERVAL]")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return appConfig{}, errHelpRequested
		}
		return appConfig{}, fmt.Errorf("parse command-line arguments: %w", err)
	}

	config.consumer.Brokers = splitList(*brokers)
	config.consumer.NamePaths = splitList(*namePaths)
	config.consumer.Topic = strings.TrimSpace(config.consumer.Topic)
	config.consumer.GroupID = strings.TrimSpace(config.consumer.GroupID)
	config.consumer.VaultURL = strings.TrimSpace(config.consumer.VaultURL)
	config.consumer.VaultToken = strings.TrimSpace(config.consumer.VaultToken)
	config.consumer.VaultMount = strings.TrimSpace(config.consumer.VaultMount)
	config.consumer.VaultPrefix = strings.TrimSpace(config.consumer.VaultPrefix)
	config.health = strings.TrimSpace(config.health)

	if flags.NArg() != 0 {
		return appConfig{}, fmt.Errorf("unexpected positional arguments: %s", strings.Join(flags.Args(), " "))
	}
	if err := validateConfig(config); err != nil {
		return appConfig{}, err
	}
	return config, nil
}

func validateConfig(config appConfig) error {
	var failures []string
	add := func(message string) { failures = append(failures, message) }

	if len(config.consumer.Brokers) == 0 {
		add("kafka-brokers is required")
	}
	for _, broker := range config.consumer.Brokers {
		if strings.ContainsAny(broker, " \t\r\n") {
			add("each Kafka broker must be a host:port address")
			break
		}
		host, port, err := net.SplitHostPort(broker)
		portNumber, portErr := strconv.Atoi(port)
		if err != nil || host == "" || portErr != nil || portNumber < 1 || portNumber > 65535 {
			add("each Kafka broker must be a host:port address")
			break
		}
	}
	if config.consumer.Topic == "" {
		add("kafka-topic is required")
	}
	if config.consumer.GroupID == "" {
		add("kafka-group is required")
	}
	if config.consumer.SessionTimeout < time.Millisecond || config.consumer.SessionTimeout > maxKafkaTimeout {
		add("kafka-session-timeout must be at least 1ms and within Kafka's 32-bit millisecond range")
	}
	if config.consumer.HeartbeatInterval < time.Millisecond ||
		config.consumer.HeartbeatInterval >= config.consumer.SessionTimeout {
		add("kafka-heartbeat-interval must be at least 1ms and less than kafka-session-timeout")
	}
	if (config.consumer.KafkaClientCert == "") != (config.consumer.KafkaClientKey == "") {
		add("kafka-client-cert and kafka-client-key must be provided together")
	}
	if config.consumer.KafkaCA != "" && !config.consumer.KafkaTLS {
		add("kafka-ca-cert requires kafka-tls")
	}
	if config.consumer.KafkaClientCert != "" && !config.consumer.KafkaTLS {
		add("Kafka client certificates require kafka-tls")
	}
	if (config.consumer.SASLUsername == "") != (config.consumer.SASLPassword == "") {
		add("kafka-sasl-username and kafka-sasl-password must be provided together")
	}
	if config.consumer.SASLUsername != "" && !config.consumer.KafkaTLS {
		add("Kafka SASL credentials require kafka-tls")
	}

	parsedURL, err := url.Parse(config.consumer.VaultURL)
	if config.consumer.VaultURL == "" {
		add("vault-url is required")
	} else if err != nil || parsedURL == nil || parsedURL.Host == "" ||
		(parsedURL.Scheme != "https" && parsedURL.Scheme != "http") ||
		parsedURL.User != nil || parsedURL.RawQuery != "" || parsedURL.Fragment != "" {
		add("vault-url must be an absolute http or https URL")
	} else if parsedURL.Scheme == "http" && !config.consumer.AllowVaultHTTP {
		add("vault-url must use HTTPS; set allow-vault-http only for a trusted private network")
	}
	if config.consumer.VaultToken == "" {
		add("vault-token is required")
	}
	if !messageconsumer.ValidVaultPath(config.consumer.VaultMount) {
		add("vault-mount must contain valid slash-separated path segments")
	}
	if config.consumer.VaultPrefix != "" && !messageconsumer.ValidVaultPath(config.consumer.VaultPrefix) {
		add("vault-prefix must contain valid slash-separated path segments")
	}
	if len(config.consumer.NamePaths) == 0 {
		add("name-paths must contain at least one dotted JSON path")
	}
	for _, path := range config.consumer.NamePaths {
		if path == "" || strings.HasPrefix(path, ".") || strings.HasSuffix(path, ".") || strings.Contains(path, "..") {
			add("each name-path must be a non-empty dotted JSON path")
			break
		}
	}
	if (config.consumer.VaultClientCert == "") != (config.consumer.VaultClientKey == "") {
		add("vault-client-cert and vault-client-key must be provided together")
	}
	if config.probe <= 0 {
		add("health-probe-interval must be positive")
	}
	if config.health == "" {
		add("health-addr is required")
	}
	if len(failures) > 0 {
		return fmt.Errorf("invalid configuration: %s", strings.Join(failures, "; "))
	}
	return nil
}

func envDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func envBool(name string, fallback bool) bool {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envDuration(name string, fallback time.Duration) time.Duration {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func validateEnvironment() error {
	for _, name := range []string{
		"MESSAGE_CONSUMER_KAFKA_TLS",
		"MESSAGE_CONSUMER_ALLOW_VAULT_HTTP",
	} {
		value := strings.TrimSpace(os.Getenv(name))
		if value == "" {
			continue
		}
		if _, err := strconv.ParseBool(value); err != nil {
			return fmt.Errorf("%s must be a boolean", name)
		}
	}
	for _, name := range []string{
		"MESSAGE_CONSUMER_KAFKA_SESSION_TIMEOUT",
		"MESSAGE_CONSUMER_KAFKA_HEARTBEAT_INTERVAL",
		"MESSAGE_CONSUMER_HEALTH_PROBE_INTERVAL",
	} {
		value := strings.TrimSpace(os.Getenv(name))
		if value == "" {
			continue
		}
		if _, err := time.ParseDuration(value); err != nil {
			return fmt.Errorf("%s must be a duration such as 30s or 1m", name)
		}
	}
	return nil
}

func envFileFromArgs(args []string) (string, bool) {
	path, explicit := ".env", false
	if value, exists := os.LookupEnv("MESSAGE_CONSUMER_ENV_FILE"); exists && strings.TrimSpace(value) != "" {
		path, explicit = value, true
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		name, value, hasValue := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		if name != "env-file" {
			continue
		}
		explicit = true
		if hasValue {
			path = value
		} else if i+1 < len(args) {
			i++
			path = args[i]
		} else {
			path = ""
		}
	}
	return strings.TrimSpace(path), explicit
}

func loadDotEnv(path string, explicit bool) error {
	if path == "" {
		return nil
	}
	file, err := os.Open(path)
	if os.IsNotExist(err) && !explicit {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open message-consumer env file %s: %w", path, err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	lineNumber := 0
	values := make(map[string]string)
	seenKeys := make(map[string]int)
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if len(value) >= 2 &&
			((value[0] == '"' && value[len(value)-1] == '"') ||
				(value[0] == '\'' && value[len(value)-1] == '\'')) {
			value = value[1 : len(value)-1]
		}
		if key == "" {
			return fmt.Errorf("invalid message-consumer env file %s at line %d: variable name is empty", path, lineNumber)
		}
		if firstLine, exists := seenKeys[key]; exists {
			return fmt.Errorf("invalid message-consumer env file %s at line %d: %s is already defined at line %d", path, lineNumber, key, firstLine)
		}
		seenKeys[key] = lineNumber
		values[key] = value
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read message-consumer env file %s: %w", path, err)
	}
	for key, value := range values {
		if _, exists := os.LookupEnv(key); exists {
			continue
		}
		if err := os.Setenv(key, value); err != nil {
			return fmt.Errorf("load %s from message-consumer env file %s: %w", key, path, err)
		}
	}
	return nil
}

func splitList(value string) []string {
	var values []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			values = append(values, item)
		}
	}
	return values
}
