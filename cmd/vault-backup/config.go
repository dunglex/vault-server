package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"strconv"
	"strings"
)

var errHelpRequested = errors.New("help requested")

type Arguments struct {
	Url           string
	User          string
	Pass          string
	Token         string
	SecretName    string
	SecretPath    string
	OutputMode    string
	OutputFormat  string
	OutputPath    string
	Insecure      bool
	RestoreMode   bool
	InputPath     string
	CACert        string
	ClientCert    string
	ClientKey     string
	TLSServerName string
}

func parseArguments() (Arguments, error) {
	return parseArgumentsFrom(os.Args[1:])
}

func parseArgumentsFrom(args []string) (Arguments, error) {
	arguments := Arguments{}
	flags := flag.NewFlagSet("vault-backup", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)

	stringFlag(flags, &arguments.Url, "url", "h", envDefault("VAULT_URL", ""), "Vault server host url (required) [env: VAULT_URL]")
	stringFlag(flags, &arguments.User, "user", "u", envDefault("VAULT_USER", ""), "Vault username (required) [env: VAULT_USER]")
	stringFlag(flags, &arguments.Pass, "pass", "p", envDefault("VAULT_PASS", ""), "Vault password (required) [env: VAULT_PASS]")
	stringFlag(flags, &arguments.Token, "token", "t", envDefault("VAULT_TOKEN", ""), "Managed Vault API token (alternative to user/pass) [env: VAULT_TOKEN]")
	stringFlag(flags, &arguments.SecretName, "secret_name", "n", envDefault("VAULT_SECRET_NAME", ""), "Vault secret name/mount/engine [env: VAULT_SECRET_NAME]")
	stringFlag(flags, &arguments.SecretPath, "secret_path", "s", envDefault("VAULT_SECRET_PATH", ""), "Vault secret path [env: VAULT_SECRET_PATH]")
	stringFlag(flags, &arguments.OutputMode, "output_mode", "m", envDefault("VAULT_OUTPUT_MODE", "all"), "Print mode: all/data/file (optional, default: all) [env: VAULT_OUTPUT_MODE]")
	stringFlag(flags, &arguments.OutputFormat, "output_format", "f", envDefault("VAULT_OUTPUT_FORMAT", "json"), "Output format: json, yaml, ini, env (optional, default: json) [env: VAULT_OUTPUT_FORMAT]")
	stringFlag(flags, &arguments.OutputPath, "output_path", "o", envDefault("VAULT_OUTPUT_PATH", "."), "Output file name or folder name (optional, works only with file mode, default: current directory) [env: VAULT_OUTPUT_PATH]")
	boolFlag(flags, &arguments.Insecure, "insecure", "k", envBool("VAULT_INSECURE", false), "Skip TLS certificate verification (optional, default: false) [env: VAULT_INSECURE]")
	boolFlag(flags, &arguments.RestoreMode, "restore", "r", envBool("VAULT_RESTORE", false), "Restore mode: restore secrets from backup files to Vault (optional, default: false) [env: VAULT_RESTORE]")
	stringFlag(flags, &arguments.InputPath, "input_path", "i", envDefault("VAULT_INPUT_PATH", ""), "Input file or folder path for restore mode (required for restore) [env: VAULT_INPUT_PATH]")
	flags.StringVar(&arguments.CACert, "ca_cert", envDefault("VAULT_CA_CERT", ""), "CA certificate PEM used to verify the Vault server certificate [env: VAULT_CA_CERT]")
	flags.StringVar(&arguments.ClientCert, "client_cert", envDefault("VAULT_CLIENT_CERT", ""), "Client certificate PEM for mutual TLS [env: VAULT_CLIENT_CERT]")
	flags.StringVar(&arguments.ClientKey, "client_key", envDefault("VAULT_CLIENT_KEY", ""), "Client private key PEM for mutual TLS [env: VAULT_CLIENT_KEY]")
	flags.StringVar(&arguments.TLSServerName, "tls_server_name", envDefault("VAULT_TLS_SERVER_NAME", ""), "TLS server name override [env: VAULT_TLS_SERVER_NAME]")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return Arguments{}, errHelpRequested
		}
		return Arguments{}, fmt.Errorf("parse command-line arguments: %w", err)
	}

	arguments.Url = strings.TrimSpace(arguments.Url)
	arguments.User = strings.TrimSpace(arguments.User)
	arguments.Token = strings.TrimSpace(arguments.Token)
	arguments.SecretName = strings.TrimSpace(arguments.SecretName)
	arguments.SecretPath = strings.TrimSpace(arguments.SecretPath)
	arguments.OutputPath = strings.TrimSpace(arguments.OutputPath)
	arguments.InputPath = strings.TrimSpace(arguments.InputPath)
	arguments.CACert = strings.TrimSpace(arguments.CACert)
	arguments.ClientCert = strings.TrimSpace(arguments.ClientCert)
	arguments.ClientKey = strings.TrimSpace(arguments.ClientKey)
	arguments.TLSServerName = strings.TrimSpace(arguments.TLSServerName)

	// Allow secretName to be a full path or a relative path
	arguments.SecretName = strings.TrimSuffix(strings.TrimPrefix(arguments.SecretName, "/v1/"), "/")
	arguments.SecretPath = strings.TrimPrefix(arguments.SecretPath, "/")
	arguments.OutputMode = strings.ToLower(strings.TrimSpace(arguments.OutputMode))
	arguments.OutputFormat = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(arguments.OutputFormat), "."))

	return arguments, validateArguments(arguments)
}

func stringFlag(flags *flag.FlagSet, target *string, name, shorthand, fallback, usage string) {
	flags.StringVar(target, name, fallback, usage)
	flags.StringVar(target, shorthand, fallback, usage)
}

func boolFlag(flags *flag.FlagSet, target *bool, name, shorthand string, fallback bool, usage string) {
	flags.BoolVar(target, name, fallback, usage)
	flags.BoolVar(target, shorthand, fallback, usage)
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
		log.Printf("WARNING: invalid boolean value for %s=%q; using %t", name, value, fallback)
		return fallback
	}
	return parsed
}

func validateArguments(arguments Arguments) error {
	var failures []string
	addFailure := func(message string) {
		failures = append(failures, message)
	}

	arguments.Url = strings.TrimSpace(arguments.Url)
	parsedURL, err := url.Parse(arguments.Url)
	if arguments.Url == "" {
		addFailure("url is required")
	} else if err != nil || parsedURL == nil || parsedURL.Host == "" || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") {
		addFailure("url must be an absolute http or https URL")
	}

	hasUser := strings.TrimSpace(arguments.User) != ""
	hasPass := strings.TrimSpace(arguments.Pass) != ""
	hasToken := strings.TrimSpace(arguments.Token) != ""
	if hasUser != hasPass {
		addFailure("user and pass must be provided together")
	}
	if !hasToken && !(hasUser && hasPass) {
		addFailure("either token or user/pass is required")
	}
	if hasToken && (hasUser || hasPass) {
		addFailure("token cannot be combined with user or pass")
	}

	if strings.TrimSpace(arguments.ClientCert) == "" != (strings.TrimSpace(arguments.ClientKey) == "") {
		addFailure("client_cert and client_key must be provided together")
	}
	if arguments.Insecure && (strings.TrimSpace(arguments.CACert) != "" ||
		strings.TrimSpace(arguments.ClientCert) != "" ||
		strings.TrimSpace(arguments.ClientKey) != "") {
		addFailure("insecure cannot be combined with a custom CA or mTLS configuration")
	}

	if arguments.SecretName == "" {
		addFailure("secret_name is required")
	}
	if arguments.RestoreMode {
		if strings.TrimSpace(arguments.InputPath) == "" {
			addFailure("input_path is required for restore mode")
		}
	} else {
		if arguments.SecretPath == "" {
			addFailure("secret_path is required for backup mode")
		}
		switch arguments.OutputMode {
		case "all", "data", "file":
		default:
			addFailure("output_mode must be one of: all, data, file")
		}
		switch arguments.OutputFormat {
		case "json", "yaml", "yml", "ini", "env":
		default:
			addFailure("output_format must be one of: json, yaml, yml, ini, env")
		}
		if strings.EqualFold(arguments.OutputMode, "file") && strings.TrimSpace(arguments.OutputPath) == "" {
			addFailure("output_path is required when output_mode is file")
		}
	}

	if parsedURL != nil && strings.EqualFold(parsedURL.Scheme, "http") {
		fmt.Fprintln(os.Stderr, "WARNING: insecure HTTP Vault URL; credentials and secret data may be exposed without TLS")
	}
	if len(failures) > 0 {
		return fmt.Errorf("invalid configuration: %s", strings.Join(failures, "; "))
	}
	return nil
}
