package messageconsumer

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/segmentio/kafka-go"
	"github.com/segmentio/kafka-go/sasl/plain"
)

const (
	maxMessageBytes = 10 * 1024 * 1024
	maxResponseBody = 1 * 1024 * 1024
)

type Config struct {
	Brokers           []string
	Topic             string
	GroupID           string
	SessionTimeout    time.Duration
	HeartbeatInterval time.Duration
	KafkaTLS          bool
	KafkaCA           string
	KafkaClientCert   string
	KafkaClientKey    string
	SASLUsername      string
	SASLPassword      string
	VaultURL          string
	VaultToken        string
	VaultMount        string
	VaultPrefix       string
	NamePaths         []string
	AllowVaultHTTP    bool
	VaultCA           string
	VaultClientCert   string
	VaultClientKey    string
}

type Readiness interface {
	SetConsumerReady(bool)
}

func Run(ctx context.Context, config Config, logger *log.Logger, readiness Readiness) error {
	if logger == nil {
		logger = log.Default()
	}
	dialer, err := newDialer(config)
	if err != nil {
		return fmt.Errorf("configure Kafka client: %w", err)
	}
	vault, err := newVaultWriter(config)
	if err != nil {
		return fmt.Errorf("configure Vault client: %w", err)
	}
	defer vault.CloseIdleConnections()

	readerConfig := kafka.ReaderConfig{
		Brokers:           config.Brokers,
		GroupID:           config.GroupID,
		Topic:             config.Topic,
		Dialer:            dialer,
		QueueCapacity:     1,
		MaxBytes:          maxMessageBytes,
		SessionTimeout:    config.SessionTimeout,
		HeartbeatInterval: config.HeartbeatInterval,
		CommitInterval:    0,
	}
	if err := readerConfig.Validate(); err != nil {
		return fmt.Errorf("invalid Kafka reader configuration: %w", err)
	}
	reader := kafka.NewReader(readerConfig)
	defer func() {
		if err := reader.Close(); err != nil {
			logger.Printf("message-consumer: close Kafka reader failed: %v", err)
		}
	}()

	retryDelay := time.Second
	for {
		message, err := reader.FetchMessage(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if readiness != nil {
				readiness.SetConsumerReady(false)
			}
			logger.Printf("message-consumer: Kafka fetch failed; retrying: %v", err)
			if err := wait(ctx, retryDelay); err != nil {
				return nil
			}
			retryDelay = nextRetry(retryDelay)
			continue
		}
		if readiness != nil {
			readiness.SetConsumerReady(true)
		}
		retryDelay = time.Second

		name, data, decodeErr := decodeMessage(message.Value, config.NamePaths)
		for decodeErr != nil {
			if readiness != nil {
				readiness.SetConsumerReady(false)
			}
			logger.Printf("message-consumer: message partition=%d offset=%d was not written; retrying: %v",
				message.Partition, message.Offset, decodeErr)
			if err := wait(ctx, retryDelay); err != nil {
				return nil
			}
			retryDelay = nextRetry(retryDelay)
		}
		for {
			if err := vault.write(ctx, config.VaultMount, config.VaultPrefix, name, data); err == nil {
				break
			} else {
				if readiness != nil {
					readiness.SetConsumerReady(false)
				}
				logger.Printf("message-consumer: message partition=%d offset=%d was not written; retrying: %v",
					message.Partition, message.Offset, err)
				if err := wait(ctx, retryDelay); err != nil {
					return nil
				}
				retryDelay = nextRetry(retryDelay)
			}
		}

		if err := reader.CommitMessages(ctx, message); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if readiness != nil {
				readiness.SetConsumerReady(false)
			}
			logger.Printf("message-consumer: Vault write succeeded but Kafka commit failed partition=%d offset=%d; message may be delivered again: %v",
				message.Partition, message.Offset, err)
			continue
		}
		if readiness != nil {
			readiness.SetConsumerReady(true)
		}
		retryDelay = time.Second
		logger.Printf("message-consumer: processed partition=%d offset=%d",
			message.Partition, message.Offset)
	}
}

func Validate(config Config) error {
	dialer, err := newDialer(config)
	if err != nil {
		return fmt.Errorf("configure Kafka client: %w", err)
	}
	readerConfig := kafka.ReaderConfig{
		Brokers:           config.Brokers,
		GroupID:           config.GroupID,
		Topic:             config.Topic,
		Dialer:            dialer,
		QueueCapacity:     1,
		MaxBytes:          maxMessageBytes,
		SessionTimeout:    config.SessionTimeout,
		HeartbeatInterval: config.HeartbeatInterval,
		CommitInterval:    0,
	}
	if err := readerConfig.Validate(); err != nil {
		return fmt.Errorf("invalid Kafka reader configuration: %w", err)
	}
	vault, err := newVaultWriter(config)
	if err != nil {
		return fmt.Errorf("configure Vault client: %w", err)
	}
	vault.CloseIdleConnections()
	return nil
}

func ProbeKafka(ctx context.Context, config Config) error {
	dialer, err := newDialer(config)
	if err != nil {
		return fmt.Errorf("configure Kafka client: %w", err)
	}
	if len(config.Brokers) == 0 {
		return errors.New("connect to Kafka topic: no brokers configured")
	}
	var failures []error
	for _, address := range config.Brokers {
		partitions, err := dialer.LookupPartitions(ctx, "tcp", address, config.Topic)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if len(partitions) == 0 {
			failures = append(failures, fmt.Errorf("topic %q has no partitions", config.Topic))
			continue
		}
		return nil
	}
	return fmt.Errorf("connect to Kafka topic: %w", errors.Join(failures...))
}

func newDialer(config Config) (*kafka.Dialer, error) {
	dialer := &kafka.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if config.KafkaTLS {
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
		if config.KafkaCA != "" {
			caPEM, err := os.ReadFile(config.KafkaCA)
			if err != nil {
				return nil, fmt.Errorf("read Kafka CA certificate: %w", err)
			}
			roots, err := x509.SystemCertPool()
			if err != nil {
				return nil, fmt.Errorf("load system certificate pool: %w", err)
			}
			if roots == nil {
				return nil, errors.New("system certificate pool is unavailable")
			}
			if !roots.AppendCertsFromPEM(caPEM) {
				return nil, errors.New("Kafka CA certificate contains no valid certificates")
			}
			tlsConfig.RootCAs = roots
		}
		if config.KafkaClientCert != "" {
			certificate, err := tls.LoadX509KeyPair(config.KafkaClientCert, config.KafkaClientKey)
			if err != nil {
				return nil, fmt.Errorf("load Kafka client certificate: %w", err)
			}
			tlsConfig.Certificates = []tls.Certificate{certificate}
		}
		dialer.TLS = tlsConfig
	}
	if config.SASLUsername != "" {
		dialer.SASLMechanism = plain.Mechanism{
			Username: config.SASLUsername,
			Password: config.SASLPassword,
		}
	}
	return dialer, nil
}

func decodeMessage(payload []byte, namePaths []string) (string, map[string]any, error) {
	if len(payload) == 0 || len(payload) > maxMessageBytes {
		return "", nil, fmt.Errorf("message size must be between 1 and %d bytes", maxMessageBytes)
	}
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.UseNumber()
	var data map[string]any
	if err := decoder.Decode(&data); err != nil {
		return "", nil, fmt.Errorf("message value must be a JSON object")
	}
	if data == nil {
		return "", nil, errors.New("message value must be a JSON object")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return "", nil, errors.New("message value must contain exactly one JSON object")
	}

	for _, path := range namePaths {
		value, ok := jsonPath(data, path)
		if !ok {
			continue
		}
		name, ok := value.(string)
		if !ok || !validSinglePathSegment(name) {
			return "", nil, fmt.Errorf("JSON name path %q must resolve to a valid single path segment", path)
		}
		return name, data, nil
	}
	return "", nil, fmt.Errorf("none of the configured JSON name paths resolved to a name")
}

func jsonPath(value any, path string) (any, bool) {
	var current any = value
	for _, part := range strings.Split(path, ".") {
		switch node := current.(type) {
		case map[string]any:
			var exists bool
			current, exists = node[part]
			if !exists {
				return nil, false
			}
		case []any:
			index, err := strconv.Atoi(part)
			if err != nil || index < 0 || index >= len(node) {
				return nil, false
			}
			current = node[index]
		default:
			return nil, false
		}
	}
	return current, true
}

func ValidVaultPath(value string) bool {
	if value == "" {
		return false
	}
	for _, segment := range strings.Split(value, "/") {
		if !validSinglePathSegment(segment) {
			return false
		}
	}
	return true
}

func validSinglePathSegment(value string) bool {
	if len(value) < 1 || len(value) > 127 {
		return false
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') &&
			(character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') &&
			character != '-' {
			return false
		}
	}
	return true
}

type vaultWriter struct {
	address *url.URL
	token   string
	client  *http.Client
}

func newVaultWriter(config Config) (*vaultWriter, error) {
	address, err := url.Parse(strings.TrimRight(config.VaultURL, "/"))
	if err != nil {
		return nil, fmt.Errorf("parse Vault URL: %w", err)
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if config.VaultCA != "" {
		caPEM, err := os.ReadFile(config.VaultCA)
		if err != nil {
			return nil, fmt.Errorf("read Vault CA certificate: %w", err)
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("load system certificate pool: %w", err)
		}
		if roots == nil {
			return nil, errors.New("system certificate pool is unavailable")
		}
		if !roots.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("Vault CA certificate contains no valid certificates")
		}
		tlsConfig.RootCAs = roots
	}
	if config.VaultClientCert != "" {
		certificate, err := tls.LoadX509KeyPair(config.VaultClientCert, config.VaultClientKey)
		if err != nil {
			return nil, fmt.Errorf("load Vault client certificate: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	return &vaultWriter{
		address: address,
		token:   config.VaultToken,
		client: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (v *vaultWriter) CloseIdleConnections() {
	v.client.CloseIdleConnections()
}

func (v *vaultWriter) write(ctx context.Context, mount, prefix, name string, data map[string]any) error {
	target := *v.address
	secretPath := mount + "/data/"
	if prefix != "" {
		secretPath += prefix + "/"
	}
	secretPath += name
	target.Path = strings.TrimRight(target.Path, "/") + "/v1/" + secretPath
	body, err := json.Marshal(map[string]any{"data": data})
	if err != nil {
		return fmt.Errorf("encode Vault secret data: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, target.String(), bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create Vault request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Vault-Token", v.token)
	request.Header.Set("X-Vault-Request", "true")
	request.Header.Set("X-Vault-Backup-Protocol", "client-cert-v1")

	response, err := v.client.Do(request)
	if err != nil {
		return fmt.Errorf("Vault request failed: %w", err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxResponseBody))
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("Vault returned HTTP %d", response.StatusCode)
	}
	return nil
}

func wait(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func nextRetry(current time.Duration) time.Duration {
	current *= 2
	if current > 30*time.Second {
		return 30 * time.Second
	}
	return current
}
