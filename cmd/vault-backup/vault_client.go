package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	vaultBackupProtocolHeader = "X-Vault-Backup-Protocol"
	vaultMaxRetries           = 2
)

type vaultClient struct {
	address    *url.URL
	httpClient *http.Client
	token      string
	namespace  string
}

type vaultSecret struct {
	Data     map[string]any `json:"data"`
	Auth     *vaultAuth     `json:"auth"`
	Warnings []string       `json:"warnings"`
}

type vaultAuth struct {
	ClientToken string `json:"client_token"`
}

type vaultResponseError struct {
	StatusCode int
	Errors     []string
}

func (e *vaultResponseError) Error() string {
	return vaultHTTPStatus(e.StatusCode)
}

func newVaultClient(arguments Arguments) (*vaultClient, error) {
	address, err := url.Parse(strings.TrimRight(arguments.Url, "/"))
	if err != nil {
		return nil, fmt.Errorf("parse Vault URL: %w", err)
	}

	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         arguments.TLSServerName,
		InsecureSkipVerify: arguments.Insecure, // #nosec G402 -- explicitly controlled by --insecure.
	}
	if arguments.CACert != "" {
		caPEM, err := os.ReadFile(arguments.CACert)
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
		if ok := roots.AppendCertsFromPEM(caPEM); !ok {
			return nil, errors.New("Vault CA certificate contains no valid certificates")
		}
		tlsConfig.RootCAs = roots
	}
	if arguments.ClientCert != "" {
		certificate, err := tls.LoadX509KeyPair(arguments.ClientCert, arguments.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("load Vault client certificate: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
		tlsConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &certificate, nil
		}
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConns = 100
	transport.MaxIdleConnsPerHost = 100
	transport.TLSClientConfig = tlsConfig

	return &vaultClient{
		address: address,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   60 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		namespace: os.Getenv("VAULT_NAMESPACE"),
	}, nil
}

func (c *vaultClient) read(path string) (*vaultSecret, error) {
	return c.request(http.MethodGet, path, nil, false)
}

func (c *vaultClient) list(path string) (*vaultSecret, error) {
	return c.request(http.MethodGet, path, nil, true)
}

func (c *vaultClient) write(path string, data any) (*vaultSecret, error) {
	return c.request(http.MethodPut, path, data, false)
}

func (c *vaultClient) request(method, path string, body any, list bool) (*vaultSecret, error) {
	target := *c.address
	target.Path = strings.TrimRight(target.Path, "/") + "/v1/" + strings.Trim(path, "/")
	if list {
		query := target.Query()
		query.Set("list", "true")
		target.RawQuery = query.Encode()
	}

	var requestBody []byte
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode Vault request: %w", err)
		}
		requestBody = encoded
	}
	timeout := c.httpClient.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for attempt := 0; attempt <= vaultMaxRetries; attempt++ {
		var requestReader io.Reader
		if body != nil {
			requestReader = bytes.NewReader(requestBody)
		}
		request, err := http.NewRequestWithContext(ctx, method, target.String(), requestReader)
		if err != nil {
			return nil, fmt.Errorf("create Vault request: %w", err)
		}
		request.Header.Set("Accept", "application/json")
		request.Header.Set(vaultBackupProtocolHeader, "client-cert-v1")
		request.Header.Set("X-Vault-Request", "true")
		if c.namespace != "" {
			request.Header.Set("X-Vault-Namespace", c.namespace)
		}
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		if c.token != "" {
			request.Header.Set("X-Vault-Token", c.token)
		}

		response, err := c.httpClient.Do(request)
		if err != nil {
			if attempt < vaultMaxRetries && isRetryableVaultRequestError(err) {
				if err := waitVaultRetry(ctx, attempt, nil); err != nil {
					return nil, err
				}
				continue
			}
			return nil, err
		}
		if attempt < vaultMaxRetries && isRetryableVaultStatus(response.StatusCode) {
			delay := vaultRetryDelay(attempt, response)
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
			_ = response.Body.Close()
			if err := waitVaultRetry(ctx, attempt, &delay); err != nil {
				return nil, err
			}
			continue
		}
		defer response.Body.Close()

		if response.StatusCode == http.StatusNotFound {
			var secret vaultSecret
			decoder := json.NewDecoder(response.Body)
			decoder.UseNumber()
			if err := decoder.Decode(&secret); err != nil {
				if errors.Is(err, io.EOF) {
					return nil, nil
				}
				return nil, fmt.Errorf("decode Vault not-found response: %w", err)
			}
			if len(secret.Data) > 0 || len(secret.Warnings) > 0 {
				return &secret, nil
			}
			return nil, nil
		}
		if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
			var errorBody struct {
				Errors []string `json:"errors"`
			}
			if err := json.NewDecoder(response.Body).Decode(&errorBody); err != nil && !errors.Is(err, io.EOF) {
				return nil, &vaultResponseError{StatusCode: response.StatusCode}
			}
			return nil, &vaultResponseError{
				StatusCode: response.StatusCode,
				Errors:     errorBody.Errors,
			}
		}

		var secret vaultSecret
		decoder := json.NewDecoder(response.Body)
		decoder.UseNumber()
		if err := decoder.Decode(&secret); err != nil {
			if errors.Is(err, io.EOF) {
				return nil, nil
			}
			return nil, fmt.Errorf("decode Vault response: %w", err)
		}
		return &secret, nil
	}
	return nil, errors.New("Vault request retry limit exceeded")
}

func isRetryableVaultRequestError(err error) bool {
	if isClientCertificateHandshakeError(err) {
		return false
	}
	var certificateError *tls.CertificateVerificationError
	if errors.As(err, &certificateError) {
		return false
	}
	message := strings.ToLower(err.Error())
	return !strings.Contains(message, "too many redirects") &&
		!strings.Contains(message, "unsupported protocol scheme") &&
		!strings.Contains(message, "certificate signed by unknown authority")
}

func isRetryableVaultStatus(status int) bool {
	return status == http.StatusTooManyRequests ||
		status == http.StatusPreconditionFailed ||
		(status >= http.StatusInternalServerError && status != http.StatusNotImplemented)
}

func vaultRetryDelay(attempt int, response *http.Response) time.Duration {
	if response != nil && (response.StatusCode == http.StatusTooManyRequests || response.StatusCode == http.StatusServiceUnavailable) {
		retryAfter := strings.TrimSpace(response.Header.Get("Retry-After"))
		if seconds, err := strconv.Atoi(retryAfter); err == nil && seconds >= 0 {
			return time.Duration(seconds) * time.Second
		}
		if retryTime, err := http.ParseTime(retryAfter); err == nil {
			if delay := time.Until(retryTime); delay > 0 {
				return delay
			}
		}
	}
	delay := time.Second + time.Duration(attempt)*250*time.Millisecond
	if delay > 1500*time.Millisecond {
		return 1500 * time.Millisecond
	}
	return delay
}

func waitVaultRetry(ctx context.Context, attempt int, delayOverride *time.Duration) error {
	delay := vaultRetryDelay(attempt, nil)
	if delayOverride != nil {
		delay = *delayOverride
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func isClientCertificateHandshakeError(err error) bool {
	var networkErr *net.OpError
	if !errors.As(err, &networkErr) || networkErr.Op != "remote error" {
		return false
	}
	switch networkErr.Err.Error() {
	case "tls: bad certificate",
		"tls: unsupported certificate",
		"tls: revoked certificate",
		"tls: expired certificate",
		"tls: unknown certificate",
		"tls: unknown certificate authority",
		"tls: certificate required":
		return true
	default:
		return false
	}
}

func formatVaultAPIError(err error) string {
	var responseErr *vaultResponseError
	if !errors.As(err, &responseErr) {
		return formatVaultError(err)
	}
	details := strings.TrimSpace(strings.Join(responseErr.Errors, "; "))
	switch responseErr.StatusCode {
	case http.StatusUnauthorized:
		message := "Vault rejected the API token or client certificate (401 Unauthorized). Use a current managed API token (it may be invalid, expired, or revoked); if mTLS is enforced, check that the client certificate matches the token and is current."
		return formatVaultResponseMessage(message, details)
	case http.StatusForbidden:
		message := "Vault denied this request (403 Forbidden). The authenticated token does not have permission to access this resource."
		return formatVaultResponseMessage(message, details)
	case http.StatusUpgradeRequired:
		message := "Vault requires a newer vault-backup client (426 Upgrade Required). Upgrade to a version that supports the server's required API protocol."
		return formatVaultResponseMessage(message, details)
	default:
		return formatVaultError(err)
	}
}

func formatVaultError(err error) string {
	if err == nil {
		return "unknown error"
	}
	if isClientCertificateHandshakeError(err) {
		return "Vault rejected the client certificate during the TLS handshake. Check that the certificate is valid, matches the private key, and is trusted by the Vault server's client CA."
	}
	var responseErr *vaultResponseError
	if errors.As(err, &responseErr) {
		details := strings.TrimSpace(strings.Join(responseErr.Errors, "; "))
		switch responseErr.StatusCode {
		case http.StatusLocked:
			if details == "" {
				details = "initial setup window expired"
			}
			return "Vault setup is locked (423): " + details
		case http.StatusUnauthorized:
			return formatVaultResponseMessage("Vault rejected the supplied credentials (401 Unauthorized).", details)
		case http.StatusForbidden:
			return formatVaultResponseMessage("Vault denied the request (403 Forbidden).", details)
		}
		status := vaultHTTPStatus(responseErr.StatusCode)
		if details == "" {
			return status + " with no error details."
		}
		return status + ": " + details
	}
	return err.Error()
}

func formatVaultResponseMessage(message, details string) string {
	if details == "" {
		return message
	}
	return message + " Server detail: " + details
}

func vaultHTTPStatus(statusCode int) string {
	status := fmt.Sprintf("Vault returned HTTP %d", statusCode)
	if statusText := http.StatusText(statusCode); statusText != "" {
		status += " " + statusText
	}
	return status
}
