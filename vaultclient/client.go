package vaultclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ProtocolHeader       = "X-Vault-Backup-Protocol"
	ProtocolHeaderValue  = "client-cert-v1"
	VaultBackupUserAgent = "vault-backup"
	defaultTimeout       = 60 * time.Second
	defaultMaxRetries    = 2
)

type Config struct {
	Address       string
	Token         string
	Namespace     string
	Timeout       time.Duration
	MaxRetries    int
	Insecure      bool
	CACert        string
	ClientCert    string
	ClientKey     string
	TLSServerName string
	HTTPClient    *http.Client
	UserAgent     string // Optional; when empty, use the HTTP transport's default.
}

type Client struct {
	address    *url.URL
	httpClient *http.Client
	token      string
	namespace  string
	userAgent  string
	maxRetries int
	tokenMu    sync.RWMutex
}

type Response struct {
	Data     map[string]any `json:"data"`
	Auth     *Auth          `json:"auth"`
	Warnings []string       `json:"warnings"`
}

type Auth struct {
	ClientToken string `json:"client_token"`
}

type ResponseError struct {
	StatusCode int
	Errors     []string
}

func (e *ResponseError) Error() string {
	status := fmt.Sprintf("Vault returned HTTP %d", e.StatusCode)
	if text := http.StatusText(e.StatusCode); text != "" {
		status += " " + text
	}
	return status
}

func New(config Config) (*Client, error) {
	address, err := url.Parse(strings.TrimRight(config.Address, "/"))
	if err != nil {
		return nil, fmt.Errorf("parse Vault URL: %w", err)
	}
	if address.Scheme != "http" && address.Scheme != "https" {
		return nil, fmt.Errorf("parse Vault URL: scheme must be http or https")
	}
	if address.Host == "" {
		return nil, fmt.Errorf("parse Vault URL: host is required")
	}
	httpClient := config.HTTPClient
	if httpClient == nil {
		httpClient, err = newHTTPClient(config)
		if err != nil {
			return nil, err
		}
	}
	retries := config.MaxRetries
	if retries < 0 {
		return nil, errors.New("Vault max retries cannot be negative")
	}
	if retries == 0 {
		retries = defaultMaxRetries
	}
	return &Client{
		address:    address,
		httpClient: httpClient,
		token:      config.Token,
		namespace:  config.Namespace,
		userAgent:  config.UserAgent,
		maxRetries: retries,
	}, nil
}

func (c *Client) SetToken(token string) {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	c.token = token
}

func (c *Client) CloseIdleConnections() {
	c.httpClient.CloseIdleConnections()
}

func (c *Client) Read(ctx context.Context, path string) (*Response, error) {
	return c.Do(ctx, http.MethodGet, path, nil, false)
}

func (c *Client) List(ctx context.Context, path string) (*Response, error) {
	return c.Do(ctx, http.MethodGet, path, nil, true)
}

func (c *Client) Write(ctx context.Context, path string, body any) (*Response, error) {
	return c.Do(ctx, http.MethodPut, path, body, false)
}

func (c *Client) Patch(ctx context.Context, path string, body any) (*Response, error) {
	return c.Do(ctx, http.MethodPatch, path, body, false)
}

func (c *Client) Delete(ctx context.Context, path string) error {
	_, err := c.Do(ctx, http.MethodDelete, path, nil, false)
	return err
}

func (c *Client) KV(mount string) KV {
	return KV{client: c, mount: mount}
}

func (c *Client) LoginLDAP(ctx context.Context, username, password string) (string, error) {
	response, err := c.Write(ctx, "auth/ldap/login/"+strings.Trim(username, "/"), map[string]any{
		"password": password,
	})
	if err != nil {
		return "", err
	}
	if response == nil || response.Auth == nil || response.Auth.ClientToken == "" {
		return "", errors.New("Vault LDAP response did not contain a client token")
	}
	c.SetToken(response.Auth.ClientToken)
	return response.Auth.ClientToken, nil
}

func (c *Client) Do(ctx context.Context, method, path string, body any, list bool) (*Response, error) {
	target := *c.address
	target.Path = strings.TrimRight(target.Path, "/") + "/v1/" + strings.Trim(path, "/")
	if list {
		query := target.Query()
		query.Set("list", "true")
		target.RawQuery = query.Encode()
	}

	var encoded []byte
	if body != nil {
		var err error
		encoded, err = json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode Vault request: %w", err)
		}
	}
	timeout := c.httpClient.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	requestContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(encoded)
		}
		request, err := http.NewRequestWithContext(requestContext, method, target.String(), reader)
		if err != nil {
			return nil, fmt.Errorf("create Vault request: %w", err)
		}
		request.Header.Set("Accept", "application/json")
		request.Header.Set("X-Vault-Request", "true")
		request.Header.Set(ProtocolHeader, ProtocolHeaderValue)
		if c.userAgent != "" {
			request.Header.Set("User-Agent", c.userAgent)
		}
		if c.namespace != "" {
			request.Header.Set("X-Vault-Namespace", c.namespace)
		}
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		c.tokenMu.RLock()
		token := c.token
		c.tokenMu.RUnlock()
		if token != "" {
			request.Header.Set("X-Vault-Token", token)
		}

		response, err := c.httpClient.Do(request)
		if err != nil {
			if attempt < c.maxRetries && isRetryableRequestError(err) {
				if err := waitRetry(requestContext, attempt, nil); err != nil {
					return nil, err
				}
				continue
			}
			return nil, err
		}
		if attempt < c.maxRetries && isRetryableStatus(response.StatusCode) {
			delay := retryDelay(attempt, response)
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
			_ = response.Body.Close()
			if err := waitRetry(requestContext, attempt, &delay); err != nil {
				return nil, err
			}
			continue
		}
		return decodeResponse(response)
	}
	return nil, errors.New("Vault request retry limit exceeded")
}

func decodeResponse(response *http.Response) (*Response, error) {
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return decodeOptionalResponse(response)
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		var body struct {
			Errors []string `json:"errors"`
		}
		if err := json.NewDecoder(response.Body).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			return nil, &ResponseError{StatusCode: response.StatusCode}
		}
		return nil, &ResponseError{StatusCode: response.StatusCode, Errors: body.Errors}
	}
	return decodeOptionalResponse(response)
}

func decodeOptionalResponse(response *http.Response) (*Response, error) {
	var decoded Response
	decoder := json.NewDecoder(response.Body)
	decoder.UseNumber()
	if err := decoder.Decode(&decoded); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, fmt.Errorf("decode Vault response: %w", err)
	}
	if response.StatusCode == http.StatusNotFound && len(decoded.Data) == 0 && len(decoded.Warnings) == 0 {
		return nil, nil
	}
	return &decoded, nil
}

func isRetryableStatus(status int) bool {
	return status == http.StatusTooManyRequests ||
		status == http.StatusPreconditionFailed ||
		(status >= http.StatusInternalServerError && status != http.StatusNotImplemented)
}

func retryDelay(attempt int, response *http.Response) time.Duration {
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

func waitRetry(ctx context.Context, attempt int, override *time.Duration) error {
	delay := retryDelay(attempt, nil)
	if override != nil {
		delay = *override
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
