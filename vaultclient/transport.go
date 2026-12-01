package vaultclient

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func newHTTPClient(config Config) (*http.Client, error) {
	if config.Insecure && (config.CACert != "" || config.ClientCert != "" || config.ClientKey != "") {
		return nil, errors.New("insecure Vault transport cannot be combined with a custom CA or mTLS configuration")
	}
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         config.TLSServerName,
		InsecureSkipVerify: config.Insecure, // #nosec G402 -- explicitly controlled by Config.Insecure.
	}
	if config.CACert != "" {
		caPEM, err := os.ReadFile(config.CACert)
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
	if (config.ClientCert == "") != (config.ClientKey == "") {
		return nil, errors.New("Vault client certificate and key must be provided together")
	}
	if config.ClientCert != "" {
		certificate, err := tls.LoadX509KeyPair(config.ClientCert, config.ClientKey)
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
	timeout := config.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func IsClientCertificateHandshakeError(err error) bool {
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

func isRetryableRequestError(err error) bool {
	if IsClientCertificateHandshakeError(err) {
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
