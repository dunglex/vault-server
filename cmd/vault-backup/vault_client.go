package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"vault-server/vaultclient"
)

const vaultBackupProtocolHeader = vaultclient.ProtocolHeader

type vaultClient struct {
	client *vaultclient.Client
}

type vaultSecret = vaultclient.Response
type vaultAuth = vaultclient.Auth
type vaultResponseError = vaultclient.ResponseError

func newVaultClient(arguments Arguments) (*vaultClient, error) {
	client, err := vaultclient.New(vaultclient.Config{
		Address:       arguments.Url,
		Namespace:     os.Getenv("VAULT_NAMESPACE"),
		Insecure:      arguments.Insecure,
		CACert:        arguments.CACert,
		ClientCert:    arguments.ClientCert,
		ClientKey:     arguments.ClientKey,
		TLSServerName: arguments.TLSServerName,
		UserAgent:     vaultclient.VaultBackupUserAgent,
	})
	if err != nil {
		return nil, err
	}
	return &vaultClient{client: client}, nil
}

func (c *vaultClient) setToken(token string) {
	c.client.SetToken(token)
}

func (c *vaultClient) read(path string) (*vaultSecret, error) {
	return c.client.Read(context.Background(), path)
}

func (c *vaultClient) list(path string) (*vaultSecret, error) {
	return c.client.List(context.Background(), path)
}

func (c *vaultClient) write(path string, data any) (*vaultSecret, error) {
	return c.client.Write(context.Background(), path, data)
}

func (c *vaultClient) loginLDAP(username, password string) (string, error) {
	return c.client.LoginLDAP(context.Background(), username, password)
}

func (c *vaultClient) CloseIdleConnections() {
	c.client.CloseIdleConnections()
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
	if vaultclient.IsClientCertificateHandshakeError(err) {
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
