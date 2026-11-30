package messageconsumer

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDecodeMessageUsesFirstMatchingPathAndPreservesObject(t *testing.T) {
	name, data, err := decodeMessage([]byte(`{"name":"fallback","metadata":{"secret_name":"primary"},"count":3}`),
		[]string{"metadata.secret_name", "name"})
	if err != nil {
		t.Fatal(err)
	}
	if name != "primary" {
		t.Fatalf("name = %q", name)
	}
	if data["count"] != json.Number("3") {
		t.Fatalf("count = %#v", data["count"])
	}
}

func TestDecodeMessageSupportsArrayIndexesAndRejectsUnsafeNames(t *testing.T) {
	name, _, err := decodeMessage([]byte(`{"items":[{"key":"team-1"}]}`), []string{"items.0.key"})
	if err != nil || name != "team-1" {
		t.Fatalf("decodeMessage = %q, %v", name, err)
	}

	for _, value := range []string{
		`{"name":"../admin"}`,
		`{"name":"has/slash"}`,
		`{"name":"contains space"}`,
		`{"name":""}`,
	} {
		if _, _, err := decodeMessage([]byte(value), []string{"name"}); err == nil {
			t.Errorf("decodeMessage(%s) accepted unsafe name", value)
		}
	}
}

func TestDecodeMessageRejectsMalformedAndMissingName(t *testing.T) {
	for _, payload := range []string{
		`not json`,
		`[]`,
		`{"name":"valid"} {"name":"second"}`,
		`{"other":"value"}`,
		`{"name":12}`,
	} {
		if _, _, err := decodeMessage([]byte(payload), []string{"name"}); err == nil {
			t.Errorf("decodeMessage(%s) succeeded", payload)
		}
	}
}

func TestValidVaultPath(t *testing.T) {
	for _, test := range []struct {
		path string
		want bool
	}{
		{"kv", true},
		{"team-a/secrets-1", true},
		{"", false},
		{"kv//path", false},
		{"kv/path/", false},
		{"kv/path with spaces", false},
		{"kv/" + strings.Repeat("a", 128), false},
	} {
		if got := ValidVaultPath(test.path); got != test.want {
			t.Errorf("ValidVaultPath(%q) = %t, want %t", test.path, got, test.want)
		}
	}
}

func TestVaultWriterWritesKVv2AtExpectedPath(t *testing.T) {
	var requestPath string
	var requestToken string
	var requestData map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath = r.URL.Path
		requestToken = r.Header.Get("X-Vault-Token")
		if err := json.NewDecoder(r.Body).Decode(&requestData); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	writer, err := newVaultWriter(Config{VaultURL: server.URL + "/api", VaultToken: "secret-token"})
	if err != nil {
		t.Fatal(err)
	}
	defer writer.CloseIdleConnections()
	if err := writer.write(context.Background(), "apps", "service-a", "database", map[string]any{"username": "app"}); err != nil {
		t.Fatal(err)
	}
	if requestPath != "/api/v1/apps/data/service-a/database" {
		t.Fatalf("request path = %q", requestPath)
	}
	if requestToken != "secret-token" {
		t.Fatalf("Vault token header = %q", requestToken)
	}
	if requestData["data"].(map[string]any)["username"] != "app" {
		t.Fatalf("request body = %#v", requestData)
	}
}

func TestVaultWriterDoesNotExposeErrorResponseBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("sensitive backend detail"))
	}))
	defer server.Close()

	writer, err := newVaultWriter(Config{VaultURL: server.URL, VaultToken: "token"})
	if err != nil {
		t.Fatal(err)
	}
	defer writer.CloseIdleConnections()
	err = writer.write(context.Background(), "kv", "", "secret", map[string]any{"value": "hidden"})
	if err == nil || strings.Contains(err.Error(), "sensitive backend detail") {
		t.Fatalf("write error = %v", err)
	}
}
