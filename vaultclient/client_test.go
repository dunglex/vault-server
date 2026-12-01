package vaultclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func testClient(t *testing.T, server *httptest.Server) *Client {
	t.Helper()
	client, err := New(Config{
		Address:    server.URL + "/api",
		Token:      "managed-token",
		Namespace:  "team-a",
		HTTPClient: server.Client(),
		MaxRetries: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func TestClientListUsesVaultHeadersAndPreservesNumbers(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/kv/metadata/app" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		if r.URL.Query().Get("list") != "true" {
			t.Errorf("list query = %q", r.URL.RawQuery)
		}
		for header, expected := range map[string]string{
			"X-Vault-Token":     "managed-token",
			"X-Vault-Namespace": "team-a",
			"X-Vault-Request":   "true",
			ProtocolHeader:      ProtocolHeaderValue,
		} {
			if actual := r.Header.Get(header); actual != expected {
				t.Errorf("%s = %q, want %q", header, actual, expected)
			}
		}
		_, _ = w.Write([]byte(`{"data":{"keys":["one"],"large":9007199254740993}}`))
	}))
	defer server.Close()

	response, err := testClient(t, server).List(context.Background(), "kv/metadata/app")
	if err != nil {
		t.Fatal(err)
	}
	large, ok := response.Data["large"].(json.Number)
	if !ok || large.String() != "9007199254740993" {
		t.Fatalf("large number = %#v", response.Data["large"])
	}
}

func TestClientRetriesRetryableResponse(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"data":{"version":1}}`))
	}))
	defer server.Close()

	response, err := testClient(t, server).Read(context.Background(), "kv/data/app/database")
	if err != nil {
		t.Fatal(err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("attempts = %d, want 2", attempts.Load())
	}
	if response.Data["version"] != json.Number("1") {
		t.Fatalf("response = %#v", response)
	}
}

func TestClientReturnsTypedErrorsWithoutResponseBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"errors":["sensitive backend detail"]}`))
	}))
	defer server.Close()

	_, err := testClient(t, server).Read(context.Background(), "kv/data/app/database")
	var responseErr *ResponseError
	if !errors.As(err, &responseErr) {
		t.Fatalf("error = %T %v", err, err)
	}
	if responseErr.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d", responseErr.StatusCode)
	}
	if err.Error() == "sensitive backend detail" || err.Error() == "" {
		t.Fatalf("unsafe error = %q", err.Error())
	}
}

func TestClientTreatsMissingPathAsEmpty(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":["not found"]}`))
	}))
	defer server.Close()

	response, err := testClient(t, server).List(context.Background(), "kv/metadata/missing")
	if err != nil {
		t.Fatal(err)
	}
	if response != nil {
		t.Fatalf("response = %#v", response)
	}
}

func TestKVWriteAndPatchPathsAndBodies(t *testing.T) {
	var requests []struct {
		method string
		path   string
		body   map[string]any
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		decoder := json.NewDecoder(r.Body)
		decoder.UseNumber()
		if err := decoder.Decode(&body); err != nil {
			t.Errorf("decode body: %v", err)
		}
		requests = append(requests, struct {
			method string
			path   string
			body   map[string]any
		}{r.Method, r.URL.Path, body})
		_, _ = w.Write([]byte(`{"data":{"version":2}}`))
	}))
	defer server.Close()
	client := testClient(t, server)

	cas := int64(1)
	if _, err := client.KV("apps").Write(
		context.Background(), "service/database", map[string]any{"username": "app"}, &cas,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := client.KV("apps").Patch(
		context.Background(), "service/database", map[string]any{"password": "secret"}, &cas,
	); err != nil {
		t.Fatal(err)
	}
	if len(requests) != 2 {
		t.Fatalf("requests = %d", len(requests))
	}
	if requests[0].method != http.MethodPut || requests[0].path != "/api/v1/apps/data/service/database" {
		t.Fatalf("write request = %+v", requests[0])
	}
	if requests[1].method != http.MethodPatch || requests[1].path != "/api/v1/apps/data/service/database" {
		t.Fatalf("patch request = %+v", requests[1])
	}
	options := requests[1].body["options"].(map[string]any)
	patchCAS, err := options["cas"].(json.Number).Int64()
	if err != nil || patchCAS != 1 {
		t.Fatalf("patch CAS = %#v", options["cas"])
	}
}

func TestLoginLDAPStoresAndReturnsIssuedToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/api/v1/auth/ldap/login/user" {
			t.Errorf("login request = %s %s", r.Method, r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"auth":{"client_token":"issued-token"}}`))
	}))
	defer server.Close()
	client := testClient(t, server)
	token, err := client.LoginLDAP(context.Background(), "user", "password")
	if err != nil {
		t.Fatal(err)
	}
	if token != "issued-token" {
		t.Fatalf("token = %q", token)
	}
}
