package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGzipJSONResponsesNegotiateAcceptEncoding(t *testing.T) {
	payload := map[string]string{"value": strings.Repeat("x", 4096)}
	expectedBody, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	expectedBody = append(expectedBody, '\n')

	tests := []struct {
		name       string
		accept     string
		compressed bool
	}{
		{name: "gzip", accept: "gzip", compressed: true},
		{name: "gzip quality zero", accept: "gzip;q=0"},
		{name: "wildcard", accept: "br, *;q=1", compressed: true},
		{name: "explicit gzip overrides wildcard", accept: "gzip;q=0, *;q=1"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler := withGzipJSONResponses(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, http.StatusOK, payload)
			}))
			request := httptest.NewRequest(http.MethodGet, "/api/v1/kv/data/app/secret", nil)
			request.Header.Set("Accept-Encoding", test.accept)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)

			if got := response.Header().Get("Vary"); got != "Accept-Encoding" {
				t.Fatalf("Vary = %q, want Accept-Encoding", got)
			}
			body := response.Body.Bytes()
			if test.compressed {
				if got := response.Header().Get("Content-Encoding"); got != "gzip" {
					t.Fatalf("Content-Encoding = %q, want gzip", got)
				}
				reader, err := gzip.NewReader(bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				body, err = io.ReadAll(reader)
				if err != nil {
					t.Fatal(err)
				}
				if err := reader.Close(); err != nil {
					t.Fatal(err)
				}
				if len(response.Body.Bytes()) >= len(expectedBody) {
					t.Fatal("gzip response was not smaller than the JSON body")
				}
			} else if got := response.Header().Get("Content-Encoding"); got != "" {
				t.Fatalf("Content-Encoding = %q, want no compression", got)
			}
			if !bytes.Equal(body, expectedBody) {
				t.Fatalf("response body did not match JSON payload")
			}
		})
	}
}

func TestGzipJSONResponsesDoNotCompressNonJSON(t *testing.T) {
	handler := withGzipJSONResponses(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("plain response"))
	}))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/kv/data/app/secret", nil)
	request.Header.Set("Accept-Encoding", "gzip")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if got := response.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("Content-Encoding = %q, want no compression", got)
	}
	if got := response.Body.String(); got != "plain response" {
		t.Fatalf("response body = %q, want plain response", got)
	}
}
