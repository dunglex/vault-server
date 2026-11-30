package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestReadyHandlerRequiresKafkaAndProcessingHealth(t *testing.T) {
	health := newHealth()
	handler := http.HandlerFunc(health.readyHandler)

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("initial status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}

	health.setKafkaReady(true)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("processing-unready status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}

	health.SetConsumerReady(true)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if response.Code != http.StatusNoContent {
		t.Fatalf("healthy status = %d, want %d", response.Code, http.StatusNoContent)
	}

	health.setKafkaReady(false)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("Kafka-unready status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
}
