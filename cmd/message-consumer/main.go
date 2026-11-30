package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"vault-server/internal/messageconsumer"
)

func main() {
	config, err := loadConfig(os.Args[1:])
	if errors.Is(err, errHelpRequested) {
		return
	}
	if err != nil {
		log.Fatalf("message-consumer: fatal configuration error: %v", err)
	}
	if err := messageconsumer.Validate(config.consumer); err != nil {
		log.Fatalf("message-consumer: fatal configuration error: %v", err)
	}
	if strings.HasPrefix(config.consumer.VaultURL, "http://") {
		log.Print("WARNING: unencrypted HTTP is enabled for Vault; credentials and secret data may be exposed")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	probeCtx, cancelProbe := context.WithTimeout(ctx, 10*time.Second)
	err = messageconsumer.ProbeKafka(probeCtx, config.consumer)
	cancelProbe()
	if err != nil {
		log.Fatalf("message-consumer: fatal Kafka startup check: %v", err)
	}

	health := newHealth()
	health.setKafkaReady(true)
	health.SetConsumerReady(true)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /live", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /ready", health.readyHandler)

	server := &http.Server{
		Addr:              config.health,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	listener, err := net.Listen("tcp", config.health)
	if err != nil {
		log.Fatalf("message-consumer: fatal health listener error: %v", err)
	}

	serverErr := make(chan error, 1)
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
	}()

	var workers sync.WaitGroup
	workers.Add(2)
	go func() {
		defer workers.Done()
		monitorKafka(ctx, config, health)
	}()
	go func() {
		defer workers.Done()
		if err := messageconsumer.Run(ctx, config.consumer, log.Default(), health); err != nil && ctx.Err() == nil {
			log.Printf("message-consumer: consumer stopped: %v", err)
			stop()
		}
	}()

	select {
	case <-ctx.Done():
	case err := <-serverErr:
		log.Printf("message-consumer: health server failed: %v", err)
		stop()
	}

	health.setKafkaReady(false)
	health.SetConsumerReady(false)
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()
	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("message-consumer: health server shutdown failed: %v", err)
	}
	workers.Wait()
	log.Print("message-consumer: stopped")
}

type healthStatus struct {
	mu            sync.RWMutex
	kafkaReady    bool
	consumerReady bool
}

func newHealth() *healthStatus {
	return &healthStatus{}
}

func (h *healthStatus) setKafkaReady(ready bool) {
	h.mu.Lock()
	h.kafkaReady = ready
	h.mu.Unlock()
}

func (h *healthStatus) SetConsumerReady(ready bool) {
	h.mu.Lock()
	h.consumerReady = ready
	h.mu.Unlock()
}

func (h *healthStatus) readyHandler(w http.ResponseWriter, _ *http.Request) {
	h.mu.RLock()
	ready := h.kafkaReady && h.consumerReady
	h.mu.RUnlock()
	if !ready {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func monitorKafka(ctx context.Context, config appConfig, health *healthStatus) {
	ticker := time.NewTicker(config.probe)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := messageconsumer.ProbeKafka(probeCtx, config.consumer)
			cancel()
			health.setKafkaReady(err == nil)
			if err != nil {
				log.Printf("message-consumer: Kafka health probe failed")
			}
		}
	}
}
