package acme

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	xacme "golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/idna"
)

const alpnProto = xacme.ALPNProto

type Manager struct {
	mu             sync.RWMutex
	manager        *autocert.Manager
	allowedDomains map[string]struct{}
}

func New(cachePath string, domains []string) (*Manager, error) {
	if err := os.MkdirAll(cachePath, 0700); err != nil {
		return nil, fmt.Errorf("create ACME certificate cache: %w", err)
	}
	if err := protectCache(cachePath); err != nil {
		return nil, err
	}
	allowedDomains, err := normalizedDomainSet(domains)
	if err != nil {
		return nil, err
	}
	manager := &Manager{allowedDomains: allowedDomains}
	manager.manager = &autocert.Manager{
		Prompt: autocert.AcceptTOS,
		Cache:  autocert.DirCache(cachePath),
		HostPolicy: func(_ context.Context, host string) error {
			return manager.allowHost(host)
		},
	}
	return manager, nil
}

func MigrateCache(oldPath, newPath string) error {
	oldAbsolute, err := filepath.Abs(oldPath)
	if err != nil {
		return fmt.Errorf("resolve legacy ACME cache path: %w", err)
	}
	newAbsolute, err := filepath.Abs(newPath)
	if err != nil {
		return fmt.Errorf("resolve ACME cache path: %w", err)
	}
	if filepath.Clean(oldAbsolute) == filepath.Clean(newAbsolute) {
		return nil
	}
	oldInfo, err := os.Lstat(oldAbsolute)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect legacy ACME cache: %w", err)
	}
	if !oldInfo.IsDir() || oldInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("legacy ACME cache path is not a directory")
	}
	entries, err := os.ReadDir(oldAbsolute)
	if err != nil {
		return fmt.Errorf("read legacy ACME cache: %w", err)
	}
	if err := os.MkdirAll(newAbsolute, 0700); err != nil {
		return fmt.Errorf("create protected ACME cache: %w", err)
	}
	newInfo, err := os.Lstat(newAbsolute)
	if err != nil {
		return fmt.Errorf("inspect ACME cache destination: %w", err)
	}
	if !newInfo.IsDir() || newInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("ACME cache destination is not a directory")
	}
	chmodBestEffort(oldAbsolute, 0700, "legacy ACME cache directory")
	chmodBestEffort(newAbsolute, 0700, "ACME cache directory")
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("inspect legacy ACME cache entry: %w", err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("legacy ACME cache contains a non-regular file %q", entry.Name())
		}
		source := filepath.Join(oldAbsolute, entry.Name())
		destination := filepath.Join(newAbsolute, entry.Name())
		chmodBestEffort(source, 0600, "legacy ACME cache file")
		contents, err := os.ReadFile(source)
		if err != nil {
			return fmt.Errorf("read legacy ACME cache file: %w", err)
		}
		destinationInfo, err := os.Lstat(destination)
		if err == nil && !destinationInfo.Mode().IsRegular() {
			return fmt.Errorf("ACME cache destination is not a regular file: %s", destination)
		}
		if existing, err := os.ReadFile(destination); err == nil {
			if !bytes.Equal(contents, existing) {
				return fmt.Errorf("ACME cache migration conflict at %s", destination)
			}
			chmodBestEffort(destination, 0600, "ACME cache file")
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("inspect ACME cache destination: %w", err)
		} else {
			file, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return fmt.Errorf("create migrated ACME cache file: %w", err)
			}
			_, copyErr := io.Copy(file, bytes.NewReader(contents))
			syncErr := file.Sync()
			closeErr := file.Close()
			if err := errors.Join(copyErr, syncErr, closeErr); err != nil {
				_ = os.Remove(destination)
				return fmt.Errorf("write migrated ACME cache file: %w", err)
			}
		}
		if err := os.Remove(source); err != nil {
			return fmt.Errorf("remove migrated ACME cache file: %w", err)
		}
	}
	if err := os.Remove(oldAbsolute); err != nil {
		return fmt.Errorf("remove legacy ACME cache directory: %w", err)
	}
	return nil
}

func protectCache(cachePath string) error {
	chmodBestEffort(cachePath, 0700, "ACME cache directory")
	return filepath.WalkDir(cachePath, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("inspect ACME cache entry: %w", err)
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("inspect ACME cache entry %s: %w", path, err)
		}
		switch {
		case info.IsDir():
			chmodBestEffort(path, 0700, "ACME cache directory")
		case info.Mode().IsRegular():
			chmodBestEffort(path, 0600, "ACME cache file")
		default:
			return fmt.Errorf("ACME cache contains unsupported file %s", path)
		}
		return nil
	})
}

func chmodBestEffort(path string, mode os.FileMode, description string) {
	if err := os.Chmod(path, mode); err != nil {
		log.Printf("WARNING: could not restrict %s permissions at %s: %v", description, path, err)
	}
}

func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return m.manager.GetCertificate(hello)
}

func (m *Manager) HTTPHandler(next http.Handler) http.Handler {
	return m.manager.HTTPHandler(next)
}

func (m *Manager) ConfigureTLS(config *tls.Config) {
	if len(config.NextProtos) == 0 {
		config.NextProtos = []string{"h2", "http/1.1"}
	}
	for _, protocol := range config.NextProtos {
		if protocol == alpnProto {
			return
		}
	}
	config.NextProtos = append([]string{alpnProto}, config.NextProtos...)
}

func (m *Manager) SetDomains(domains []string) {
	set := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		set[domain] = struct{}{}
	}
	m.mu.Lock()
	m.allowedDomains = set
	m.mu.Unlock()
}

func (m *Manager) Prepare(domains []string) error {
	if len(domains) == 0 {
		return fmt.Errorf("ACME requires a main domain")
	}
	set, err := normalizedDomainSet(domains)
	if err != nil {
		return err
	}
	for _, domain := range domains {
		if net.ParseIP(domain) != nil {
			return fmt.Errorf("ACME certificates require DNS names; %q is an IP address", domain)
		}
	}

	m.mu.Lock()
	previousDomains := m.allowedDomains
	m.allowedDomains = set
	m.mu.Unlock()

	mainDomain := domains[0]
	hello := &tls.ClientHelloInfo{
		ServerName:       mainDomain,
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		SupportedCurves:  []tls.CurveID{tls.CurveP256},
	}
	if _, err := m.manager.GetCertificate(hello); err != nil {
		m.mu.Lock()
		m.allowedDomains = previousDomains
		m.mu.Unlock()
		return fmt.Errorf("obtain ACME certificate for %s: %w", mainDomain, err)
	}
	return nil
}

func (m *Manager) allowHost(host string) error {
	domain, err := normalizeHost(host)
	if err != nil {
		return err
	}
	m.mu.RLock()
	_, allowed := m.allowedDomains[domain]
	m.mu.RUnlock()
	if !allowed {
		return fmt.Errorf("ACME certificate is not allowed for %q", host)
	}
	return nil
}

func normalizedDomainSet(domains []string) (map[string]struct{}, error) {
	set := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		normalized, err := normalizeHost(domain)
		if err != nil {
			return nil, err
		}
		set[normalized] = struct{}{}
	}
	return set, nil
}

func normalizeHost(host string) (string, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil || ascii == "" {
		return "", fmt.Errorf("invalid ACME DNS name %q", host)
	}
	return ascii, nil
}
