package acme

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestNewProtectsACMECache(t *testing.T) {
	cachePath := filepath.Join(t.TempDir(), "cache")
	if err := os.MkdirAll(cachePath, 0755); err != nil {
		t.Fatal(err)
	}
	cacheFile := filepath.Join(cachePath, "cached-certificate")
	if err := os.WriteFile(cacheFile, []byte("certificate cache"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := New(cachePath, nil); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(cachePath); err != nil {
		t.Fatal(err)
	} else if info.Mode().Perm() != 0700 {
		t.Fatalf("cache directory permissions = %04o, want 0700", info.Mode().Perm())
	}
	if info, err := os.Stat(cacheFile); err != nil {
		t.Fatal(err)
	} else if info.Mode().Perm() != 0600 {
		t.Fatalf("cache file permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestMigrateCacheMovesAndProtectsFiles(t *testing.T) {
	root := t.TempDir()
	oldPath := filepath.Join(root, "legacy-cache")
	newPath := filepath.Join(root, "data", "cert", "acme-cache")
	if err := os.MkdirAll(oldPath, 0755); err != nil {
		t.Fatal(err)
	}
	oldFile := filepath.Join(oldPath, "cached-certificate")
	if err := os.WriteFile(oldFile, []byte("certificate cache"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := MigrateCache(oldPath, newPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatalf("legacy cache still exists: %v", err)
	}
	newFile := filepath.Join(newPath, "cached-certificate")
	contents, err := os.ReadFile(newFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "certificate cache" {
		t.Fatalf("migrated cache contents = %q", contents)
	}
	if info, err := os.Stat(newFile); err != nil {
		t.Fatal(err)
	} else if info.Mode().Perm() != 0600 {
		t.Fatalf("migrated cache file permissions = %04o, want 0600", info.Mode().Perm())
	}
	if info, err := os.Stat(newPath); err != nil {
		t.Fatal(err)
	} else if info.Mode().Perm() != 0700 {
		t.Fatalf("migrated cache directory permissions = %04o, want 0700", info.Mode().Perm())
	}
}

func TestHostPolicyRestrictsCertificatesToConfiguredDomains(t *testing.T) {
	manager, err := New(filepath.Join(t.TempDir(), "cache"), []string{"Vault.Example.com."})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.allowHost("vault.example.com"); err != nil {
		t.Fatalf("configured domain was rejected: %v", err)
	}
	if err := manager.allowHost("other.example.com"); err == nil {
		t.Fatal("unconfigured domain was accepted")
	}
}

func TestPrepareRejectsIPAddresses(t *testing.T) {
	manager, err := New(filepath.Join(t.TempDir(), "cache"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Prepare([]string{"vault.example.com", "127.0.0.1"}); err == nil {
		t.Fatal("IP address was accepted for ACME")
	}
}

func TestConfigureTLSAddsChallengeProtocolWithoutRemovingHTTPProtocols(t *testing.T) {
	manager, err := New(filepath.Join(t.TempDir(), "cache"), nil)
	if err != nil {
		t.Fatal(err)
	}
	config := &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	manager.ConfigureTLS(config)
	if !reflect.DeepEqual(config.NextProtos, []string{alpnProto, "h2", "http/1.1"}) {
		t.Fatalf("TLS protocols = %#v", config.NextProtos)
	}
	manager.ConfigureTLS(config)
	if !reflect.DeepEqual(config.NextProtos, []string{alpnProto, "h2", "http/1.1"}) {
		t.Fatalf("TLS protocols after repeated configuration = %#v", config.NextProtos)
	}
	defaultConfig := &tls.Config{}
	manager.ConfigureTLS(defaultConfig)
	if !reflect.DeepEqual(defaultConfig.NextProtos, []string{alpnProto, "h2", "http/1.1"}) {
		t.Fatalf("default TLS protocols = %#v", defaultConfig.NextProtos)
	}
}
