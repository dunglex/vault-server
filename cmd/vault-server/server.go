package main

import (
	"context"
	"crypto/cipher"
	"database/sql"
	"net"
	"sync"
	"time"
	"vault-server/internal/apitoken"
	"vault-server/internal/backup"
	"vault-server/internal/cron"
	"vault-server/internal/operator"
)

const (
	maxAPITokenLifetime = apitoken.MaxLifetime
	setupLifetime       = 20 * time.Minute
	defaultSessionTTL   = 30 * time.Minute
	totpSessionTTL      = 8 * time.Hour
	loginAttemptLimit   = 5
	loginAttemptWindow  = 10 * time.Minute
	shutdownTimeout     = 15 * time.Second
	defaultAppName      = "Vault Server"
	appNameSetting      = "app_name"
	maxAppNameLength    = 64
)

type server struct {
	db                *sql.DB
	secretsDB         *sql.DB
	operatorDB        *sql.DB
	operatorHandler   *operator.Handler
	auditStore        *auditStore
	dbPassword        string
	operatorDBPath    string
	operatorMasterKey []byte
	setupKey          string
	setupKeyPath      string
	setupDeadline     time.Time
	adminName         string
	appName           string
	aead              cipher.AEAD
	secretsAEAD       cipher.AEAD
	clientCA          *managedClientCA
	serverCerts       *serverCertificateManager
	acmeAvailable     bool
	logWriter         *serverLogWriter
	backupConfig      serverBackupConfig
	backupCron        *cron.Scheduler
	backupHandler     *backup.Handler
	lastBackup        string
	backupEnabled     bool
	verificationMu    sync.Mutex
	verificationJobs  map[string]*databaseVerificationJob

	appNameMu         sync.RWMutex
	mu                sync.Mutex
	backupMu          sync.Mutex
	backupRunMu       sync.Mutex
	maintenanceMu     sync.Mutex
	maintenance       bool
	maintenanceFailed bool
	activeRequests    int
	requestsIdle      chan struct{}
	sessions          map[string]sessionInfo
	attempts          map[string][]time.Time
	trustedProxies    []*net.IPNet
	loginDelay        func(context.Context) error
}

type sessionInfo struct {
	username           string
	role               string
	expiresAt          time.Time
	createdAt          time.Time
	ttl                time.Duration
	mustChangePassword bool
	timezone           string
}
