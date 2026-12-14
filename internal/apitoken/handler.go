package apitoken

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"time"
)

const (
	DefaultLifetime = 30 * 24 * time.Hour
	MaxLifetime     = 365 * 24 * time.Hour
)

type Session struct {
	Username string
	Role     string
}

type ClientCertificate struct {
	Certificate string
	PrivateKey  string
	ExpiresAt   time.Time
	Serial      string
}

type Dependencies struct {
	Session             func(*http.Request) (Session, bool)
	IsHTTPS             func(*http.Request) bool
	Audit               func(*http.Request, string, string, string, string, string, string)
	Actor               func(*http.Request, string) string
	NormalizeMounts     func([]string) ([]string, error)
	EncodeMounts        func([]string) (string, error)
	DecodeMounts        func(string) ([]string, error)
	RequireActiveMounts func([]string) error
	AllowMounts         func(http.ResponseWriter, *http.Request, []string) bool
	IssueCertificate    func(int64, time.Time) (ClientCertificate, error)
	SaveCertificate     func(*sql.Tx, int64, ClientCertificate) error
}

type Handler struct {
	db   *sql.DB
	deps Dependencies
}

func NewHandler(db *sql.DB, deps Dependencies) *Handler {
	return &Handler{db: db, deps: deps}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
