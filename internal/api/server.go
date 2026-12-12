package api

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
)

const defaultSandboxImage = "heavn-sandbox:alpine"

// DBStatus mirrors the database metadata needed by GET /api/v1/status.
type DBStatus struct {
	DBVersion      string
	LastUpdatedAt  string
	SignatureCount int
}

// SandboxStatus describes container runtime availability for dynamic analysis.
type SandboxStatus struct {
	Available  bool   `json:"available"`
	Runtime    string `json:"runtime"`
	Image      string `json:"image"`
	ImageReady bool   `json:"imageReady"`
}

// StatusStore provides signature database metadata without coupling api to internal/db.
type StatusStore interface {
	GetDBStatus(ctx context.Context) (DBStatus, error)
}

// StatusResponse matches GET /api/v1/status in CONTRACTS.md.
type StatusResponse struct {
	AppName        string        `json:"appName"`
	DBVersion      string        `json:"dbVersion"`
	SignatureCount int           `json:"signatureCount"`
	LastUpdatedAt  string        `json:"lastUpdatedAt"`
	Sandbox        SandboxStatus `json:"sandbox"`
	ActiveScanID   *string       `json:"activeScanId"`
}

// DirEntry represents a browsable directory item in GET /api/v1/fs/browse.
type DirEntry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	IsDir bool   `json:"isDir"`
}

// BrowseResponse matches GET /api/v1/fs/browse in CONTRACTS.md.
type BrowseResponse struct {
	CurrentPath string     `json:"currentPath"`
	ParentPath  string     `json:"parentPath"`
	Entries     []DirEntry `json:"entries"`
}

// Server exposes the HEAVN HTTP API endpoints.
type Server struct {
	store   StatusStore
	sandbox SandboxStatus
	mux     *http.ServeMux
}

// NewServer constructs an API Server and registers v1 routes.
func NewServer(store StatusStore, sandbox SandboxStatus) *Server {
	if sandbox.Image == "" {
		sandbox.Image = defaultSandboxImage
	}
	if sandbox.Runtime == "" {
		sandbox.Runtime = "none"
	}

	s := &Server{
		store:   store,
		sandbox: sandbox,
		mux:     http.NewServeMux(),
	}
	s.mux.HandleFunc("GET /api/v1/status", s.handleStatus)
	s.mux.HandleFunc("GET /api/v1/fs/browse", s.handleBrowse)
	return s
}

// Handler returns the HTTP handler for the API server.
func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	dbStatus, err := s.store.GetDBStatus(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, ErrCodeInternalError, "Gagal membaca status database.", nil)
		return
	}

	writeJSON(w, http.StatusOK, StatusResponse{
		AppName:        "HEAVN",
		DBVersion:      dbStatus.DBVersion,
		SignatureCount: dbStatus.SignatureCount,
		LastUpdatedAt:  dbStatus.LastUpdatedAt,
		Sandbox:        s.sandbox,
		ActiveScanID:   nil,
	})
}

func (s *Server) handleBrowse(w http.ResponseWriter, r *http.Request) {
	rawPath := r.URL.Query().Get("path")
	targetPath, err := CleanBrowsePath(rawPath)
	if err != nil {
		msg := "Path tidak valid."
		if errors.Is(err, ErrForbiddenPath) {
			msg = "Akses ke direktori sistem virtual (/proc, /sys, /dev) ditolak."
		} else if errors.Is(err, ErrNotAbsolutePath) {
			msg = "Path harus berupa path absolut."
		}
		writeError(w, http.StatusBadRequest, ErrCodeInvalidPath, msg, map[string]any{"path": rawPath})
		return
	}

	info, err := os.Stat(targetPath)
	if err != nil {
		if os.IsNotExist(err) {
			writeError(w, http.StatusNotFound, ErrCodeInvalidPath, "Direktori target tidak ditemukan.", map[string]any{"path": targetPath})
			return
		}
		writeError(w, http.StatusBadRequest, ErrCodeInvalidPath, "Direktori target tidak dapat dibaca.", map[string]any{"path": targetPath})
		return
	}
	if !info.IsDir() {
		writeError(w, http.StatusBadRequest, ErrCodeInvalidPath, "Path target bukan sebuah direktori.", map[string]any{"path": targetPath})
		return
	}

	dirEntries, err := os.ReadDir(targetPath)
	if err != nil {
		writeError(w, http.StatusBadRequest, ErrCodeInvalidPath, "Gagal membaca isi direktori target.", map[string]any{"path": targetPath})
		return
	}

	entries := make([]DirEntry, 0)
	for _, entry := range dirEntries {
		// Skip symlinks and non-directory entries.
		if entry.Type()&os.ModeSymlink != 0 || !entry.IsDir() {
			continue
		}
		childPath := filepath.Join(targetPath, entry.Name())
		if IsForbiddenPath(childPath) {
			continue
		}
		entries = append(entries, DirEntry{
			Name:  entry.Name(),
			Path:  childPath,
			IsDir: true,
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name < entries[j].Name
	})

	writeJSON(w, http.StatusOK, BrowseResponse{
		CurrentPath: targetPath,
		ParentPath:  filepath.Dir(targetPath),
		Entries:     entries,
	})
}
