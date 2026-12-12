package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Chqrety/heavn/internal/api"
	"github.com/Chqrety/heavn/internal/db"
)

type dbStatusAdapter struct {
	store *db.Store
}

func (a dbStatusAdapter) GetDBStatus(ctx context.Context) (api.DBStatus, error) {
	st, err := a.store.GetDBStatus(ctx)
	if err != nil {
		return api.DBStatus{}, err
	}
	return api.DBStatus{
		DBVersion:      st.DBVersion,
		LastUpdatedAt:  st.LastUpdatedAt,
		SignatureCount: st.SignatureCount,
	}, nil
}

func defaultDataDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "./data"
	}
	return filepath.Join(home, ".local", "share", "heavn")
}

func detectSandboxStatus() api.SandboxStatus {
	runtime := "none"
	if _, err := exec.LookPath("podman"); err == nil {
		runtime = "podman"
	} else if _, err := exec.LookPath("docker"); err == nil {
		runtime = "docker"
	}

	// Image readiness & runner execution are implemented in T3.2/T3.3.
	return api.SandboxStatus{
		Available:  false,
		Runtime:    runtime,
		Image:      "heavn-sandbox:alpine",
		ImageReady: false,
	}
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "HTTP listen address")
	dataDir := flag.String("data-dir", defaultDataDir(), "Directory for SQLite database and quarantine vault")
	flag.Parse()

	dbPath := filepath.Join(*dataDir, "heavn.db")
	store, err := db.Open(dbPath)
	if err != nil {
		log.Fatalf("failed to open database %s: %v", dbPath, err)
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			log.Printf("error closing database: %v", closeErr)
		}
	}()

	sandboxStatus := detectSandboxStatus()
	apiServer := api.NewServer(dbStatusAdapter{store: store}, sandboxStatus)

	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           apiServer.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("HEAVN listening on http://%s (db=%s, runtime=%s)", *addr, dbPath, sandboxStatus.Runtime)
		if serveErr := httpServer.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Fatalf("http server error: %v", serveErr)
		}
	}()

	<-ctx.Done()
	log.Println("shutting down HEAVN server...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Printf("graceful shutdown error: %v", err)
	}
}
