package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

type stubStatusStore struct {
	status DBStatus
	err    error
}

func (s stubStatusStore) GetDBStatus(_ context.Context) (DBStatus, error) {
	return s.status, s.err
}

func TestHandleStatus(t *testing.T) {
	srv := NewServer(stubStatusStore{
		status: DBStatus{
			DBVersion:      "2026.12.12-1",
			LastUpdatedAt:  "2026-12-12T04:00:00Z",
			SignatureCount: 148,
		},
	}, SandboxStatus{
		Available:  true,
		Runtime:    "podman",
		Image:      "heavn-sandbox:alpine",
		ImageReady: true,
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want application/json; charset=utf-8", ct)
	}

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if body["appName"] != "HEAVN" {
		t.Fatalf("appName = %v, want HEAVN", body["appName"])
	}
	if body["dbVersion"] != "2026.12.12-1" {
		t.Fatalf("dbVersion = %v", body["dbVersion"])
	}
	if body["signatureCount"] != float64(148) {
		t.Fatalf("signatureCount = %v", body["signatureCount"])
	}
	if val, ok := body["activeScanId"]; !ok || val != nil {
		t.Fatalf("activeScanId = %v (present=%v), want explicit null", val, ok)
	}

	sbx, ok := body["sandbox"].(map[string]any)
	if !ok {
		t.Fatalf("sandbox field missing or wrong type: %T", body["sandbox"])
	}
	if sbx["runtime"] != "podman" || sbx["available"] != true || sbx["image"] != "heavn-sandbox:alpine" || sbx["imageReady"] != true {
		t.Fatalf("unexpected sandbox payload: %+v", sbx)
	}
}

func TestHandleBrowse_SubdirsOnlyAndEmpty(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"Projects", "Downloads"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "notes.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}

	srv := NewServer(stubStatusStore{}, SandboxStatus{Runtime: "none"})

	// Non-empty directory: only subdirectories returned, sorted alphabetically.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/fs/browse?path="+url.QueryEscape(root), nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	var resp BrowseResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.CurrentPath != root || resp.ParentPath != filepath.Dir(root) {
		t.Fatalf("unexpected paths: %+v", resp)
	}
	if len(resp.Entries) != 2 {
		t.Fatalf("len(entries) = %d, want 2: %+v", len(resp.Entries), resp.Entries)
	}
	if resp.Entries[0].Name != "Downloads" || resp.Entries[1].Name != "Projects" || !resp.Entries[0].IsDir {
		t.Fatalf("unexpected entries: %+v", resp.Entries)
	}

	// Empty subdirectory: entries must encode as [] instead of null.
	emptyDir := filepath.Join(root, "Downloads")
	reqEmpty := httptest.NewRequest(http.MethodGet, "/api/v1/fs/browse?path="+url.QueryEscape(emptyDir), nil)
	recEmpty := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recEmpty, reqEmpty)

	if recEmpty.Code != http.StatusOK {
		t.Fatalf("empty dir status = %d, want 200", recEmpty.Code)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(recEmpty.Body.Bytes(), &rawMap); err != nil {
		t.Fatalf("decode raw empty response: %v", err)
	}
	entriesArr, ok := rawMap["entries"].([]any)
	if !ok || len(entriesArr) != 0 {
		t.Fatalf("entries = %#v, want empty JSON array []", rawMap["entries"])
	}
}

func TestHandleBrowse_ForbiddenAndMissingPaths(t *testing.T) {
	srv := NewServer(stubStatusStore{}, SandboxStatus{Runtime: "none"})

	for _, forbidden := range []string{"/proc", "/proc/1", "/sys", "/dev", "/dev/shm"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/fs/browse?path="+url.QueryEscape(forbidden), nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("path %q status = %d, want 400", forbidden, rec.Code)
		}
		var errResp errorEnvelope
		if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
			t.Fatalf("decode error for %q: %v", forbidden, err)
		}
		if errResp.Error.Code != ErrCodeInvalidPath {
			t.Fatalf("path %q error.code = %q, want %q", forbidden, errResp.Error.Code, ErrCodeInvalidPath)
		}
	}

	missing := filepath.Join(t.TempDir(), "does-not-exist")
	reqMissing := httptest.NewRequest(http.MethodGet, "/api/v1/fs/browse?path="+url.QueryEscape(missing), nil)
	recMissing := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recMissing, reqMissing)

	if recMissing.Code != http.StatusNotFound {
		t.Fatalf("missing path status = %d, want 404", recMissing.Code)
	}
	var errResp errorEnvelope
	if err := json.Unmarshal(recMissing.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("decode missing error: %v", err)
	}
	if errResp.Error.Code != ErrCodeInvalidPath {
		t.Fatalf("missing path error.code = %q, want %q", errResp.Error.Code, ErrCodeInvalidPath)
	}
}
