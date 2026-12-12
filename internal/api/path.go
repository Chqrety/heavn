package api

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

var (
	// ErrForbiddenPath indicates a path inside virtual kernel filesystems (/proc, /sys, /dev).
	ErrForbiddenPath = errors.New("forbidden virtual filesystem path")
	// ErrNotAbsolutePath indicates a non-absolute filesystem path.
	ErrNotAbsolutePath = errors.New("path must be absolute")
)

var forbiddenRoots = []string{"/proc", "/sys", "/dev"}

// IsForbiddenPath cleans p and reports whether it targets /proc, /sys, /dev, or any subpath.
func IsForbiddenPath(p string) bool {
	cleaned := filepath.Clean(p)
	for _, root := range forbiddenRoots {
		if cleaned == root || strings.HasPrefix(cleaned, root+"/") {
			return true
		}
	}
	return false
}

// CleanBrowsePath normalizes the browse path (defaulting empty input to $HOME)
// and rejects non-absolute or forbidden virtual paths.
func CleanBrowsePath(raw string) (string, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			target = "/"
		} else {
			target = home
		}
	}

	cleaned := filepath.Clean(target)
	if !filepath.IsAbs(cleaned) {
		return "", ErrNotAbsolutePath
	}
	if IsForbiddenPath(cleaned) {
		return "", ErrForbiddenPath
	}
	return cleaned, nil
}
