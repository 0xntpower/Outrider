// Package logging builds a process's JSON log on stderr, at the level
// OUTRIDER_LOG_LEVEL names.
package logging

import (
	"fmt"
	"log/slog"
	"os"
)

// ParseLevel reads OUTRIDER_LOG_LEVEL. Empty means info.
func ParseLevel(s string) (slog.Level, error) {
	switch s {
	case "debug":
		return slog.LevelDebug, nil
	case "", "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return slog.LevelInfo, fmt.Errorf("OUTRIDER_LOG_LEVEL %q is not one of debug, info, warn, error", s)
}

// New is the process's JSON logger on stderr.
func New(level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}
