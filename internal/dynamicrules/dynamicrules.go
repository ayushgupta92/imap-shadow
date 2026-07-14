// Copyright (C) 2026 Benjamin Albreht
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package dynamicrules provides runtime-managed folder blocking rules.
// Rules are stored in a CSV file and can be updated via HTTP API or file reload.
// This complements the static TOML rules with per-user dynamic control.
package dynamicrules

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Entry represents one row in the dynamic rules CSV.
type Entry struct {
	User   string // Authenticated username
	Folder string // Folder name to block (UTF-8, decoded from modified UTF-7)
}

// Store manages dynamic folder blocking rules with atomic updates.
type Store struct {
	mu      sync.RWMutex
	entries map[string][]string // user -> list of blocked folders
	path    string
}

// NewStore creates a new dynamic rules store, loading from path if it exists.
func NewStore(path string) (*Store, error) {
	s := &Store{
		entries: make(map[string][]string),
		path:    path,
	}
	if err := s.Load(); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("load dynamic rules: %w", err)
	}
	return s, nil
}

// Load reads the CSV file and replaces the in-memory rules.
// The CSV format is: user,folder (with header row).
func (s *Store) Load() error {
	f, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer f.Close()

	entries, err := parseCSV(f)
	if err != nil {
		return fmt.Errorf("parse CSV: %w", err)
	}

	// Build new map
	newEntries := make(map[string][]string)
	for _, e := range entries {
		newEntries[e.User] = append(newEntries[e.User], e.Folder)
	}

	s.mu.Lock()
	s.entries = newEntries
	s.mu.Unlock()

	return nil
}

// parseCSV reads entries from a CSV reader.
func parseCSV(r io.Reader) ([]Entry, error) {
	reader := csv.NewReader(r)
	reader.FieldsPerRecord = 2
	reader.TrimLeadingSpace = true

	// Read header
	header, err := reader.Read()
	if err != nil {
		return nil, fmt.Errorf("read header: %w", err)
	}
	if len(header) != 2 || strings.ToLower(strings.TrimSpace(header[0])) != "user" || strings.ToLower(strings.TrimSpace(header[1])) != "folder" {
		return nil, fmt.Errorf("invalid header: expected 'user,folder', got %v", header)
	}

	var entries []Entry
	for {
		record, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		user := strings.TrimSpace(record[0])
		folder := strings.TrimSpace(record[1])
		if user == "" || folder == "" {
			continue // skip empty rows
		}
		entries = append(entries, Entry{User: user, Folder: folder})
	}
	return entries, nil
}

// Save writes the current rules to the CSV file atomically.
func (s *Store) Save() error {
	s.mu.RLock()
	defer s.mu.RUnlock()

	// Write to temp file first
	dir := filepath.Dir(s.path)
	tmpFile, err := os.CreateTemp(dir, ".dynamic-rules-*.csv.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()

	err = func() error {
		defer tmpFile.Close()
		writer := csv.NewWriter(tmpFile)
		// Write header
		if err := writer.Write([]string{"user", "folder"}); err != nil {
			return err
		}
		// Write entries
		for user, folders := range s.entries {
			for _, folder := range folders {
				if err := writer.Write([]string{user, folder}); err != nil {
					return err
				}
			}
		}
		writer.Flush()
		return writer.Error()
	}()

	if err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("write CSV: %w", err)
	}

	// Atomic rename
	if err := os.Rename(tmpPath, s.path); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("rename: %w", err)
	}

	return nil
}

// AddFolder adds a folder to a user's block list.
func (s *Store) AddFolder(user, folder string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	folders := s.entries[user]
	for _, f := range folders {
		if f == folder {
			return nil // already exists
		}
	}
	s.entries[user] = append(folders, folder)
	return nil
}

// RemoveFolder removes a folder from a user's block list.
func (s *Store) RemoveFolder(user, folder string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	folders := s.entries[user]
	newFolders := make([]string, 0, len(folders))
	for _, f := range folders {
		if f != folder {
			newFolders = append(newFolders, f)
		}
	}
	s.entries[user] = newFolders
	return nil
}

// IsBlocked checks if a folder is blocked for a user.
// Returns true if the exact folder or any parent folder is blocked.
func (s *Store) IsBlocked(user, folder string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	folders := s.entries[user]
	for _, f := range folders {
		if folder == f || strings.HasPrefix(folder, f+"/") {
			return true
		}
	}
	return false
}

// GetBlocked returns all blocked folders for a user.
func (s *Store) GetBlocked(user string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	folders := s.entries[user]
	result := make([]string, len(folders))
	copy(result, folders)
	return result
}

// ReloadWatcher starts a goroutine that periodically reloads rules from disk.
// Returns a stop function to terminate the watcher.
func (s *Store) ReloadWatcher(interval time.Duration) func() {
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})

	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				_ = s.Load() // ignore errors, keep last known state
			}
		}
	}()

	return func() {
		close(stopCh)
		<-doneCh
	}
}
