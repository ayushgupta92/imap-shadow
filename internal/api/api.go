// Copyright (C) 2026 Benjamin Albreht
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package api provides an HTTP endpoint for managing dynamic folder blocking rules.
// The API allows Roundcube plugins to add/remove blocked folders without restarting
// or sending SIGHUP to the proxy.
package api

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/benalbrecht/imap-shadow/internal/dynamicrules"
)

// Server is a minimal HTTP API for managing dynamic rules.
type Server struct {
	store  *dynamicrules.Store
	server *http.Server
}

// Request represents an API request body.
type Request struct {
	Action string `json:"action"` // "add", "remove", "list"
	User   string `json:"user"`
	Folder string `json:"folder,omitempty"`
}

// Response represents an API response body.
type Response struct {
	Success bool     `json:"success"`
	Error   string   `json:"error,omitempty"`
	Folders []string `json:"folders,omitempty"`
}

// NewServer creates a new API server bound to addr (e.g., "127.0.0.1:8080").
func NewServer(addr string, store *dynamicrules.Store) (*Server, error) {
	s := &Server{store: store}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/rules", s.handleRules)

	s.server = &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", addr, err)
	}

	go func() {
		log.Printf("api: listening on %s for dynamic rules", addr)
		if err := s.server.Serve(ln); err != nil && !strings.Contains(err.Error(), "use of closed network connection") {
			log.Printf("api server error: %v", err)
		}
	}()

	return s, nil
}

// Shutdown gracefully stops the API server.
func (s *Server) Shutdown() error {
	return s.server.Close()
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	// Only allow POST and OPTIONS
	if r.Method == http.MethodOptions {
		w.Header().Set("Allow", "POST, OPTIONS")
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if r.Method != http.MethodPost {
		sendResponse(w, http.StatusMethodNotAllowed, Response{Success: false, Error: "method not allowed"})
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		sendResponse(w, http.StatusBadRequest, Response{Success: false, Error: "failed to read request body"})
		return
	}
	defer r.Body.Close()

	var req Request
	if err := json.Unmarshal(body, &req); err != nil {
		sendResponse(w, http.StatusBadRequest, Response{Success: false, Error: "invalid JSON: " + err.Error()})
		return
	}

	if req.User == "" {
		sendResponse(w, http.StatusBadRequest, Response{Success: false, Error: "user is required"})
		return
	}

	switch req.Action {
	case "add":
		if req.Folder == "" {
			sendResponse(w, http.StatusBadRequest, Response{Success: false, Error: "folder is required for add action"})
			return
		}
		if err := s.store.AddFolder(req.User, req.Folder); err != nil {
			sendResponse(w, http.StatusInternalServerError, Response{Success: false, Error: err.Error()})
			return
		}
		if err := s.store.Save(); err != nil {
			sendResponse(w, http.StatusInternalServerError, Response{Success: false, Error: "failed to persist: " + err.Error()})
			return
		}
		sendResponse(w, http.StatusOK, Response{Success: true})

	case "remove":
		if req.Folder == "" {
			sendResponse(w, http.StatusBadRequest, Response{Success: false, Error: "folder is required for remove action"})
			return
		}
		if err := s.store.RemoveFolder(req.User, req.Folder); err != nil {
			sendResponse(w, http.StatusInternalServerError, Response{Success: false, Error: err.Error()})
			return
		}
		if err := s.store.Save(); err != nil {
			sendResponse(w, http.StatusInternalServerError, Response{Success: false, Error: "failed to persist: " + err.Error()})
			return
		}
		sendResponse(w, http.StatusOK, Response{Success: true})

	case "list":
		folders := s.store.GetBlocked(req.User)
		sendResponse(w, http.StatusOK, Response{Success: true, Folders: folders})

	default:
		sendResponse(w, http.StatusBadRequest, Response{Success: false, Error: "unknown action: " + req.Action})
	}
}

func sendResponse(w http.ResponseWriter, status int, resp Response) {
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		log.Printf("api: failed to encode response: %v", err)
	}
}
