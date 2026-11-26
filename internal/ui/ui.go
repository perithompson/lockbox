// Package ui is a localhost-only policy writer: a small HTTP server with a
// single-page form editor for policy.json. It never changes what counts as a
// widening or who approves it; it only writes the file. The Broker's own
// gate (reload, or the start-up check against the approved-policy record)
// still decides whether a wider policy takes effect. See ADR 0012.
package ui

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/perithompson/lockbox/internal/policy"
)

//go:embed index.html
var indexHTML []byte

// maxBody bounds a submitted policy document (the file itself is small; this
// is generous headroom, not a real limit on policy size).
const maxBody = 4 << 20

// emptySkeleton is what a brand-new policy file starts from: every section
// present and empty, so the form has something to bind to.
const emptySkeleton = `{"defaults":{},"accounts":{},"secrets":{},"servers":{},"roots":[],"remote_aliases":{},"projects":{},"folders":{}}`

// Server is the policy writer. Every request must carry Token (query
// parameter "t" or header X-Lockbox-Token): the port is otherwise guessable
// and nothing else gates a localhost HTTP server from another local user.
type Server struct {
	PolicyPath string
	Token      string
}

// New builds a Server with a fresh random token.
func New(policyPath string) (*Server, error) {
	tok, err := randomToken()
	if err != nil {
		return nil, fmt.Errorf("ui: generating a token: %w", err)
	}
	return &Server{PolicyPath: policyPath, Token: tok}, nil
}

func randomToken() (string, error) {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Handler returns the token-gated HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/policy", s.handleGetPolicy)
	mux.HandleFunc("/api/preview", s.handlePreview)
	mux.HandleFunc("/api/save", s.handleSave)
	mux.HandleFunc("/api/guard", s.handleGuard)
	mux.HandleFunc("/api/browse", s.handleBrowse)
	return s.requireToken(mux)
}

func (s *Server) requireToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("X-Lockbox-Token")
		if got == "" {
			got = r.URL.Query().Get("t")
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.Token)) != 1 {
			http.Error(w, "lockbox: forbidden (open the URL lockbox printed at startup, with its token)", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(indexHTML)
}

type policyResp struct {
	Exists  bool            `json:"exists"`
	Valid   bool            `json:"valid"`
	Error   string          `json:"error,omitempty"`
	Hash    string          `json:"hash,omitempty"`
	RawText string          `json:"raw_text"`
	Policy  json.RawMessage `json:"policy,omitempty"`
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data, err := os.ReadFile(s.PolicyPath)
	if errors.Is(err, os.ErrNotExist) {
		writeJSON(w, http.StatusOK, policyResp{Exists: false, Valid: true, RawText: emptySkeleton, Policy: json.RawMessage(emptySkeleton)})
		return
	}
	if err != nil {
		http.Error(w, "reading policy: "+err.Error(), http.StatusInternalServerError)
		return
	}
	resp := policyResp{Exists: true, RawText: string(data)}
	p, perr := policy.Parse(data)
	if perr != nil {
		resp.Valid = false
		resp.Error = perr.Error()
		if json.Valid(data) {
			resp.Policy = json.RawMessage(data)
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	resp.Valid = true
	resp.Hash = p.Hash
	resp.Policy = json.RawMessage(data)
	writeJSON(w, http.StatusOK, resp)
}

type previewResp struct {
	Valid        bool     `json:"valid"`
	Error        string   `json:"error,omitempty"`
	Hash         string   `json:"hash,omitempty"`
	Widened      []string `json:"widened,omitempty"`
	Narrowed     []string `json:"narrowed,omitempty"`
	ComparedToNo bool     `json:"compared_to_nothing,omitempty"`
}

func (s *Server) handlePreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	if err != nil {
		http.Error(w, "reading body: "+err.Error(), http.StatusBadRequest)
		return
	}
	np, err := policy.Parse(body)
	if err != nil {
		writeJSON(w, http.StatusOK, previewResp{Valid: false, Error: err.Error()})
		return
	}
	old, comparedToNothing := s.loadOldOrEmpty()
	changes := policy.Diff(old, np)
	writeJSON(w, http.StatusOK, previewResp{
		Valid: true, Hash: np.Hash, Widened: changes.Widened, Narrowed: changes.Narrowed, ComparedToNo: comparedToNothing,
	})
}

func (s *Server) loadOldOrEmpty() (*policy.Policy, bool) {
	old, err := policy.Load(s.PolicyPath)
	if err != nil {
		return &policy.Policy{}, true
	}
	return old, false
}

type saveResp struct {
	OK       bool     `json:"ok"`
	Error    string   `json:"error,omitempty"`
	Hash     string   `json:"hash,omitempty"`
	Backup   string   `json:"backup,omitempty"`
	Widened  []string `json:"widened,omitempty"`
	Narrowed []string `json:"narrowed,omitempty"`
}

func (s *Server) handleSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	if err != nil {
		http.Error(w, "reading body: "+err.Error(), http.StatusBadRequest)
		return
	}
	// Re-validate: never trust an earlier /api/preview call.
	np, err := policy.Parse(body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, saveResp{OK: false, Error: err.Error()})
		return
	}
	old, _ := s.loadOldOrEmpty()
	changes := policy.Diff(old, np)
	backup, err := writePolicy(s.PolicyPath, body)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, saveResp{OK: false, Error: err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, saveResp{OK: true, Hash: np.Hash, Backup: backup, Widened: changes.Widened, Narrowed: changes.Narrowed})
}

// writePolicy backs up any existing file (timestamped, mode 0600) and then
// atomically writes data as the new policy (temp file + rename, symlinks
// refused). It never touches the Broker: applying the change is still
// `lockbox reload` or a restart, gated as always.
func writePolicy(path string, data []byte) (backupPath string, err error) {
	if existing, err := os.ReadFile(path); err == nil {
		backupPath = fmt.Sprintf("%s.bak.%s", path, time.Now().UTC().Format("20060102T150405Z"))
		if err := os.WriteFile(backupPath, existing, 0o600); err != nil {
			return "", fmt.Errorf("backing up the existing policy: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("reading the existing policy: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return backupPath, err
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return backupPath, fmt.Errorf("%s is a symlink; refusing to write", path)
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return backupPath, err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return backupPath, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return backupPath, err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return backupPath, err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return backupPath, err
	}
	return backupPath, nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
