package ui

import (
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// browseResp lists the subdirectories of one directory, for the folder/root
// picker. Names only: it never reads a file's contents, but (like every
// other /api/* route) it is reachable by anything holding the UI token, so
// it can enumerate directory names anywhere on disk the user can.
type browseResp struct {
	Path   string   `json:"path"`
	Parent string   `json:"parent,omitempty"`
	Dirs   []string `json:"dirs"`
	Error  string   `json:"error,omitempty"`
}

func (s *Server) handleBrowse(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	start := r.URL.Query().Get("path")
	if start == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			writeJSON(w, http.StatusOK, browseResp{Error: "could not resolve the home directory: " + err.Error()})
			return
		}
		start = home
	}
	target := start
	if enter := r.URL.Query().Get("enter"); enter != "" && !strings.ContainsAny(enter, "/\x00") {
		target = filepath.Join(start, enter)
	}
	target = filepath.Clean(target)
	if !filepath.IsAbs(target) {
		writeJSON(w, http.StatusOK, browseResp{Path: start, Error: "not an absolute path"})
		return
	}

	resp := browseResp{Path: target}
	if parent := filepath.Dir(target); parent != target {
		resp.Parent = parent
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		resp.Error = err.Error()
		writeJSON(w, http.StatusOK, resp)
		return
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	sort.Slice(dirs, func(i, j int) bool { return strings.ToLower(dirs[i]) < strings.ToLower(dirs[j]) })
	resp.Dirs = dirs
	writeJSON(w, http.StatusOK, resp)
}
