package ui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validPolicy = `{
 "accounts": {"work": {"provider": "1password", "kind": "desktop", "id": "ABC123"}},
 "secrets":  {"token": {"provider": "1password", "account": "work", "ref": "op://v/i/f"}},
 "servers":  {"shell": {"kind": "command", "executable": "any", "args": "any"}},
 "roots":    ["/tmp/code"],
 "projects": {"github.com/acme/api": [{"server": "shell", "env": {"TOKEN": "token"}}]}
}`

func newTestServer(t *testing.T, policyPath string) *Server {
	t.Helper()
	s, err := New(policyPath)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func get(t *testing.T, h http.Handler, path, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		req.Header.Set("X-Lockbox-Token", token)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func post(t *testing.T, h http.Handler, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("X-Lockbox-Token", token)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestTokenIsRequired(t *testing.T) {
	dir := t.TempDir()
	s := newTestServer(t, filepath.Join(dir, "policy.json"))
	h := s.Handler()

	if rr := get(t, h, "/api/policy", ""); rr.Code != http.StatusForbidden {
		t.Fatalf("no token: got %d, want 403", rr.Code)
	}
	if rr := get(t, h, "/api/policy", "wrong"); rr.Code != http.StatusForbidden {
		t.Fatalf("wrong token: got %d, want 403", rr.Code)
	}
	if rr := get(t, h, "/api/policy", s.Token); rr.Code != http.StatusOK {
		t.Fatalf("right token: got %d, want 200", rr.Code)
	}
	if rr := get(t, h, "/?t="+s.Token, ""); rr.Code != http.StatusOK {
		t.Fatalf("right token via query: got %d, want 200", rr.Code)
	}
}

func TestGetPolicyMissingFileReturnsSkeleton(t *testing.T) {
	dir := t.TempDir()
	s := newTestServer(t, filepath.Join(dir, "policy.json"))
	rr := get(t, s.Handler(), "/api/policy", s.Token)
	var resp policyResp
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Exists {
		t.Error("exists should be false")
	}
	if !resp.Valid {
		t.Error("the skeleton should be valid")
	}
	var skeleton map[string]any
	if err := json.Unmarshal(resp.Policy, &skeleton); err != nil {
		t.Fatalf("skeleton is not valid JSON: %v", err)
	}
	for _, k := range []string{"accounts", "secrets", "servers", "roots", "remote_aliases", "projects", "folders"} {
		if _, ok := skeleton[k]; !ok {
			t.Errorf("skeleton missing key %q", k)
		}
	}
}

func TestGetPolicyExistingValid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(path, []byte(validPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t, path)
	rr := get(t, s.Handler(), "/api/policy", s.Token)
	var resp policyResp
	json.Unmarshal(rr.Body.Bytes(), &resp)
	if !resp.Exists || !resp.Valid || resp.Hash == "" {
		t.Fatalf("got %+v", resp)
	}
}

func TestGetPolicyExistingInvalidJSONStillReturnsRawText(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t, path)
	rr := get(t, s.Handler(), "/api/policy", s.Token)
	var resp policyResp
	json.Unmarshal(rr.Body.Bytes(), &resp)
	if resp.Valid {
		t.Error("should be invalid")
	}
	if resp.Policy != nil {
		t.Error("malformed JSON must not be embedded as a raw message")
	}
	if resp.RawText != "{not json" {
		t.Errorf("raw text = %q", resp.RawText)
	}
}

func TestPreviewRejectsInvalidPolicy(t *testing.T) {
	dir := t.TempDir()
	s := newTestServer(t, filepath.Join(dir, "policy.json"))
	rr := post(t, s.Handler(), "/api/preview", s.Token, `{"accounts": {"x": {"provider": "nope", "kind":"k","id":"i"}}}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	var resp previewResp
	json.Unmarshal(rr.Body.Bytes(), &resp)
	if resp.Valid {
		t.Fatal("unknown provider should be invalid")
	}
	if resp.Error == "" {
		t.Fatal("expected an error message")
	}
}

func TestPreviewOnFreshFileShowsEverythingAsWidened(t *testing.T) {
	dir := t.TempDir()
	s := newTestServer(t, filepath.Join(dir, "policy.json"))
	rr := post(t, s.Handler(), "/api/preview", s.Token, validPolicy)
	var resp previewResp
	json.Unmarshal(rr.Body.Bytes(), &resp)
	if !resp.Valid {
		t.Fatalf("expected valid, got error %q", resp.Error)
	}
	if !resp.ComparedToNo {
		t.Error("expected compared_to_nothing with no existing file")
	}
	if len(resp.Widened) == 0 {
		t.Error("expected widened entries for a brand-new policy")
	}
}

func TestSaveWritesAtomicallyAndBacksUpThePrevious(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	oldContent := strings.ReplaceAll(validPolicy, "ABC123", "OLD000")
	if err := os.WriteFile(path, []byte(oldContent), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t, path)
	rr := post(t, s.Handler(), "/api/save", s.Token, validPolicy)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}
	var resp saveResp
	json.Unmarshal(rr.Body.Bytes(), &resp)
	if !resp.OK {
		t.Fatalf("save failed: %s", resp.Error)
	}
	if resp.Backup == "" {
		t.Fatal("expected a backup path")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != validPolicy {
		t.Errorf("file on disk = %q, want the submitted policy", got)
	}
	backup, err := os.ReadFile(resp.Backup)
	if err != nil {
		t.Fatalf("reading backup: %v", err)
	}
	if string(backup) != oldContent {
		t.Error("backup does not contain the previous content")
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %o, want 0600", fi.Mode().Perm())
	}
}

func TestSaveRejectsInvalidPolicyAndDoesNotTouchTheFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(path, []byte(validPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t, path)
	rr := post(t, s.Handler(), "/api/save", s.Token, `{"servers": {"x": {"kind":"command","executable":"any","args":[]}}}`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", rr.Code)
	}
	got, _ := os.ReadFile(path)
	if string(got) != validPolicy {
		t.Error("file was modified despite an invalid submission")
	}
}

func TestSaveRefusesASymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.json")
	if err := os.WriteFile(real, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "policy.json")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	s := newTestServer(t, link)
	rr := post(t, s.Handler(), "/api/save", s.Token, validPolicy)
	var resp saveResp
	json.Unmarshal(rr.Body.Bytes(), &resp)
	if resp.OK {
		t.Fatal("expected the symlink write to be refused")
	}
}

func TestIndexServesHTMLOnlyAtRoot(t *testing.T) {
	dir := t.TempDir()
	s := newTestServer(t, filepath.Join(dir, "policy.json"))
	h := s.Handler()
	rr := get(t, h, "/", s.Token)
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte("<html")) {
		t.Fatalf("status %d, body starts %q", rr.Code, rr.Body.String()[:min(40, rr.Body.Len())])
	}
	if rr := get(t, h, "/nope", s.Token); rr.Code != http.StatusNotFound {
		t.Errorf("unknown path: got %d, want 404", rr.Code)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
