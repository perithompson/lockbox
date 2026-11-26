package ui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestBrowseListsSubdirectoriesOnly(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "b-dir"), 0o700)
	os.Mkdir(filepath.Join(dir, "a-dir"), 0o700)
	os.WriteFile(filepath.Join(dir, "a-file.txt"), []byte("x"), 0o600)

	s := newTestServer(t, filepath.Join(dir, "policy.json"))
	rr := get(t, s.Handler(), "/api/browse?path="+dir, s.Token)
	var resp browseResp
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Error != "" {
		t.Fatalf("unexpected error: %s", resp.Error)
	}
	if len(resp.Dirs) != 2 || resp.Dirs[0] != "a-dir" || resp.Dirs[1] != "b-dir" {
		t.Fatalf("dirs = %v, want [a-dir b-dir] (sorted, no file)", resp.Dirs)
	}
	if resp.Parent != filepath.Dir(dir) {
		t.Errorf("parent = %q, want %q", resp.Parent, filepath.Dir(dir))
	}
}

func TestBrowseEnterDescendsOneLevel(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "child"), 0o700)
	os.Mkdir(filepath.Join(dir, "child", "grandchild"), 0o700)

	s := newTestServer(t, filepath.Join(dir, "policy.json"))
	rr := get(t, s.Handler(), "/api/browse?path="+dir+"&enter=child", s.Token)
	var resp browseResp
	json.Unmarshal(rr.Body.Bytes(), &resp)
	if resp.Path != filepath.Join(dir, "child") {
		t.Fatalf("path = %q, want %q", resp.Path, filepath.Join(dir, "child"))
	}
	if len(resp.Dirs) != 1 || resp.Dirs[0] != "grandchild" {
		t.Fatalf("dirs = %v", resp.Dirs)
	}
	if resp.Parent != dir {
		t.Errorf("parent = %q, want %q", resp.Parent, dir)
	}
}

func TestBrowseRootHasNoParent(t *testing.T) {
	s := newTestServer(t, filepath.Join(t.TempDir(), "policy.json"))
	rr := get(t, s.Handler(), "/api/browse?path=/", s.Token)
	var resp browseResp
	json.Unmarshal(rr.Body.Bytes(), &resp)
	if resp.Parent != "" {
		t.Errorf("parent of / = %q, want empty", resp.Parent)
	}
}

func TestBrowseUnreadableDirectoryReportsErrorNotCrash(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "does-not-exist")
	s := newTestServer(t, filepath.Join(dir, "policy.json"))
	rr := get(t, s.Handler(), "/api/browse?path="+missing, s.Token)
	var resp browseResp
	json.Unmarshal(rr.Body.Bytes(), &resp)
	if resp.Error == "" {
		t.Fatal("expected an error for a nonexistent directory")
	}
}

func TestBrowseRequiresToken(t *testing.T) {
	s := newTestServer(t, filepath.Join(t.TempDir(), "policy.json"))
	if rr := get(t, s.Handler(), "/api/browse", ""); rr.Code != 403 {
		t.Fatalf("got %d, want 403", rr.Code)
	}
}
