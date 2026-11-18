// Package audit writes and reads lockbox's audit log: JSONL, one event per
// line, names only. The Event type has no field for a secret value, a
// secret reference or a server's arguments, so none can be logged.
package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
)

// Version is the event schema version.
const Version = 1

const (
	// DefaultMaxBytes is when the log rotates (10 MiB); DefaultKeep rotated files are kept.
	DefaultMaxBytes = 10 << 20
	DefaultKeep     = 5
	maxReason       = 300
)

// Proc is one entry of the caller's parent chain (name only, never arguments).
type Proc struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`
}

// Event is one audit line.
type Event struct {
	V          int      `json:"v"`
	Time       string   `json:"time"`
	Event      string   `json:"event"`             // broker_start broker_stop policy_approval lock reload launch fetch provider_failure
	Outcome    string   `json:"outcome,omitempty"` // allowed denied failed hit miss applied declined invalid approved
	Reason     string   `json:"reason,omitempty"`
	Project    string   `json:"project,omitempty"` // project, or "folder <path>"
	Server     string   `json:"server,omitempty"`
	Exe        string   `json:"exe,omitempty"` // resolved executable as presented to the broker
	PID        int      `json:"pid,omitempty"`
	Chain      []Proc   `json:"chain,omitempty"`
	Secret     string   `json:"secret,omitempty"`
	Secrets    []string `json:"secrets,omitempty"`
	Provider   string   `json:"provider,omitempty"`
	Account    string   `json:"account,omitempty"`
	Cache      string   `json:"cache,omitempty"`
	PolicyHash string   `json:"policy_hash,omitempty"`
	OldHash    string   `json:"old_hash,omitempty"`
	Widened    int      `json:"widened,omitempty"`
	Narrowed   int      `json:"narrowed,omitempty"`
}

// Denied reports whether the event records a refusal.
func (e Event) Denied() bool { return e.Outcome == "denied" || e.Outcome == "declined" }

// Logger appends events to a private, size-rotated file. A nil *Logger is a
// valid no-op logger.
type Logger struct {
	MaxBytes int64
	Keep     int
	Now      func() time.Time

	path string
	mu   sync.Mutex
	f    *os.File
	size int64
}

func checkDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("%s must be a real directory with mode 0700", dir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s is not owned by the current user", dir)
	}
	return nil
}

// DefaultPath returns ~/.lockbox/audit.log.
func DefaultPath() (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".lockbox", "audit.log"), nil
}

// Open prepares the log: private directory, append-only file (mode 0600,
// symlinks refused).
func Open(path string) (*Logger, error) {
	if err := checkDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	l := &Logger{MaxBytes: DefaultMaxBytes, Keep: DefaultKeep, Now: time.Now, path: path}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *Logger) open() error {
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	if fi.Mode().Perm() != 0o600 {
		f.Close()
		return fmt.Errorf("audit log %s has mode %o, want 0600", l.path, fi.Mode().Perm())
	}
	l.f, l.size = f, fi.Size()
	return nil
}

func (l *Logger) rotate() error {
	l.f.Close()
	l.f = nil
	for i := l.Keep - 1; i >= 1; i-- {
		os.Rename(fmt.Sprintf("%s.%d", l.path, i), fmt.Sprintf("%s.%d", l.path, i+1))
	}
	if l.Keep >= 1 {
		if err := os.Rename(l.path, l.path+".1"); err != nil {
			return err
		}
	} else if err := os.Remove(l.path); err != nil {
		return err
	}
	return l.open()
}

// Log appends one event. It returns an error when the event could not be
// written, so callers can fail closed.
func (l *Logger) Log(e Event) error {
	if l == nil {
		return nil
	}
	e.V = Version
	e.Time = l.Now().UTC().Format(time.RFC3339Nano)
	if len(e.Reason) > maxReason {
		e.Reason = e.Reason[:maxReason] + "…"
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return errors.New("audit log is closed")
	}
	if l.size > 0 && l.size+int64(len(b)) > l.MaxBytes {
		if err := l.rotate(); err != nil {
			return fmt.Errorf("audit log rotation: %w", err)
		}
	}
	n, err := l.f.Write(b)
	l.size += int64(n)
	return err
}

// Close stops logging; later Log calls fail.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// Read returns all events from the rotated files and the current file in
// chronological order. Malformed lines are skipped and counted.
func Read(path string) (events []Event, skipped int, err error) {
	var files []string
	for i := DefaultKeep; i >= 1; i-- {
		files = append(files, fmt.Sprintf("%s.%d", path, i))
	}
	files = append(files, path)
	found := false
	for _, name := range files {
		f, e := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return nil, 0, e
		}
		found = true
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			var ev Event
			if json.Unmarshal(sc.Bytes(), &ev) != nil || ev.Event == "" {
				skipped++
				continue
			}
			events = append(events, ev)
		}
		f.Close()
	}
	if !found {
		return nil, 0, os.ErrNotExist
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time < events[j].Time })
	return events, skipped, nil
}

// Filter selects events. Empty fields match everything.
type Filter struct {
	Project, Server, Secret string
	Since                   time.Time
	DeniedOnly              bool
}

// Match applies the filter. Project, server and secret match exactly, except
// that a launch event's secrets list is searched for Secret.
func (f Filter) Match(e Event) bool {
	if f.Project != "" && e.Project != f.Project {
		return false
	}
	if f.Server != "" && e.Server != f.Server {
		return false
	}
	if f.Secret != "" {
		hit := e.Secret == f.Secret
		for _, s := range e.Secrets {
			hit = hit || s == f.Secret
		}
		if !hit {
			return false
		}
	}
	if !f.Since.IsZero() {
		t, err := time.Parse(time.RFC3339Nano, e.Time)
		if err != nil || t.Before(f.Since) {
			return false
		}
	}
	if f.DeniedOnly && !e.Denied() {
		return false
	}
	return true
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}

// Text renders one event for people. Everything is escaped, since the file is
// plain text a process could have edited.
func Text(e Event) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %-16s", clean(e.Time), clean(e.Event))
	if e.Outcome != "" {
		fmt.Fprintf(&b, " %-8s", clean(e.Outcome))
	}
	add := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, " %s=%s", k, clean(v))
		}
	}
	add("project", e.Project)
	add("server", e.Server)
	add("secret", e.Secret)
	if len(e.Secrets) > 0 {
		add("secrets", strings.Join(e.Secrets, ","))
	}
	add("provider", e.Provider)
	add("account", e.Account)
	add("cache", e.Cache)
	add("exe", e.Exe)
	if e.PID != 0 {
		add("pid", fmt.Sprint(e.PID))
	}
	if len(e.Chain) > 0 {
		names := make([]string, 0, len(e.Chain))
		for _, p := range e.Chain {
			names = append(names, fmt.Sprintf("%s(%d)", clean(p.Name), p.PID))
		}
		add("chain", strings.Join(names, " < "))
	}
	if e.OldHash != "" {
		add("policy", e.OldHash+"->"+e.PolicyHash)
	} else {
		add("policy", e.PolicyHash)
	}
	if e.Widened != 0 || e.Narrowed != 0 {
		add("changes", fmt.Sprintf("+%d/-%d", e.Widened, e.Narrowed))
	}
	if e.Reason != "" {
		fmt.Fprintf(&b, " reason=%q", clean(e.Reason))
	}
	return b.String()
}
