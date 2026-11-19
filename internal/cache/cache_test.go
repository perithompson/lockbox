package cache

import (
	"testing"
	"time"

	"github.com/perithompson/lockbox/internal/policy"
)

func TestFixedTTLNotExtendedByUse(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New()
	c.Now = func() time.Time { return now }
	c.Put("a", []byte("v"), policy.TTL{D: time.Hour})
	now = now.Add(59 * time.Minute)
	if v, ok := c.Get("a"); !ok || v != "v" {
		t.Fatal("expected hit before expiry")
	}
	now = now.Add(2 * time.Minute) // 61m from fetch; the 59m use must not have extended it
	if _, ok := c.Get("a"); ok {
		t.Error("expected miss: use must not extend the TTL")
	}
	if c.Len() != 0 {
		t.Error("expired entry should be dropped")
	}
}

func TestUntilLockNeverExpiresUntilWiped(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New()
	c.Now = func() time.Time { return now }
	c.Put("a", []byte("v"), policy.TTL{Until: true})
	now = now.Add(1000 * time.Hour)
	if _, ok := c.Get("a"); !ok {
		t.Error("until-lock must survive any elapsed time")
	}
	c.Wipe()
	if _, ok := c.Get("a"); ok || c.Len() != 0 {
		t.Error("wipe must clear until-lock entries")
	}
}

func TestPutReplacesAndRestartsTTL(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New()
	c.Now = func() time.Time { return now }
	c.Put("a", []byte("old"), policy.TTL{D: time.Hour})
	now = now.Add(2 * time.Hour)
	c.Put("a", []byte("new"), policy.TTL{D: time.Hour})
	if v, ok := c.Get("a"); !ok || v != "new" {
		t.Errorf("%q %v", v, ok)
	}
}

func TestPutIfRefusedAfterWipeOrDelete(t *testing.T) {
	c := New()
	g := c.Gen()
	c.Wipe()
	if c.PutIf("a", []byte("v"), policy.TTL{Until: true}, g) {
		t.Error("a value fetched before a wipe must not be stored after it")
	}
	g = c.Gen()
	c.Delete("b")
	if c.PutIf("a", []byte("v"), policy.TTL{Until: true}, g) {
		t.Error("a value fetched before a delete must not be stored after it")
	}
	if c.Len() != 0 {
		t.Errorf("len %d", c.Len())
	}
	if !c.PutIf("a", []byte("v"), policy.TTL{Until: true}, c.Gen()) {
		t.Error("an undisturbed fetch must be stored")
	}
	if v, ok := c.Get("a"); !ok || v != "v" {
		t.Errorf("%q %v", v, ok)
	}
}
