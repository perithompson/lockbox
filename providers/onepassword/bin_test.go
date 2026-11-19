package onepassword

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestVerifyBinRefusesUserOwnedOp(t *testing.T) {
	bin, _, _ := fakeOp(t)
	if _, err := VerifyBin(bin); err == nil {
		t.Fatal("an unsigned op in a user-writable directory must be refused")
	}
}

func TestVerifyBinAcceptsRootOwned(t *testing.T) {
	want, _ := filepath.EvalSymlinks("/bin/sh")
	if got, err := VerifyBin("/bin/sh"); err != nil || got != want {
		t.Fatalf("root-owned binary: %q %v", got, err)
	}
}

// ResolveBin must not hand the Broker an op that was planted first on PATH.
func TestResolveBinRefusesPlantedOp(t *testing.T) {
	bin, _, _ := fakeOp(t)
	t.Setenv("PATH", filepath.Dir(bin)+string(os.PathListSeparator)+os.Getenv("PATH"))
	if got, err := ResolveBin(); err == nil {
		t.Fatalf("planted op accepted: %s", got)
	}
}

// With Verify set, an op that fails the check never runs.
func TestVerifyRunsBeforeEveryCall(t *testing.T) {
	bin, rec, _ := fakeOp(t)
	o := &OnePassword{Bin: bin, Verify: VerifyBin}
	if _, err := o.Get(context.Background(), acct, "op://v/i/f"); err == nil {
		t.Error("Get: expected refusal")
	}
	if err := o.Authorize(context.Background(), acct); err == nil {
		t.Error("Authorize: expected refusal")
	}
	if _, err := o.ListFields(context.Background(), acct, "vault1", "item1"); err == nil {
		t.Error("ListFields: expected refusal")
	}
	if _, err := os.Stat(rec); err == nil {
		t.Error("the refused op was executed")
	}
}

func TestSignatureCheck(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("codesign is macOS only")
	}
	bin, _, _ := fakeOp(t)
	if err := verifySignature("/bin/ls", "anchor apple"); err != nil {
		t.Errorf("an Apple binary should satisfy 'anchor apple': %v", err)
	}
	if err := verifySignature(bin, "anchor apple"); err == nil {
		t.Error("an unsigned script must fail")
	}
	if err := verifySignature("/bin/ls", signedBy1Password); err == nil {
		t.Error("an Apple binary is not signed by 1Password")
	}
}
