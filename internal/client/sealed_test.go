// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"encoding/pem"
	"os"
	"strings"
	"testing"
)

// CLI-061 (PROPOSED for doc 07's TC-CLI). The machine key cannot be copied
// off a Mac (RM-357), and beside it lay two files that could: the device
// proof, which alone gets a certificate for the installation from the core
// (doc 04, machine recovery), and the proxy CA's key. Where there is a
// hardware store the client service keeps both sealed by it: what is on
// disk opens only on the machine that sealed it.

func plainRecoveryKey(t *testing.T, paths Paths) ed25519.PrivateKey {
	t.Helper()
	raw, err := os.ReadFile(paths.RecoveryKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		t.Fatalf("the device proof is %d bytes before the service starts, want a plain Ed25519 key", len(raw))
	}
	return ed25519.PrivateKey(raw)
}

func holdsAPrivateKey(t *testing.T, path string) bool {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == ed25519.PrivateKeySize {
		return true
	}
	block, _ := pem.Decode(raw)
	return block != nil && strings.Contains(block.Type, "PRIVATE KEY")
}

func TestCLI061TheServiceSealsItsSecretsWhereThereIsAHardwareStore(t *testing.T) {
	// A machine enrolled before this: its secrets are plain files.
	useVault(t, nil)
	_, paths := enrolled(t)
	want := plainRecoveryKey(t, paths)
	useVault(t, fakeVault{machine: "this"})

	srv, _, _ := startClient(t, paths)
	for _, f := range []string{paths.RecoveryKey, paths.ProxyCAKey} {
		if holdsAPrivateKey(t, f) {
			t.Errorf("%s still holds a private key after the service started", f)
		}
		if m := modeOf(t, f); m != 0o600 {
			t.Errorf("%s is %o, want 0600", f, m)
		}
	}
	if !exists(paths.SealKey) || modeOf(t, paths.SealKey) != 0o600 {
		t.Fatalf("no 0600 %s beside the sealed files", paths.SealKey)
	}

	if st := srv.Status(context.Background()); !st.SecretsSealed {
		t.Error("the status does not say the secrets are sealed")
	}

	// The service still has both.
	// readSecret is what the service's recovery reads the proof with.
	got, err := readSecret(paths, paths.RecoveryKey)
	if err != nil {
		t.Fatalf("the sealed device proof does not open: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("the device proof changed when it was sealed")
	}
	if pub, ok := srv.proxyCA.cert.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&srv.proxyCA.key.PublicKey) {
		t.Fatal("the proxy CA's key is not its certificate's after sealing")
	}

	// A restart reads the sealed files and leaves them as they are.
	before, err := os.ReadFile(paths.RecoveryKey)
	if err != nil {
		t.Fatal(err)
	}
	caBefore := srv.proxyCA.cert.Raw
	again, _, _ := startClient(t, paths)
	after, err := os.ReadFile(paths.RecoveryKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("a restart sealed the device proof again")
	}
	if !bytes.Equal(again.proxyCA.cert.Raw, caBefore) {
		t.Error("a restart replaced the proxy CA")
	}
	if got, err = readSecret(paths, paths.RecoveryKey); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("after a restart the device proof: %v", err)
	}
}

// A new enrolment's device proof is sealed as it is written: it is never a
// plain file, not even until the service first starts.
func TestCLI061ANewEnrolmentWritesTheDeviceProofSealed(t *testing.T) {
	useVault(t, fakeVault{machine: "this"})
	_, paths := enrolled(t)
	if holdsAPrivateKey(t, paths.RecoveryKey) {
		t.Fatal("a new enrolment wrote the device proof as a plain file")
	}
	raw, err := readSecret(paths, paths.RecoveryKey)
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		t.Fatalf("the device proof a new enrolment wrote: %d bytes, %v", len(raw), err)
	}
}

// What one machine sealed does not open on another: the files copied off it
// are worth nothing there.
func TestCLI061SealedSecretsDoNotOpenOnAnotherMachine(t *testing.T) {
	useVault(t, fakeVault{machine: "this"})
	_, paths := enrolled(t)
	srv, _, _ := startClient(t, paths)
	caBefore := srv.proxyCA.cert.Raw

	useVault(t, fakeVault{machine: "another"})
	other, _, logs := startClient(t, paths)
	if _, err := other.ensureRecoveryKey(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "account-owner recovery required") {
		t.Fatalf("the device proof sealed elsewhere: err %v; want a refusal naming account-owner recovery", err)
	}
	// The proxy CA is this machine's own and no one else trusts it: one that
	// cannot be opened is replaced, and the log says to restart sessions.
	if bytes.Equal(other.proxyCA.cert.Raw, caBefore) {
		t.Error("a proxy CA whose key cannot be opened was kept")
	}
	if !strings.Contains(logs.String(), "proxy CA") || !strings.Contains(logs.String(), "restart") {
		t.Errorf("replacing the proxy CA was not logged with what to do:\n%s", logs.String())
	}
}

// No hardware store: the files are as before, private files.
func TestCLI061WithoutAHardwareStoreNothingIsSealed(t *testing.T) {
	useVault(t, nil)
	_, paths := enrolled(t)
	want := plainRecoveryKey(t, paths)
	srv, _, _ := startClient(t, paths)
	if st := srv.Status(context.Background()); st.SecretsSealed {
		t.Error("the status says sealed with no hardware store")
	}
	if exists(paths.SealKey) {
		t.Errorf("%s was written with no hardware store", paths.SealKey)
	}
	for _, f := range []string{paths.RecoveryKey, paths.ProxyCAKey} {
		if !holdsAPrivateKey(t, f) {
			t.Errorf("%s was changed with no hardware store", f)
		}
	}
	_ = srv
	if got, err := readSecret(paths, paths.RecoveryKey); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("the plain device proof: %v", err)
	}
}

// A hardware store that refuses leaves the plain files in use: sealing is
// never a reason for the service not to start.
func TestCLI061AStoreThatRefusesLeavesThePlainFiles(t *testing.T) {
	useVault(t, nil)
	_, paths := enrolled(t)
	want := plainRecoveryKey(t, paths)
	useVault(t, fakeVault{refuse: true})
	srv, _, logs := startClient(t, paths)
	_ = srv
	if got, err := readSecret(paths, paths.RecoveryKey); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("the device proof with a refusing store: %v", err)
	}
	if !holdsAPrivateKey(t, paths.RecoveryKey) || !holdsAPrivateKey(t, paths.ProxyCAKey) {
		t.Error("a file was changed though the store refused")
	}
	if !strings.Contains(logs.String(), "stays a plain file") {
		t.Errorf("the refusal was not logged:\n%s", logs.String())
	}
}

// `innsegl connect --update` can run as root, which cannot ask the user's
// hardware store: it leaves a sealed proxy CA alone.
func TestCLI061EnsureProxyCALeavesASealedOneAlone(t *testing.T) {
	useVault(t, fakeVault{machine: "this"})
	_, paths := enrolled(t)
	srv, _, _ := startClient(t, paths)
	caBefore := srv.proxyCA.cert.Raw
	keyBefore, err := os.ReadFile(paths.ProxyCAKey)
	if err != nil {
		t.Fatal(err)
	}
	useVault(t, nil)
	if err = EnsureProxyCA(paths, os.Getuid(), false); err != nil {
		t.Fatalf("EnsureProxyCA with a sealed key and no store: %v", err)
	}
	keyAfter, err := os.ReadFile(paths.ProxyCAKey)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := loadCerts(paths.ProxyCA)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keyBefore, keyAfter) || !bytes.Equal(certs[0].Raw, caBefore) {
		t.Error("EnsureProxyCA changed a sealed proxy CA")
	}
}

// Two processes that both find no sealing key (connect and the service, or
// two starts at once) end with one: the first handle written stays, and
// what either sealed opens from the file on disk.
func TestCLI061TwoStartsAtOnceKeepOneSealingKey(t *testing.T) {
	vault := fakeVault{machine: "this"}
	useVault(t, vault)
	paths := ClientPaths(shortTempDir(t))
	if err := os.MkdirAll(paths.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// The other process got there first.
	_, first, err := vault.newSealKey()
	if err != nil {
		t.Fatal(err)
	}
	if created, ierr := installSealKey(paths, first); ierr != nil || !created {
		t.Fatalf("installing the first sealing key: created=%v err=%v", created, ierr)
	}
	onDisk, err := os.ReadFile(paths.SealKey)
	if err != nil {
		t.Fatal(err)
	}
	// This one made its own meanwhile, and must not write over the first.
	_, second, err := vault.newSealKey()
	if err != nil {
		t.Fatal(err)
	}
	if created, ierr := installSealKey(paths, second); ierr != nil || created {
		t.Fatalf("a second sealing key: created=%v err=%v; want it left out", created, ierr)
	}
	if now, rerr := os.ReadFile(paths.SealKey); rerr != nil || !bytes.Equal(now, onDisk) {
		t.Fatal("the second sealing key replaced the first")
	}
	// What is sealed now opens with the key on disk.
	text, err := sealBytes(paths, []byte("a secret"))
	if err != nil {
		t.Fatal(err)
	}
	if got, oerr := openSecret(paths, text); oerr != nil || string(got) != "a secret" {
		t.Fatalf("sealed after the race: %v", oerr)
	}
}
