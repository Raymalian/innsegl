// SPDX-License-Identifier: Apache-2.0

//go:build darwin && cgo

package client

// The machine key against the real Secure Enclave (RM-357). These tests are
// in a file of their own, built only where the Enclave's code is: on Linux
// they do not exist, so nothing is skipped there. On a Mac without a usable
// Enclave they skip, saying why. CLI-056 and CLI-058's first half cover the
// same paths on every platform with a stand-in store.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"innsegl.dev/innsegl/internal/clientjournal"
)

// enclaveOrSkip is the real Secure Enclave, or a skip saying why there is none.
func enclaveOrSkip(t *testing.T) keyVault {
	t.Helper()
	v := platformVault()
	if v == nil {
		t.Skip("no Secure Enclave in this build: the Enclave is macOS-only and needs cgo " +
			"(this is GOOS=" + runtime.GOOS + "); CLI-056 covers the file key here")
	}
	if _, _, err := v.generate(); err != nil {
		t.Skipf("this Mac has no usable Secure Enclave (%v); CLI-056 covers the file key", err)
	}
	return v
}

// CLI-057 (PROPOSED for doc 07's TC-CLI) — on macOS the machine key is a
// non-exportable P-256 key in the Secure Enclave. On disk is only the
// Enclave's wrapped handle (key.se, 0600), which no software can turn into
// a private key and which no other Mac's Enclave opens. Signing asks for no
// user presence, so the service works unattended. The key reloads from the
// handle, signs the TLS handshake through crypto.Signer, and seals journal
// entries. Runs on a Mac (with cgo); skips elsewhere, saying why.
func TestCLI057OnMacOSTheMachineKeyLivesInTheSecureEnclave(t *testing.T) {
	v := enclaveOrSkip(t)
	useVault(t, v)

	key, blob, err := v.generate()
	if err != nil {
		t.Fatal(err)
	}
	if !key.Hardware() {
		t.Fatal("an Enclave key says it is not hardware")
	}
	// The handle is not a private key in any form software reads.
	if _, perr := x509.ParseECPrivateKey(blob); perr == nil {
		t.Fatal("the Enclave handle parses as an EC private key")
	}
	if _, perr := x509.ParsePKCS8PrivateKey(blob); perr == nil {
		t.Fatal("the Enclave handle parses as a PKCS#8 private key")
	}
	again, err := v.load(blob)
	if err != nil {
		t.Fatalf("reloading the Enclave key from its handle: %v", err)
	}
	if !publicOf(t, again).Equal(publicOf(t, key)) {
		t.Fatal("the reloaded Enclave key is another key")
	}
	sum := sha256.Sum256([]byte("innsegl CLI-057"))
	sig, err := again.Sign(rand.Reader, sum[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("signing with the Enclave key (no user presence may be asked): %v", err)
	}
	if !ecdsa.VerifyASN1(publicOf(t, key), sum[:], sig) {
		t.Fatal("the Enclave's signature does not verify under its public key")
	}

	// A journal entry sealed by the Enclave key opens under its public key.
	sealed, err := clientjournal.Seal(clientjournal.Entry{Seq: 1, InstallationID: strings.Repeat("a", 32)}, again)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = sealed.Open(again.Public()); err != nil {
		t.Fatalf("an Enclave-sealed entry does not open: %v", err)
	}

	// Enrolment on this Mac puts the key in the Enclave: key.se, no key.pem.
	core, paths := enrolled(t)
	if exists(paths.Key) || !exists(paths.EnclaveKey) {
		t.Fatalf("after enrolment on a Mac: key.pem present=%v, key.se present=%v; want only key.se",
			exists(paths.Key), exists(paths.EnclaveKey))
	}
	if m := modeOf(t, paths.EnclaveKey); m != 0o600 {
		t.Errorf("key.se is %o, want 0600", m)
	}
	if typ := pemBlockType(t, paths.EnclaveKey); typ != enclaveKeyPEMType {
		t.Errorf("key.se holds a %q block, want %q", typ, enclaveKeyPEMType)
	}
	// The mutual TLS handshake is signed by the Enclave: the core sees the
	// certificate, and the service says where its key is.
	core.Mux.HandleFunc("/ping", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "pong") })
	srv, front, _ := startClient(t, paths)
	resp, err := http.Get(front.URL + "/ping") //nolint:noctx // a one-shot test request
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "pong" {
		t.Fatalf("through the Enclave-signed handshake the core answered %d %q", resp.StatusCode, body)
	}
	if got := srv.Status(context.Background()).MachineKey; got != MachineKeyEnclave {
		t.Errorf("status machine_key = %q, want %q", got, MachineKeyEnclave)
	}
	pair, err := LoadClientCertificate(paths)
	if err != nil {
		t.Fatal(err)
	}
	if mk, ok := pair.PrivateKey.(MachineKey); !ok || !mk.Hardware() {
		t.Fatalf("LoadClientCertificate's key is %T, not the Enclave's", pair.PrivateKey)
	}
	// A plain TLS client with the Enclave key completes a handshake against
	// a server that requires a client certificate.
	handshakeWithClientCert(t, pair)
}

func handshakeWithClientCert(t *testing.T, pair tls.Certificate) {
	t.Helper()
	pool := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		pool.AddCert(c)
	}
	var seen *x509.Certificate
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.TLS.PeerCertificates[0]
	}))
	ts.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}
	ts.StartTLS()
	defer ts.Close()
	c := ts.Client()
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport %T", c.Transport)
	}
	tr.TLSClientConfig.Certificates = []tls.Certificate{pair}
	resp, err := c.Get(ts.URL) //nolint:noctx // a one-shot test request
	if err != nil {
		t.Fatalf("a handshake signed by the machine key failed: %v", err)
	}
	_ = resp.Body.Close()
	if seen == nil || !seen.Equal(pair.Leaf) {
		t.Fatal("the server did not see the machine's certificate")
	}
}

// CLI-058, against the real Secure Enclave. Runs on a Mac; skips elsewhere.
func TestCLI058RenewalMovesAFileKeyIntoTheSecureEnclave(t *testing.T) {
	migrationCases(t, enclaveOrSkip(t))
}

// pemBlockType is the type of the first PEM block in path.
func pemBlockType(t *testing.T, path string) string {
	t.Helper()
	b, _ := pem.Decode(readFile(t, path))
	if b == nil {
		return ""
	}
	return b.Type
}

// CLI-061, against the real Secure Enclave: what it seals it opens again,
// from the handle alone; another Enclave key does not open it; and a sealed
// file changed by one bit is refused.
func TestCLI061TheSecureEnclaveSealsAndOpens(t *testing.T) {
	vault := enclaveOrSkip(t)
	k, handle, err := vault.newSealKey()
	if err != nil {
		t.Fatalf("a sealing key in the Secure Enclave: %v", err)
	}
	secret := []byte("the device proof, sixty-four bytes of it or any other length at all")
	sealed, err := k.seal(secret)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if bytes.Contains(sealed, secret[:16]) {
		t.Fatal("the sealed bytes hold the secret in the clear")
	}
	again, err := vault.loadSealKey(handle)
	if err != nil {
		t.Fatalf("the sealing key from its handle: %v", err)
	}
	if got, oerr := again.open(sealed); oerr != nil || !bytes.Equal(got, secret) {
		t.Fatalf("open from the handle: %v", oerr)
	}
	other, _, err := vault.newSealKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, oerr := other.open(sealed); oerr == nil {
		t.Fatal("another Enclave key opened it")
	}
	changed := bytes.Clone(sealed)
	changed[len(changed)-1] ^= 1
	if _, oerr := again.open(changed); oerr == nil {
		t.Fatal("a sealed secret changed by one bit was opened")
	}
}
