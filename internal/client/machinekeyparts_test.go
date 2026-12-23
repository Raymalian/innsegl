// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"testing"

	"innsegl.dev/innsegl/internal/client/clienttest"
)

// CLI-059 (PROPOSED for doc 07's TC-CLI) — the parts of the client that came
// after the machine key first moved into hardware (RM-357) work with a key
// that is not a file.

// `innsegl connect --disconnect` revokes the installation at the core with
// the machine's own certificate, whatever holds its key.
func TestCLI059DisconnectRevokesWithAHardwareKey(t *testing.T) {
	useVault(t, fakeVault{})
	core, paths := enrolled(t)
	core.InstallDisconnectRoute()
	if exists(paths.Key) || !exists(paths.EnclaveKey) {
		t.Fatalf("with a hardware store: key.pem present=%v, key.se present=%v; want only key.se",
			exists(paths.Key), exists(paths.EnclaveKey))
	}
	revoker, err := PrepareInstallationRevoker(paths)
	if err != nil {
		t.Fatalf("preparing the self-revocation with a hardware key: %v", err)
	}
	defer revoker.Close()
	if err := revoker.Revoke(context.Background()); err != nil {
		t.Fatalf("revoking with a hardware key: %v", err)
	}
}

// An enrolment written over an earlier one leaves one machine key: the key
// file of the installation it replaced is not kept beside the new handle,
// nor an old handle beside a new key file.
func TestCLI059AReplacingEnrolmentLeavesOneMachineKey(t *testing.T) {
	useVault(t, nil)
	core, paths := enrolled(t)
	if !exists(paths.Key) {
		t.Fatal("the first enrolment wrote no key.pem")
	}
	again := func() {
		t.Helper()
		core.ResetEnrolmentToken()
		e, err := Enrol(context.Background(), EnrolOptions{
			CoreURL: core.URL(), Token: clienttest.Token, Name: "dev-laptop", CA: core.CA,
		})
		if err != nil {
			t.Fatalf("Enrol: %v", err)
		}
		if err = WriteEnrolment(paths, e, "127.0.0.1:1"); err != nil {
			t.Fatalf("WriteEnrolment: %v", err)
		}
	}
	// Loading comes after the look at the files: a load tidies a key file
	// left beside a handle, and this is about what the write leaves.
	loads := func() {
		t.Helper()
		if _, err := LoadClientCertificate(paths); err != nil {
			t.Fatalf("the replaced enrolment does not load: %v", err)
		}
	}
	useVault(t, fakeVault{})
	again()
	if exists(paths.Key) || !exists(paths.EnclaveKey) {
		t.Errorf("after a hardware enrolment over a file one: key.pem present=%v, key.se present=%v; want only key.se",
			exists(paths.Key), exists(paths.EnclaveKey))
	}
	loads()
	useVault(t, nil)
	again()
	if !exists(paths.Key) || exists(paths.EnclaveKey) {
		t.Errorf("after a file enrolment over a hardware one: key.pem present=%v, key.se present=%v; want only key.pem",
			exists(paths.Key), exists(paths.EnclaveKey))
	}
	loads()
}
