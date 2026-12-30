// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
)

// ACC-020 (PROPOSED): a person can ask for their new sign-in passkey to go
// on a hardware security key. Without that the browser decides where a
// passkey is saved, and its own dialog keeps the security key behind a
// second menu that people do not find.

func TestACC020ASecurityKeyPasskeyIsAskedOfTheSecurityKey(t *testing.T) {
	srv, _, cookie := testServerWithSession(t)

	begin := unlockDo(t, http.MethodPost, srv.URL+"/api/v1/account/passkeys/begin",
		mustJSON(t, PasskeyBeginRequest{Name: "Travel key", Kind: PasskeyKindSecurityKey}),
		testWebAuthnConfig.RPOrigin, cookie)
	if begin.status != http.StatusOK {
		t.Fatalf("passkeys/begin: %d: %s", begin.status, begin.body)
	}
	var challenge passkeyAddChallenge
	decodeBody(t, begin, &challenge)

	sel := challenge.Response.AuthenticatorSelection
	if sel.AuthenticatorAttachment != protocol.CrossPlatform {
		t.Errorf("AuthenticatorAttachment = %q, want %q", sel.AuthenticatorAttachment, protocol.CrossPlatform)
	}
	// Still a sign-in passkey: discoverable, with user verification.
	if sel.ResidentKey != protocol.ResidentKeyRequirementRequired {
		t.Errorf("ResidentKey = %q, want required", sel.ResidentKey)
	}
	if sel.UserVerification != protocol.VerificationRequired {
		t.Errorf("UserVerification = %q, want required", sel.UserVerification)
	}
	hints := challenge.Response.Hints
	if len(hints) != 1 || hints[0] != protocol.PublicKeyCredentialHintSecurityKey {
		t.Errorf("Hints = %v, want [security-key]", hints)
	}
}

func TestACC020APlainPasskeyLeavesThePlaceToTheBrowser(t *testing.T) {
	srv, _, cookie := testServerWithSession(t)

	begin := unlockDo(t, http.MethodPost, srv.URL+"/api/v1/account/passkeys/begin",
		mustJSON(t, PasskeyBeginRequest{Name: "Laptop"}), testWebAuthnConfig.RPOrigin, cookie)
	if begin.status != http.StatusOK {
		t.Fatalf("passkeys/begin: %d: %s", begin.status, begin.body)
	}
	var challenge passkeyAddChallenge
	decodeBody(t, begin, &challenge)
	if got := challenge.Response.AuthenticatorSelection.AuthenticatorAttachment; got != "" {
		t.Errorf("AuthenticatorAttachment = %q, want none", got)
	}
	if len(challenge.Response.Hints) != 0 {
		t.Errorf("Hints = %v, want none", challenge.Response.Hints)
	}
}

func TestACC020AnUnknownPasskeyKindIsRefused(t *testing.T) {
	srv, _, cookie := testServerWithSession(t)

	begin := unlockDo(t, http.MethodPost, srv.URL+"/api/v1/account/passkeys/begin",
		mustJSON(t, PasskeyBeginRequest{Name: "Laptop", Kind: "phone"}), testWebAuthnConfig.RPOrigin, cookie)
	if begin.status != http.StatusBadRequest {
		t.Fatalf("passkeys/begin with an unknown kind: %d, want %d: %s", begin.status, http.StatusBadRequest, begin.body)
	}
}
