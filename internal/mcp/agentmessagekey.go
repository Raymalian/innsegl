// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"innsegl.dev/innsegl/internal/event"
)

// agentmessagekey.go — RM-237 (#382), ADR-0061 decision 2 and its 2026-09-28
// amendment: the HMAC key behind agent_message.payload_digest's keyed
// grammar, `hmac-sha256:<key-id>:<64 lowercase hex>`.
//
// The label separates this derivation from other uses of the identity secret.
// The key ID selects an independent key and lets verifiers derive keys for
// earlier digests after a rotation.
const agentMessageKeyDerivationLabel = "innsegl/agent-message-key/v1"

// agentMessageKeyDerivationSep separates the label from the key id inside
// the MAC input. Without it, label "ab" + id "c" and label "a" + id "bc"
// would hash identically; HMAC's own key (identitySecret) already stops
// that class of confusion between callers using DIFFERENT secrets, but this
// domain stays exact even for two key ids that happen to concatenate the
// same way against one label.
var agentMessageKeyDerivationSep = []byte{0}

// ErrAgentMessageKeyID rejects a key id that does not match ADR-0061's
// grammar.
var ErrAgentMessageKeyID = errors.New("invalid agent-message key id")

// ErrNoIdentitySecretForAgentMessageKey rejects a request to derive an
// agent-message key with no identity secret to derive it from.
var ErrNoIdentitySecretForAgentMessageKey = errors.New("no identity secret configured: an agent-message key cannot be derived from nothing")

// ValidateAgentMessageKeyID checks keyID against ADR-0061's 2026-09-28
// amendment: "<key-id> follows doc 02 §5's identifier grammar:
// [a-z0-9][a-z0-9-]{0,62}." Reused outright from internal/event rather than
// duplicated — the ADR names doc 02 §5's grammar by reference and gives
// <key-id> no shape of its own beyond that reuse, so a second regexp here
// would be a second place the two could drift apart.
func ValidateAgentMessageKeyID(keyID string) error {
	if err := event.ValidateIdentifier(keyID); err != nil {
		return fmt.Errorf("%w: %w", ErrAgentMessageKeyID, err)
	}
	return nil
}

// DeriveAgentMessageKey returns the hex-encoded HMAC-SHA256 key for keyID.
// It requires an identity secret and a valid key ID.
func DeriveAgentMessageKey(identitySecret, keyID string) (string, error) {
	if identitySecret == "" {
		return "", ErrNoIdentitySecretForAgentMessageKey
	}
	if err := ValidateAgentMessageKeyID(keyID); err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, []byte(identitySecret))
	mac.Write([]byte(agentMessageKeyDerivationLabel))
	mac.Write(agentMessageKeyDerivationSep)
	mac.Write([]byte(keyID))
	return hex.EncodeToString(mac.Sum(nil)), nil
}
