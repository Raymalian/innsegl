// SPDX-License-Identifier: Apache-2.0

package client

import "strings"

// The two fixed Codex route families. Each is bound to one provider
// (providerForPath); nothing here names a host.
const (
	codexAPIPrefix   = "/v1"
	codexLoginPrefix = "/backend-api/codex"
)

// codexRouteForCredential returns the Codex route a request belongs on.
// Codex is configured with one base URL, but it sends whichever credential
// the user last logged in with: an API key belongs to the API route and a
// ChatGPT login token to the login route. Sent to the other one, the
// credential reaches a provider that refuses it.
//
// Only the credential's kind is read, never kept. A credential of neither
// recognised kind leaves the path as asked, so it is never moved to a route
// the configuration did not choose.
func codexRouteForCredential(path, authorization string) string {
	var leaf string
	switch path {
	case codexAPIPrefix + "/responses", codexLoginPrefix + "/responses":
		leaf = "/responses"
	case codexAPIPrefix + "/models", codexLoginPrefix + "/models":
		leaf = "/models"
	default:
		return path
	}
	scheme, credential, ok := strings.Cut(authorization, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return path
	}
	switch {
	case isAPIKey(credential):
		return codexAPIPrefix + leaf
	case isLoginToken(credential):
		return codexLoginPrefix + leaf
	}
	return path
}

// isAPIKey recognises the provider's API-key form.
func isAPIKey(credential string) bool {
	return len(credential) > len("sk-") && strings.HasPrefix(credential, "sk-")
}

// isLoginToken recognises a compact signed token: three non-empty
// dot-separated parts, the first a base64url JSON object.
func isLoginToken(credential string) bool {
	if !strings.HasPrefix(credential, "eyJ") {
		return false
	}
	parts := strings.Split(credential, ".")
	return len(parts) == 3 && parts[1] != "" && parts[2] != ""
}
