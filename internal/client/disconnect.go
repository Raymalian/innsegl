// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DisconnectPath is where a machine revokes its own installation on the
// core, over its own certificate (#490).
const DisconnectPath = "/_core/disconnect"

// RevokeInstallation revokes this machine's installation on the core, so
// its certificate is refused from then on. `innsegl connect --disconnect`
// calls it before it deletes the key; without it, a disconnected machine
// stayed able to record until a member revoked it on the core.
//
// It goes through the client service, like every CLI call to the core. When
// the service is down or older than this command it dials the core itself:
// a disconnect is the last thing this machine does with its key, and it must
// not depend on a service it is about to remove. Where the direct dial is
// refused too (macOS's Local Network permission), the caller says to revoke
// the machine from the Account page. socket is the service's CLI socket; empty
// means the one the enrolment names.
func RevokeInstallation(ctx context.Context, paths Paths, socket string) error {
	rt, base, err := coreViaService(paths, socket)
	if err != nil {
		return err
	}
	err = revokeInstallation(ctx, rt, base)
	if !errors.Is(err, ErrClientServiceDown) && !errors.Is(err, ErrClientServiceOld) {
		return err
	}
	s, serr := NewServer(paths, io.Discard)
	if serr != nil {
		return serr
	}
	if derr := revokeInstallation(ctx, s.transport, s.core.CoreURL); derr != nil {
		return fmt.Errorf("%w; dialling the core directly: %w", err, derr)
	}
	return nil
}

// RevokeInstallationDirect uses the saved identity itself, bypassing the
// client service's local refusal latch. It is used during a verified staged
// replacement, before the saved key is overwritten.
func RevokeInstallationDirect(ctx context.Context, paths Paths) error {
	revoker, err := PrepareInstallationRevoker(paths)
	if err != nil {
		return err
	}
	defer revoker.Close()
	return revoker.Revoke(ctx)
}

// InstallationRevoker keeps the old identity loaded while a replacement is
// committed. It can revoke that identity after the new files are installed.
type InstallationRevoker struct {
	transport *http.Transport
	coreURL   string
}

// PrepareInstallationRevoker loads the currently enrolled certificate for a
// later self-revocation without opening the outbox. It changes no client
// state but one: a machine key left over from a move into the hardware store
// that was cut short is removed, as at every load (loadMachineKey).
func PrepareInstallationRevoker(paths Paths) (*InstallationRevoker, error) {
	core, err := ReadCoreConfig(paths)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(core.CoreURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, fmt.Errorf("%s: core_url %q is not an https URL", paths.Core, core.CoreURL)
	}
	// The key may be in the hardware store (RM-357), not a file.
	cert, err := LoadClientCertificate(paths)
	if err != nil {
		return nil, fmt.Errorf("loading the current client identity: %w", err)
	}
	cas, err := loadCerts(paths.CA)
	if err != nil {
		return nil, fmt.Errorf("reading the core's CA: %w", err)
	}
	roots := CoreRoots(nil, core.PublicServer())
	for _, ca := range cas {
		roots.AddCert(ca)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
	}}
	return &InstallationRevoker{transport: transport, coreURL: core.CoreURL}, nil
}

// Revoke revokes the saved installation on its configured core.
func (r *InstallationRevoker) Revoke(ctx context.Context) error {
	if r == nil || r.transport == nil || r.coreURL == "" {
		return errors.New("the installation revoker is not prepared")
	}
	return revokeInstallation(ctx, r.transport, r.coreURL)
}

// Close releases the transport after its last revoke attempt.
func (r *InstallationRevoker) Close() {
	if r != nil && r.transport != nil {
		r.transport.CloseIdleConnections()
	}
}

func revokeInstallation(ctx context.Context, rt http.RoundTripper, base string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimSuffix(base, "/")+DisconnectPath, http.NoBody)
	if err != nil {
		return err
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return fmt.Errorf("%w: %s", ErrCredentialRefused, strings.TrimSpace(string(body)))
		}
		return coreAnswerError(resp.StatusCode, body)
	}
	return nil
}

// CoreStatusPath is where the core answers an enrolled machine its status
// (#472).
const CoreStatusPath = "/_core/status"

// FetchCoreStatus asks the core for its status through the client service
// on the socket at socket (empty: the enrolment's own): the body as the core
// sent it.
func FetchCoreStatus(ctx context.Context, paths Paths, socket string) ([]byte, error) {
	body, _, err := FetchCoreStatusAt(ctx, paths, socket)
	return body, err
}

// FetchCoreStatusAt is FetchCoreStatus, with the core's clock as its answer
// carried it (the Date header; zero when it carries none), for `innsegl
// doctor`'s clock check (#588).
func FetchCoreStatusAt(ctx context.Context, paths Paths, socket string) ([]byte, time.Time, error) {
	rt, base, err := coreViaService(paths, socket)
	if err != nil {
		return nil, time.Time{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		strings.TrimSuffix(base, "/")+CoreStatusPath, http.NoBody)
	if err != nil {
		return nil, time.Time{}, err
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, time.Time{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, time.Time{}, coreAnswerError(resp.StatusCode, body)
	}
	at, derr := http.ParseTime(resp.Header.Get("Date"))
	if derr != nil {
		at = time.Time{}
	}
	return body, at, nil
}

// ErrCoreOlder is a core that does not know a route or method this client
// uses: it is older than this client, not unreachable.
var ErrCoreOlder = errors.New("the core is older than this client; update the core")

// coreAnswerError is a non-2xx answer as an error carrying the core's own
// message. A core that does not know the route is ErrCoreOlder: a method it
// does not take (405), or a path that fell through to the gateway's harness
// routes, which refuse any shape they do not recognise.
func coreAnswerError(status int, body []byte) error {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil || e.Error == "" {
		// Not the core's JSON (a proxy's page, say): its text is the message.
		e.Error = strings.TrimSpace(string(body))
	}
	if e.Error == "" {
		e.Error = http.StatusText(status)
	}
	if status == http.StatusMethodNotAllowed ||
		(status == http.StatusBadRequest && strings.Contains(e.Error, "unrecognised harness shape")) {
		return fmt.Errorf("%w (it answered %d: %s)", ErrCoreOlder, status, e.Error)
	}
	return fmt.Errorf("the core answered %d: %s", status, e.Error)
}
