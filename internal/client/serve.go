// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"innsegl.dev/innsegl/internal/version"
)

// StatusPath is the client service's own health route. Everything else is
// forwarded to the core.
const StatusPath = "/_client/status"

// SessionStatementPath is the core's session-workspace endpoint, where the
// session hook states each session's workspace through this service.
const SessionStatementPath = "/_gateway/session-workspace"

// StatementHeader carries the cached statement on a forwarded request: the
// statement's JSON body, base64url without padding (RM-313).
const StatementHeader = "X-Innsegl-Statement"

// statementDeadline bounds how long a statement waits on the core. The
// session hook gives up after 3s and runs before every user turn; a statement
// the core has not taken by then is kept here and rides on the session's next
// forwarded request (attachStatement), so nothing is lost by not waiting.
const statementDeadline = 1500 * time.Millisecond

// renewRetry is how long a failed renewal (other than a refusal) waits
// before it is tried again.
const renewRetry = time.Minute

// Server is `innsegl client serve`: the one holder of the machine's key, a
// reverse proxy from loopback to the core over the client certificate.
type Server struct {
	responsesMu        sync.Mutex
	responsesSupported bool
	responsesSigning   bool
	responsesAgents    string
	responsesUntil     time.Time
	// Now is the clock renewal decisions read; tests replace it.
	Now func() time.Time

	paths  Paths
	core   CoreConfig
	target *url.URL
	// key is the machine key; renewMu guards replacing it (RM-357).
	key           MachineKey
	hardware      atomic.Bool
	cert          atomic.Pointer[tls.Certificate]
	revoked       atomic.Bool
	transport     *http.Transport
	proxy         *httputil.ReverseProxy
	log           *log.Logger
	renewMu       sync.Mutex
	recovery      atomic.Pointer[RecoveryStatus]
	renewFailures int
	// statements is the newest statement per (session, agent) the hook sent
	// through this service (RM-313).
	statements *statementCache

	// The availability layer (ADR-0068, fallback.go, outbox.go).
	provider       *url.URL
	providerClient *http.Client
	coreDownFor    time.Duration
	downUntil      atomic.Int64
	outbox         *outbox
	uploadInterval time.Duration
	outboxKick     chan struct{}
	deliverMu      sync.Mutex
	bypassed       *seenSet
	// unrecorded holds the sessions whose first unrecorded request was said.
	unrecorded *seenSet
	// awaited holds the sessions whose first request waited for a statement.
	awaited *seenSet
	// watched maps a session to its harness process (sessionwatch.go).
	watchMu sync.Mutex
	watched map[string]Process

	// recorded counts the core's answers to model requests by what its
	// RecordedHeader said (RM-329); shown in the status.
	recordedMu sync.Mutex
	recorded   map[string]int64

	// unrouted is the unrouted-session detector (RM-319, unrouted.go).
	unrouted *unroutedState

	// signing remembers whether a signing outage was told (RM-339).
	signing signingWatch
	// source is this build's source commit; coreSource the core's, as the
	// signing watch last read it; skewTold which sessions heard of a
	// difference (CLI-062, skewtell.go).
	source     string
	coreSource atomic.Pointer[string]
	skewTold   skewTold

	// The proxy (RM-329, connectproxy.go).
	proxyCA     *proxyCA
	passThrough *httputil.ReverseProxy
	plain       *httputil.ReverseProxy
}

// ServerOptions are the client service's settings beyond its enrolment.
// The zero value is the shipped default.
type ServerOptions struct {
	// ProviderURL is where a model request goes when the core does not
	// answer; empty means core.json's provider_url, else
	// DefaultProviderURL. https only.
	ProviderURL string
	// ProviderClient sends to the provider; nil means one over the system
	// roots.
	ProviderClient *http.Client
	// OutboxMaxBytes bounds the outbox; zero means DefaultOutboxMaxBytes.
	OutboxMaxBytes int64
	// UploadInterval is the outbox delivery loop's period; zero means
	// DefaultUploadInterval.
	UploadInterval time.Duration
	// CoreDownFor is how long model requests skip the core after it failed
	// to answer; zero means DefaultCoreDownFor.
	CoreDownFor time.Duration
	// TranscriptDirs are where the harness keeps its session transcripts,
	// read by the unrouted-session detector; empty means the harness's own
	// folder (defaultTranscriptDirs).
	TranscriptDirs []string
}

// NewServer loads the enrolment from paths. It refuses a key that is not
// the certificate's, and stays refusing once the core refused a renewal.
func NewServer(paths Paths, logw io.Writer) (*Server, error) {
	return NewServerWith(paths, logw, ServerOptions{})
}

// NewServerWith is NewServer with opts.
func NewServerWith(paths Paths, logw io.Writer, opts ServerOptions) (*Server, error) {
	core, err := ReadCoreConfig(paths)
	if err != nil {
		return nil, err
	}
	target, err := url.Parse(core.CoreURL)
	if err != nil || target.Scheme != "https" {
		return nil, fmt.Errorf("%s: core_url %q is not an https URL", paths.Core, core.CoreURL)
	}
	chain, err := loadCerts(paths.Cert)
	if err != nil {
		return nil, fmt.Errorf("reading the client certificate: %w", err)
	}
	// The key the certificate names: the Enclave's or the file's, and a
	// move into the Enclave cut short is finished here (RM-357).
	key, err := loadMachineKey(paths, chain[0].PublicKey)
	if err != nil {
		return nil, fmt.Errorf("reading the client key: %w", err)
	}
	cas, err := loadCerts(paths.CA)
	if err != nil {
		return nil, fmt.Errorf("reading the core's CA: %w", err)
	}
	providerRaw := opts.ProviderURL
	if providerRaw == "" {
		providerRaw = core.ProviderURL
	}
	provider, err := parseProvider(providerRaw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", paths.Core, err)
	}
	s := &Server{
		Now: time.Now, paths: paths, core: core, target: target, key: key, source: version.Source(),
		log:        log.New(logw, "innsegl client: ", log.LstdFlags),
		statements: newStatementCache(DefaultMaxStatements),
		provider:   provider, providerClient: opts.ProviderClient,
		coreDownFor: opts.CoreDownFor, uploadInterval: opts.UploadInterval,
		outboxKick: make(chan struct{}, 1), bypassed: newSeenSet(DefaultMaxStatements),
		unrecorded: newSeenSet(DefaultMaxStatements), awaited: newSeenSet(DefaultMaxStatements),
	}
	s.hardware.Store(key.Hardware())
	if s.providerClient == nil {
		s.providerClient = &http.Client{Transport: providerTransport()}
	}
	if s.coreDownFor <= 0 {
		s.coreDownFor = DefaultCoreDownFor
	}
	if s.uploadInterval <= 0 {
		s.uploadInterval = DefaultUploadInterval
	}
	if err = s.setCert(chain); err != nil {
		return nil, err
	}
	if s.proxyCA, err = s.loadProxyCA(); err != nil {
		return nil, err
	}
	// ADR-0100: the device proof and the proxy CA's key are kept sealed
	// by the hardware store, where there is one.
	s.keepSealed("the proxy CA's key", paths.ProxyCAKey)
	s.keepSealed("the device proof", s.recoveryKeyPath())
	s.initProxy()
	outboxDir := paths.Outbox
	if outboxDir == "" {
		outboxDir = filepath.Join(paths.Dir, "outbox")
	}
	s.outbox = openOutbox(outboxDir, core.InstallationID, key, opts.OutboxMaxBytes, s.log.Printf)
	if s.outbox.openErr != nil {
		s.log.Printf("the client outbox at %s cannot be opened (%v): a request the core cannot record will be "+
			"refused until it can", outboxDir, s.outbox.openErr)
	}
	s.migrateOldLayout(paths.Dir)
	s.loadWatchedSessions()
	s.initUnrouted(opts.TranscriptDirs)
	if _, err := os.Stat(paths.Refused); err == nil {
		s.revoked.Store(true)
		s.log.Printf("%v; device recovery will be attempted; %s", ErrCredentialRefused, RecoveryInstruction(core.CoreURL, paths.CA))
	} else if _, err := os.Stat(paths.Revoked); err == nil {
		// Read old installations' marker as an unknown certificate refusal;
		// never infer that the installation was revoked from the old filename.
		s.revoked.Store(true)
		s.log.Printf("%v; device recovery will be attempted; %s", ErrCredentialRefused, RecoveryInstruction(core.CoreURL, paths.CA))
	}

	// The core's own CA; and the system's roots too only for a core whose
	// server certificate is public (#473).
	roots := CoreRoots(nil, core.PublicServer())
	for _, c := range cas {
		roots.AddCert(c)
	}
	s.transport = &http.Transport{
		TLSClientConfig: &tls.Config{
			// The core's own CA, and the system's roots only for a core
			// recorded with a public server certificate.
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return s.cert.Load(), nil
			},
		},
		// A core that does not answer is found out in seconds, so the
		// request goes to the provider instead (ADR-0068).
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        100,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	s.proxy = &httputil.ReverseProxy{
		// The request goes on unchanged apart from its destination and the
		// session's statement (attachStatement): the harness's own
		// Authorization header passes through, and no forwarding headers
		// are added.
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			s.attachStatement(pr.Out)
		},
		// Flush every write at once: a model reply is a server-sent event
		// stream, and each event must reach the harness as it arrives.
		FlushInterval: -1,
		Transport:     s.transport,
		ErrorLog:      s.log,
		// The core's refusal reaches the harness unchanged; the local log
		// says what this service knows about it. A model exchange the core
		// cannot record is journaled (fallback.go).
		ModifyResponse: s.modifyResponse,
		ErrorHandler:   s.proxyError,
	}
	return s, nil
}

// maxRefusalLogBytes bounds how much of a refusal's body is logged.
const maxRefusalLogBytes = 512

// explainRefusal logs a refusal of a request by the core. A 401 names no
// cause, on purpose: the log lists what it can mean. Any other refusal
// carries its own reason (the core's, or the provider's relayed), which is logged. The response itself is
// left as it came.
func (s *Server) explainRefusal(resp *http.Response) error {
	req := resp.Request
	if req.URL.Path == SessionStatementPath && resp.StatusCode >= 400 {
		s.logStatementRefusal(req, resp.StatusCode)
		return nil
	}
	if resp.StatusCode < 400 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		return nil
	}
	session := requestSession(req)
	if session == "" {
		session = "(none)"
	}
	if resp.StatusCode == http.StatusUnauthorized {
		s.log.Printf("the core refused %s %s for session %s (401). The core names no cause: this machine's "+
			"certificate or installation (revoked, suspended, expired), the stated repository's scope, or a session "+
			"pinned to another installation. GET %s shows the certificate and the installation.",
			req.Method, req.URL.Path, session, StatusPath)
		return nil
	}
	head, err := io.ReadAll(io.LimitReader(resp.Body, maxRefusalLogBytes))
	if err != nil {
		return err
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), resp.Body), resp.Body}
	s.log.Printf("the core answered %s %s for session %s with %d: %s",
		req.Method, req.URL.Path, session, resp.StatusCode, strings.TrimSpace(string(head)))
	return nil
}

// statementSessionKey carries a statement's session id from Handler to the
// response's log line.
type statementSessionKey struct{}

// rememberStatement keeps the statement r carries (statementCache) and
// leaves r's body as it was, for the core.
func (s *Server) rememberStatement(r *http.Request) (*http.Request, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxStatementBytes+1))
	if err != nil {
		return nil, err
	}
	// An oversized body goes on whole, for the core to refuse; it is not
	// remembered.
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(body), r.Body), r.Body}
	s.noteHarnessProcess(r, body)
	session := s.statements.remember(body)
	return r.WithContext(context.WithValue(r.Context(), statementSessionKey{}, session)), nil
}

// attachStatement sets the session's cached statement on a forwarded request,
// and removes any the harness sent itself: the statement is this service's
// to state.
func (s *Server) attachStatement(out *http.Request) {
	out.Header.Del(StatementHeader)
	if out.URL.Path == SessionStatementPath {
		return
	}
	session := requestSession(out)
	if session == "" {
		return
	}
	if v, ok := s.statements.lookup(session, requestAgent(out)); ok {
		out.Header.Set(StatementHeader, v)
	}
}

// logStatementRefusal says, with the session and a reason class, that the
// core did not accept a statement. The session is not stuck: its model
// requests are forwarded, unrecorded where the core cannot record them.
func (s *Server) logStatementRefusal(req *http.Request, status int) {
	session, ok := req.Context().Value(statementSessionKey{}).(string)
	if !ok || session == "" {
		session = "(none)"
	}
	var class string
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		class = "refused: the repository is outside this installation's scope, or the session belongs to " +
			"another installation"
	case status == http.StatusBadRequest:
		class = "malformed"
	case status == http.StatusTooManyRequests:
		class = "rate-limited"
	case status >= 500:
		class = "core-unavailable"
	default:
		class = "other"
	}
	s.log.Printf("the core did not accept the statement for session %s (%d, %s); "+
		"its model requests are forwarded, unrecorded where the core cannot record them", session, status, class)
}

func (s *Server) setCert(chain []*x509.Certificate) error { return s.setCertFor(s.key, chain) }

// setCertFor presents chain, whose leaf must be key's, from now on.
func (s *Server) setCertFor(key MachineKey, chain []*x509.Certificate) error {
	pub, ok := chain[0].PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(key.Public()) {
		return errors.New("the client certificate is not for the client key")
	}
	if len(chain[0].URIs) != 1 {
		return errors.New("the client certificate does not name exactly one installation")
	}
	ders := make([][]byte, len(chain))
	for i, c := range chain {
		ders[i] = c.Raw
	}
	s.cert.Store(&tls.Certificate{Certificate: ders, PrivateKey: key, Leaf: chain[0]})
	return nil
}

// Leaf is the client certificate currently presented.
func (s *Server) Leaf() *x509.Certificate { return s.cert.Load().Leaf }

// RenewAt is the current certificate's half-life.
func (s *Server) RenewAt() time.Time {
	leaf := s.Leaf()
	return leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)
}

// Handler is the loopback TCP address the harness uses: the status route,
// and everything else forwarded. The CLI's own calls are served on the
// socket instead (SocketHandler).
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			s.serveConnect(w, r)
			return
		}
		if r.URL.IsAbs() {
			// Proxy form (HTTP_PROXY): forwarded as asked, never to the core.
			s.plain.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == StatusPath {
			s.serveStatus(w, r)
			return
		}
		if r.URL.Path == SkewPath {
			s.serveSkew(w, r)
			return
		}
		if r.URL.Path == CorePassPrefix || strings.HasPrefix(r.URL.Path, CorePassPrefix+"/") {
			// The CLI's calls go over the socket (#600), never this address.
			s.serveCorePassGone(w)
			return
		}
		if route := codexRouteForCredential(r.URL.Path, r.Header.Get("Authorization")); route != r.URL.Path {
			// Decided once, before either forwarding path reads the route.
			r = r.Clone(r.Context())
			r.URL.Path, r.URL.RawPath = route, ""
		}
		capabilities := r.URL.Path == "/_client/capabilities"
		offline := false
		if err := s.checkRequestCertificate(r.Context()); err != nil {
			// Every model request, of either harness: an outage that
			// outlasts the certificate journals what an outage within
			// its life does. Only Codex's were let through before, and
			// a Claude Code session was refused for as long as the core
			// stayed out of reach.
			offline = (r.Method == http.MethodGet && capabilities ||
				r.Method == http.MethodPost && (isModelPath(r.URL.Path) || r.URL.Path == SessionStatementPath)) &&
				s.canJournalDuringRecovery()
			if !offline {
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}
		}
		if capabilities {
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			if !offline && !s.responsesAvailable(r) {
				http.Error(w, "innsegl client: Responses capture is unavailable", http.StatusNotImplemented)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			agents, signing := "root-only", false
			if !offline {
				agents, signing = s.responsesAgentMode(), s.responsesSigningAvailable()
			}
			if err := json.NewEncoder(w).Encode(map[string]any{"formats": []string{"responses-http"}, "agents": agents, "signing": signing, "signing_mode": "structured"}); err != nil {
				return
			}
			return
		}
		if responsesPath(r.URL.Path) || responsesModelsPath(r.URL.Path) {
			if r.Method != http.MethodPost && !responsesModelsPath(r.URL.Path) {
				http.Error(w, "innsegl client: Responses capture requires HTTP POST; configure supports_websockets=false", http.StatusMethodNotAllowed)
				return
			}
			if !offline && !s.responsesAvailable(r) {
				http.Error(w, "innsegl client: this core has not advertised Responses capture; upgrade the core and check enrollment", http.StatusNotImplemented)
				return
			}
		}
		if r.URL.Path == SessionStatementPath && r.Method == http.MethodPost {
			kept, err := s.rememberStatement(r)
			if err != nil {
				http.Error(w, "innsegl client: reading the statement: "+err.Error(), http.StatusBadRequest)
				return
			}
			r = kept
			if offline || s.coreDown() {
				s.keepStatement(w, r, errors.New("the core did not answer a moment ago"))
				return
			}
			var cancel context.CancelFunc
			r, cancel = withStatementDeadline(r)
			defer cancel()
		}
		if r.Method == http.MethodPost && r.URL.Path == SessionEndPath {
			s.serveSessionEnd(w, r)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == TelemetryLogsPath {
			s.serveTelemetry(w, r)
			return
		}
		if r.Method == http.MethodPost && isModelPath(r.URL.Path) {
			s.serveModel(w, r, offline)
			return
		}
		s.proxy.ServeHTTP(w, r)
	})
}

// withStatementDeadline bounds r by statementDeadline.
func withStatementDeadline(r *http.Request) (*http.Request, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(r.Context(), statementDeadline)
	return r.WithContext(ctx), cancel
}

// keepStatement answers a statement the core did not take in time: 202, kept
// here, stated to the core on the session's next forwarded request.
func (s *Server) keepStatement(w http.ResponseWriter, r *http.Request, err error) {
	session, ok := r.Context().Value(statementSessionKey{}).(string)
	if !ok || session == "" {
		session = "(none)"
	}
	s.log.Printf("the core did not take the statement for session %s (%v); kept here, it goes with the "+
		"session's next request", session, err)
	w.WriteHeader(http.StatusAccepted)
}

// Status is the body of GET /_client/status.
type Status struct {
	InstallationID       string          `json:"installation_id"`
	CoreURL              string          `json:"core_url"`
	CertificateExpiresAt time.Time       `json:"certificate_expires_at"`
	RenewAt              time.Time       `json:"renew_at"`
	CoreReachable        bool            `json:"core_reachable"`
	Revoked              bool            `json:"revoked,omitempty"`
	CredentialRefused    bool            `json:"credential_refused"`
	Outbox               OutboxStatus    `json:"outbox"`
	Recovery             *RecoveryStatus `json:"recovery,omitempty"`
	// Recorded counts, since the service started, the core's answers to
	// model requests by whether it recorded them: "true", "false" (the
	// client journaled it), "none" (no repository; nothing to record).
	Recorded map[string]int64 `json:"recorded"`
	// Unrouted are the sessions whose model traffic did not pass through
	// innsegl (RM-319), newest activity first.
	Unrouted []UnroutedSession `json:"unrouted_sessions,omitempty"`
	// Signing is the core's signing probe as last read (RM-339); absent
	// before the first reading, or while the core does not answer.
	Signing *SigningStatus `json:"signing,omitempty"`
	// Version is the build this service runs, so `innsegl doctor` can tell
	// a service still running an old binary (#588).
	Version string `json:"version,omitempty"`
	// Source is the commit this service's runtime sources last changed in
	// (version.Source), compared with the core's (CodeDiffers).
	Source string `json:"source,omitempty"`
	// CoreSource is the core's, as last read; empty until it has answered.
	CoreSource string `json:"core_source,omitempty"`
	// MachineKey is where the machine key is held (RM-357):
	// MachineKeyEnclave or MachineKeyFile.
	MachineKey string `json:"machine_key,omitempty"`
	// SecretsSealed is true when the device proof and the proxy CA's key
	// on disk are both sealed by the hardware store (ADR-0100).
	SecretsSealed bool `json:"secrets_sealed"`
}

// countRecorded notes one answer of the core to a model request.
func (s *Server) countRecorded(value string) {
	if value == "" {
		value = "unsaid"
	}
	s.recordedMu.Lock()
	defer s.recordedMu.Unlock()
	if s.recorded == nil {
		s.recorded = make(map[string]int64)
	}
	s.recorded[value]++
}

func (s *Server) recordedCounts() map[string]int64 {
	s.recordedMu.Lock()
	defer s.recordedMu.Unlock()
	out := make(map[string]int64, len(s.recorded))
	for k, v := range s.recorded {
		out[k] = v
	}
	return out
}

// Status answers what GET /_client/status shows.
func (s *Server) Status(ctx context.Context) Status {
	st := Status{
		InstallationID: s.core.InstallationID, CoreURL: s.core.CoreURL,
		CertificateExpiresAt: s.Leaf().NotAfter, RenewAt: s.RenewAt(), CredentialRefused: s.revoked.Load(),
		Outbox: s.outbox.status(), Version: version.String(), Source: s.source, MachineKey: MachineKeyFile,
	}
	if s.hardware.Load() {
		st.MachineKey = MachineKeyEnclave
	}
	st.SecretsSealed = fileSealed(s.recoveryKeyPath()) && fileSealed(s.paths.ProxyCAKey)
	st.Recovery = s.recovery.Load()
	st.Recorded = s.recordedCounts()
	st.Unrouted = s.unroutedFindings()
	st.Signing = s.signing.last.Load()
	st.CoreReachable = s.reachable(ctx)
	if cs := s.coreSource.Load(); cs != nil {
		st.CoreSource = *cs
	}
	return st
}

func (s *Server) serveStatus(w http.ResponseWriter, r *http.Request) {
	st := s.Status(r.Context())
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(st); err != nil {
		s.log.Printf("writing the status: %v", err)
	}
}

// reachable asks whether the core completes a mutually authenticated
// exchange: any HTTP answer counts.
func (s *Server) reachable(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.core.CoreURL+"/", nil)
	if err != nil {
		return false
	}
	resp, err := s.transport.RoundTrip(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return true
}

// MaybeRenew renews the certificate when its half-life has passed, with a
// fresh request from the same key. A 401 means the core refused this
// certificate, without saying whether it expired or the installation is
// inactive. Independent device proof can restore an authorized installation;
// failures remain retryable and publish their next attempt and recovery action.
func (s *Server) MaybeRenew(ctx context.Context) (bool, error) {
	s.renewMu.Lock()
	defer s.renewMu.Unlock()
	return s.maybeRenewLocked(ctx)
}

func (s *Server) maybeRenewLocked(ctx context.Context) (bool, error) {
	if !s.revoked.Load() && s.Now().Before(s.RenewAt()) {
		return false, nil
	}
	attempt := s.Now()
	state := RecoveryStatus{State: "recovering", LastAttempt: attempt}
	if old := s.recovery.Load(); old != nil {
		state.LastSuccess = old.LastSuccess
	}
	s.recovery.Store(&state)
	var got issued
	var err error
	var moving MachineKey
	var handle []byte
	authRequired := false
	_, keyErr := os.Stat(s.recoveryKeyPath())
	if s.revoked.Load() || (!attempt.Before(s.Leaf().NotAfter) && keyErr == nil) {
		got, err = s.recoverCertificate(ctx)
		authRequired = keyErr != nil || errors.Is(err, ErrCredentialRefused)
		if errors.Is(err, ErrCredentialRefused) {
			s.recordCredentialRefusal(attempt)
		}
	} else {
		// A file key moves into the hardware store at this renewal
		// (RM-357): the request comes from a new key there.
		key := s.key
		if k, h := s.newHardwareKey(); k != nil {
			key, moving, handle = k, k, h
		}
		uri := s.Leaf().URIs[0]
		var csr string
		csr, err = newCSR(key, uri)
		if err == nil {
			c := &http.Client{Transport: s.transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			got, err = requestCertificate(ctx, c, strings.TrimSuffix(s.core.CoreURL, "/")+RenewPath, map[string]string{"csr": csr}, key, uri)
		}
		if errors.Is(err, errStatus401) {
			s.recordCredentialRefusal(attempt)
			// A recovery answers for the key in use: nothing moves.
			moving, handle = nil, nil
			got, err = s.recoverCertificate(ctx)
			authRequired = keyErr != nil || errors.Is(err, ErrCredentialRefused)
			if err != nil {
				err = errors.Join(ErrCredentialRefused, err)
			}
		} else if err == nil {
			err = s.validateRenewed(got)
		}
	}
	switch {
	case err != nil:
	case moving != nil:
		err = s.commitMovedKey(moving, handle, got)
	default:
		err = s.activateRenewed(got)
	}
	if err == nil {
		// Retry migration after every successful renewal. An outage during
		// startup must not leave a legacy client without enrolled device proof.
		if _, migrationErr := s.ensureRecoveryKey(ctx); migrationErr != nil {
			s.log.Printf("device recovery enrollment: %v; retry after next renewal", migrationErr)
		}
	}
	if err != nil {
		s.renewFailures++
		delay := renewRetry * time.Duration(1<<min(s.renewFailures-1, 2))
		// Per-device deterministic jitter avoids synchronized reconnect storms.
		delay += time.Duration(s.Leaf().SerialNumber.Uint64()%15000) * time.Millisecond
		failed := state
		failed.State = "retrying"
		failed.Error = err.Error()
		failed.NextRetry = attempt.Add(delay)
		var dialErr *net.OpError
		failed.dialFailed = keyErr == nil && !authRequired && errors.As(err, &dialErr) && dialErr.Op == "dial"
		if authRequired {
			failed.State = "authentication required"
			failed.Action = RecoveryInstruction(s.core.CoreURL, s.paths.CA)
		}
		s.recovery.Store(&failed)
		s.log.Printf("certificate recovery: %v; next retry %s; %s", err, failed.NextRetry.UTC().Format(time.RFC3339), failed.Action)
		return false, err
	}
	s.renewFailures = 0
	ready := RecoveryStatus{State: "ready", LastAttempt: attempt, LastSuccess: s.Now()}
	s.recovery.Store(&ready)
	s.kickOutbox()
	s.log.Printf("renewed the client certificate; it expires %s", got.Chain[0].NotAfter.UTC().Format(time.RFC3339))
	return true, nil
}

func (s *Server) recordCredentialRefusal(attempt time.Time) {
	s.revoked.Store(true)
	if err := writeFileAtomic(s.paths.Refused, []byte(attempt.UTC().Format(time.RFC3339)+"\n"), 0600); err != nil {
		s.log.Printf("recording credential refusal: %v", err)
	}
}

// newHardwareKey is a new key in the hardware store and its handle when the
// machine key is still a file and can move now; nil otherwise. A journal
// entry still held under the file key holds the move back: the core opens an
// entry under the certificate its delivery presents, so it would refuse it.
func (s *Server) newHardwareKey() (MachineKey, []byte) {
	if s.key.Hardware() || hardwareVault == nil {
		return nil, nil
	}
	if s.outbox.exchangesHeld() {
		s.log.Printf("the machine key stays a file at this renewal: journal entries sealed by it wait for the core; "+
			"it moves into the %s at a renewal after they are delivered", hardwareVault.name())
		return nil, nil
	}
	key, handle, err := hardwareVault.generate()
	if err != nil {
		s.log.Printf("the machine key stays a file: %v", err)
		return nil, nil
	}
	return key, handle
}

// commitMovedKey makes key, new in the hardware store, the machine key with
// its new certificate got. The handle and the certificate are written as one
// set, with the refusal markers removed, as a renewal does; then the swap;
// then key.pem is shredded (a start that finds key.pem beside the new
// certificate finishes that). Deliveries wait meanwhile, and the outbox seals
// with the new key from the swap on. If an entry was sealed by the file key
// while the certificate was requested, nothing is committed: the file key
// stays in use under its still-valid certificate and the renewal is tried
// again. The trust bundle is kept, as in every renewal.
func (s *Server) commitMovedKey(key MachineKey, handle []byte, got issued) error {
	s.deliverMu.Lock()
	defer s.deliverMu.Unlock()
	err := s.outbox.rekey(key, func() error {
		path, data, err := machineKeyFile(s.paths, key, handle)
		if err != nil {
			return err
		}
		// The pair is checked and made before a file is touched; a failed
		// write puts the certificate in use back.
		before := s.cert.Load()
		if err = s.setCertFor(key, got.Chain); err != nil {
			return err
		}
		err = writeFilesTransaction([]fileChange{
			{path: path, data: data, mode: 0o600},
			{path: s.paths.Cert, data: got.ChainPEM, mode: 0o600},
			{path: s.paths.Refused, remove: true},
			{path: s.paths.Revoked, remove: true},
		}, os.Rename)
		if err != nil && !errors.Is(err, ErrEnrolmentCommitted) {
			s.cert.Store(before)
			return fmt.Errorf("writing the machine key's handle and its certificate: %w", err)
		}
		s.key = key
		s.hardware.Store(true)
		s.revoked.Store(false)
		return nil
	})
	if err != nil {
		return fmt.Errorf("the machine key stays a file at this renewal: %w", err)
	}
	if err = shredFile(s.paths.Key); err != nil {
		s.log.Printf("removing %s after the key moved: %v; the next start removes it", s.paths.Key, err)
	}
	s.transport.CloseIdleConnections()
	s.log.Printf("the machine key is now in the %s; %s is removed", hardwareVault.name(), s.paths.Key)
	return nil
}

// RunRenewal renews at each half-life and retries failed renewal or recovery
// with bounded backoff until ctx ends. A past-due certificate is tried at once.
func (s *Server) RunRenewal(ctx context.Context) {
	// Legacy clients enroll independent proof while their traffic certificate
	// still authenticates. Migration failure never suppresses ordinary renewal.
	if _, err := s.ensureRecoveryKey(ctx); err != nil {
		s.log.Printf("device recovery enrollment: %v", err)
	}
	for {
		wait := s.RenewAt().Sub(s.Now())
		if s.revoked.Load() {
			wait = 0
		}
		if st := s.recovery.Load(); st != nil && !st.NextRetry.IsZero() {
			wait = st.NextRetry.Sub(s.Now())
		}
		if wait < 0 {
			wait = 0
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if _, err := s.MaybeRenew(ctx); err != nil {
			// MaybeRenew publishes the failure and schedules the next retry.
			continue
		}
	}
}

// CheckLoopback refuses a listen address that is not loopback: the local
// endpoint forwards with the machine's certificate and authenticates no
// caller of its own.
func CheckLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("listen address %q is not a loopback address; the client endpoint must listen on loopback only", addr)
}
