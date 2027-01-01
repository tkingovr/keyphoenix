// Package httpapi serves the public API and the web pages. The web pages use
// only this API; there are no private routes.
package httpapi

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/tkingovr/keyphoenix/internal/alert"
	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/auth"
	"github.com/tkingovr/keyphoenix/internal/connection"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/inventory"
	"github.com/tkingovr/keyphoenix/internal/scan"
	"github.com/tkingovr/keyphoenix/internal/store"
)

//go:embed openapi.yaml
var openAPI []byte

// Server answers HTTP requests.
type Server struct {
	DB             *store.DB
	Auth           *auth.Service
	Connections    *connection.Service
	Scans          *scan.Service
	Alerts         *alert.Service
	Inventory      *inventory.Service
	Registry       *connector.Registry
	Log            *audit.Log
	Checkpoints    func() ([]audit.Checkpoint, error)
	Pages          fs.FS
	SecureCookies  bool
	PublicOrigin   string
	TrustedProxies []netip.Prefix

	visitors, people, signIns, exports *limiter
}

// access says who may use a route.
type access struct {
	public bool
	// person: an API token is not enough.
	person bool
	perm   auth.Permission
}

type route struct {
	method, path string
	access       access
	handle       func(*Server, *request) (any, error)
}

// Every route, with its access rule. There is no default: a route without a
// rule does not compile into this table.
var routes = []route{
	{"GET", "/health", access{public: true}, (*Server).health},
	{"GET", "/openapi.yaml", access{public: true}, nil}, // served as a file
	{"GET", "/setup", access{public: true}, (*Server).getSetup},
	{"POST", "/setup", access{public: true}, (*Server).postSetup},
	{"POST", "/session", access{public: true}, (*Server).signIn},
	{"GET", "/session", access{perm: auth.View}, (*Server).session},
	{"DELETE", "/session", access{perm: auth.View, person: true}, (*Server).signOut},
	{"PUT", "/account/password", access{perm: auth.View, person: true}, (*Server).changePassword},
	{"GET", "/account/tokens", access{perm: auth.View, person: true}, (*Server).listTokens},
	{"POST", "/account/tokens", access{perm: auth.View, person: true}, (*Server).createToken},
	{"DELETE", "/account/tokens/{id}", access{perm: auth.View, person: true}, (*Server).deleteToken},
	{"GET", "/users", access{perm: auth.ManageUsers}, (*Server).listUsers},
	{"POST", "/users", access{perm: auth.ManageUsers}, (*Server).createUser},
	{"PATCH", "/users/{id}", access{perm: auth.ManageUsers}, (*Server).updateUser},
	{"GET", "/connectors", access{perm: auth.View}, (*Server).listConnectors},
	{"GET", "/connections", access{perm: auth.View}, (*Server).listConnections},
	{"POST", "/connections", access{perm: auth.ManageConnections}, (*Server).createConnection},
	{"GET", "/connections/{id}", access{perm: auth.View}, (*Server).getConnection},
	{"PUT", "/connections/{id}", access{perm: auth.ManageConnections}, (*Server).updateConnection},
	{"DELETE", "/connections/{id}", access{perm: auth.ManageConnections}, (*Server).deleteConnection},
	{"POST", "/connections/{id}/checks", access{perm: auth.TestConnections}, (*Server).checkConnection},
	{"GET", "/connections/{id}/scans", access{perm: auth.View}, (*Server).listScans},
	{"POST", "/connections/{id}/scans", access{perm: auth.RunScans}, (*Server).requestScan},
	{"GET", "/connections/{id}/certificates/{certificate}", access{perm: auth.View}, (*Server).downloadCertificate},
	{"POST", "/connections/{id}/certificates", access{perm: auth.ManageConnections}, (*Server).addCertificate},
	{"POST", "/connections/{id}/certificates/activate", access{perm: auth.ManageConnections}, (*Server).activateCertificate},
	{"GET", "/alerts", access{perm: auth.View}, (*Server).listAlerts},
	{"POST", "/alerts/{id}/acknowledgement", access{perm: auth.AcknowledgeAlerts}, (*Server).acknowledgeAlert},
	{"GET", "/alerts/settings", access{perm: auth.View}, (*Server).alertSettings},
	{"PUT", "/alerts/settings", access{perm: auth.ManageAlerts}, (*Server).saveAlertSettings},
	{"GET", "/alerts/messages", access{perm: auth.View}, (*Server).listMessages},
	{"GET", "/alerts/channels", access{perm: auth.ManageAlerts}, (*Server).listChannels},
	{"POST", "/alerts/channels", access{perm: auth.ManageAlerts}, (*Server).createChannel},
	{"PUT", "/alerts/channels/{id}", access{perm: auth.ManageAlerts}, (*Server).updateChannel},
	{"DELETE", "/alerts/channels/{id}", access{perm: auth.ManageAlerts}, (*Server).deleteChannel},
	{"POST", "/alerts/channels/{id}/tests", access{perm: auth.ManageAlerts}, (*Server).testChannel},
	{"GET", "/credentials", access{perm: auth.View}, (*Server).listCredentials},
	{"GET", "/credentials/export", access{perm: auth.View}, (*Server).exportCredentials},
	{"GET", "/credentials/{id}", access{perm: auth.View}, (*Server).getCredential},
	{"GET", "/audit/events", access{perm: auth.ReadAudit}, (*Server).listEvents},
	{"GET", "/audit/verification", access{perm: auth.ReadAudit}, (*Server).verifyAudit},
	{"GET", "/audit/checkpoint", access{perm: auth.ReadAudit}, (*Server).checkpoint},
	{"GET", "/audit/key", access{perm: auth.ReadAudit}, (*Server).auditKey},
}

const (
	apiPrefix     = "/api/v1"
	maxBody       = 64 << 10
	sessionCookie = "keyphoenix_session"
)

// request is one API call.
type request struct {
	*http.Request
	w         http.ResponseWriter
	principal *auth.Principal // nil on public routes
	ip        string
}

// apiError is an answer other than success.
type apiError struct {
	status  int
	code    string
	message string
}

func (e *apiError) Error() string { return e.message }

var (
	errSignIn  = &apiError{401, "sign_in_required", "Sign in to continue."}
	errDenied  = &apiError{403, "not_allowed", "Your role does not allow this."}
	errPerson  = &apiError{403, "person_required", "This needs a signed-in person. An API token cannot do it."}
	errScope   = &apiError{403, "token_scope", "This API token was not given this permission. Create a token that has it."}
	errTooMany = &apiError{429, "too_many_requests", "Too many requests. Wait a minute and try again."}
	errNoRoute = &apiError{404, "not_found", "There is no such API address."}
)

// Handler returns the complete HTTP handler.
func (s *Server) Handler() (http.Handler, error) {
	s.visitors, s.people, s.signIns = newLimiter(300, 100), newLimiter(600, 200), newLimiter(10, 10)
	s.exports = newLimiter(6, 6) // an export reads the whole inventory
	mux := http.NewServeMux()
	for _, rt := range routes {
		mux.HandleFunc(rt.method+" "+apiPrefix+rt.path, func(w http.ResponseWriter, r *http.Request) { s.serve(rt, w, r) })
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) { writeError(w, errNoRoute) })
	mux.HandleFunc("/", s.page)

	// Refuses changes that another website asks a visitor's browser to make.
	csrf := http.NewCrossOriginProtection()
	if err := csrf.AddTrustedOrigin(s.PublicOrigin); err != nil {
		return nil, err
	}
	csrf.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, &apiError{403, "cross_site", "This request came from another website."})
	}))
	return s.secure(logged(csrf.Handler(mux))), nil
}

func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if s.SecureCookies {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

// logged records method, path and result. Never headers, query or body.
func logged(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{w, 200}
		defer func() {
			if v := recover(); v != nil {
				// The value may contain request data, so only its presence is logged.
				slog.Error("request crashed", "method", r.Method, "path", r.URL.Path)
				writeError(sw, &apiError{500, "internal", "Something went wrong on the server."})
			}
			if strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasSuffix(r.URL.Path, "/health") {
				slog.Info("request", "method", r.Method, "path", r.URL.Path, "status", sw.status, "ms", time.Since(start).Milliseconds())
			}
		}()
		next.ServeHTTP(sw, r)
	})
}

func (s *Server) serve(rt route, w http.ResponseWriter, r *http.Request) {
	req := &request{Request: r, w: w, ip: clientIP(r, s.TrustedProxies)}
	if !s.visitors.allow(limitKey(req.ip)) {
		writeError(w, errTooMany)
		return
	}
	if rt.handle == nil {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(openAPI)
		return
	}
	if err := s.authorize(rt, req); err != nil {
		writeError(w, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	out, err := rt.handle(s, req)
	if err != nil {
		writeError(w, err)
		return
	}
	switch out := out.(type) {
	case nil:
		w.WriteHeader(http.StatusNoContent)
	case written:
	default:
		writeJSON(w, http.StatusOK, out)
	}
}

// written means the handler has already answered.
type written struct{}

func (s *Server) authorize(rt route, r *request) error {
	if rt.access.public {
		return nil
	}
	var err error
	if h := r.Header.Get("Authorization"); h != "" {
		value, ok := strings.CutPrefix(h, "Bearer ")
		if ok {
			r.principal, err = s.Auth.Token(r.Context(), value)
		}
	} else if c, cookieErr := r.Cookie(s.cookieName()); cookieErr == nil {
		r.principal, err = s.Auth.Session(r.Context(), c.Value)
	}
	if err != nil {
		return err
	}
	if r.principal == nil {
		return errSignIn
	}
	if !s.people.allow(r.principal.User.ID) {
		return errTooMany
	}
	if rt.access.person && r.principal.TokenID != "" {
		return s.denied(rt, r, errPerson)
	}
	if !r.principal.Can(rt.access.perm) {
		if r.principal.TokenID != "" && (&auth.Principal{User: r.principal.User}).Can(rt.access.perm) {
			if auth.PersonOnly(rt.access.perm) {
				return s.denied(rt, r, errPerson)
			}
			return s.denied(rt, r, errScope)
		}
		return s.denied(rt, r, errDenied)
	}
	return nil
}

func (s *Server) denied(rt route, r *request, answer error) error {
	err := s.Log.Write(r.Context(), r.principal.Tenant, audit.Event{Category: "access", Action: "access.denied", Outcome: audit.Denied,
		Actor: r.principal.Actor(), TargetType: "route", TargetID: rt.method + " " + rt.path, Details: map[string]any{"ip": r.ip}})
	if err != nil {
		return err
	}
	return answer
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, err error) {
	var ae *apiError
	var input *auth.InputError
	switch {
	case errors.As(err, &ae):
	case errors.As(err, &input):
		ae = &apiError{422, "invalid", input.Error()}
	case errors.Is(err, auth.ErrCredentials):
		ae = &apiError{401, "wrong_credentials", err.Error()}
	case errors.Is(err, auth.ErrSetupToken):
		ae = &apiError{403, "wrong_setup_token", err.Error()}
	case errors.Is(err, auth.ErrSetupDone):
		ae = &apiError{409, "already_set_up", err.Error()}
	case errors.Is(err, connection.ErrBusy), errors.Is(err, scan.ErrActive), errors.Is(err, alert.ErrTestWaiting):
		ae = &apiError{409, "busy", err.Error()}
	case errors.Is(err, connection.ErrWorker):
		ae = &apiError{503, "worker_unavailable", err.Error()}
	case errors.Is(err, auth.ErrNotFound), errors.Is(err, connection.ErrNotFound), errors.Is(err, inventory.ErrNotFound):
		ae = &apiError{404, "not_found", "This no longer exists."}
	case errors.Is(err, context.Canceled):
		ae = &apiError{499, "cancelled", "The request was cancelled."}
	default:
		slog.Error("request failed", "error", err)
		ae = &apiError{500, "internal", "Something went wrong on the server. Its log has the details."}
	}
	if ae.status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "60")
	}
	writeJSON(w, ae.status, map[string]any{"error": map[string]string{"code": ae.code, "message": ae.message}})
}

// decode reads a JSON body and refuses unknown fields. Its errors never repeat
// the input.
func decode[T any](r *request) (v T, err error) {
	if ct, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); strings.TrimSpace(ct) != "application/json" {
		return v, &apiError{415, "not_json", "Send the request as application/json."}
	}
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return v, &apiError{413, "too_large", "The request is too large."}
		}
		return v, &apiError{400, "bad_json", "The request body is not valid for this address."}
	}
	if _, err := d.Token(); err != io.EOF {
		return v, &apiError{400, "bad_json", "The request body is not valid for this address."}
	}
	return v, nil
}

func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/")
	if info, err := fs.Stat(s.Pages, name); name != "" && err == nil && !info.IsDir() {
		if strings.HasPrefix(name, "assets/") { // file names there contain a hash
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		http.ServeFileFS(w, r, s.Pages, name)
		return
	}
	index, err := fs.ReadFile(s.Pages, "index.html")
	if err != nil {
		http.Error(w, "The web pages are not part of this build. Run: npm --prefix web run build", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(index)
}

func queryInt(r *request, name string, fallback, low, high int64) (int64, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < low || n > high {
		return 0, auth.Invalid(name + " is out of range.")
	}
	return n, nil
}
