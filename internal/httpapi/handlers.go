package httpapi

import (
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/tkingovr/keyphoenix/internal/alert"
	"github.com/tkingovr/keyphoenix/internal/auth"
	"github.com/tkingovr/keyphoenix/internal/connection"
	"github.com/tkingovr/keyphoenix/internal/inventory"
)

func (s *Server) health(r *request) (any, error) {
	if err := s.DB.Ping(r.Context()); err != nil {
		return nil, &apiError{503, "database_unavailable", "The database does not answer."}
	}
	return map[string]string{"status": "ok"}, nil
}

func (s *Server) getSetup(r *request) (any, error) {
	needed, err := s.Auth.NeedsSetup(r.Context())
	return map[string]bool{"needed": needed, "enabled": needed && s.Auth.SetupEnabled()}, err
}

func (s *Server) postSetup(r *request) (any, error) {
	if !s.signIns.allow("setup " + limitKey(r.ip)) {
		return nil, errTooMany
	}
	in, err := decode[struct {
		SetupToken  string `json:"setup_token"`
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password"`
	}](r)
	if err != nil {
		return nil, err
	}
	return nil, s.Auth.Setup(r.Context(), in.SetupToken, in.Username, in.DisplayName, in.Password)
}

func (s *Server) cookieName() string {
	if s.SecureCookies {
		return "__Host-" + sessionCookie // the browser enforces HTTPS and this exact host
	}
	return sessionCookie
}

func (s *Server) setCookie(r *request, value string, maxAge int) {
	http.SetCookie(r.w, &http.Cookie{Name: s.cookieName(), Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: s.SecureCookies, SameSite: http.SameSiteStrictMode})
}

func (s *Server) signIn(r *request) (any, error) {
	in, err := decode[struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}](r)
	if err != nil {
		return nil, err
	}
	// Counted per address, not per username, so that a stranger cannot lock
	// someone out by guessing wrong on purpose.
	if !s.signIns.allow("address " + limitKey(r.ip)) {
		return nil, errTooMany
	}
	value, err := s.Auth.SignIn(r.Context(), in.Username, in.Password, r.ip)
	if err != nil {
		return nil, err
	}
	s.setCookie(r, value, int(auth.SessionLifetime/time.Second))
	return nil, nil
}

func (s *Server) session(r *request) (any, error) {
	return map[string]any{"user": r.principal.User, "permissions": r.principal.Permissions()}, nil
}

func (s *Server) signOut(r *request) (any, error) {
	if err := s.Auth.SignOut(r.Context(), r.principal); err != nil {
		return nil, err
	}
	s.setCookie(r, "", -1)
	return nil, nil
}

func (s *Server) changePassword(r *request) (any, error) {
	if !s.signIns.allow("password " + r.principal.User.ID) {
		return nil, errTooMany
	}
	in, err := decode[struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}](r)
	if err != nil {
		return nil, err
	}
	return nil, s.Auth.ChangePassword(r.Context(), r.principal, in.Current, in.New)
}

func (s *Server) listTokens(r *request) (any, error) {
	tokens, err := s.Auth.Tokens(r.Context(), r.principal)
	return map[string]any{"tokens": tokens}, err
}

func (s *Server) createToken(r *request) (any, error) {
	in, err := decode[struct {
		Name        string   `json:"name"`
		Days        int      `json:"days"`
		Permissions []string `json:"permissions"`
	}](r)
	if err != nil {
		return nil, err
	}
	t, value, err := s.Auth.CreateToken(r.Context(), r.principal, in.Name, in.Days, in.Permissions)
	return map[string]any{"token": t, "value": value}, err
}

func (s *Server) deleteToken(r *request) (any, error) {
	return nil, s.Auth.DeleteToken(r.Context(), r.principal, r.PathValue("id"))
}

func (s *Server) listUsers(r *request) (any, error) {
	users, err := s.Auth.Users(r.Context(), r.principal)
	return map[string]any{"users": users}, err
}

func (s *Server) createUser(r *request) (any, error) {
	in, err := decode[struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Role        string `json:"role"`
		Password    string `json:"password"`
	}](r)
	if err != nil {
		return nil, err
	}
	return s.Auth.CreateUser(r.Context(), r.principal, in.Username, in.DisplayName, in.Role, in.Password)
}

func (s *Server) updateUser(r *request) (any, error) {
	in, err := decode[auth.UserChange](r)
	if err != nil {
		return nil, err
	}
	return s.Auth.UpdateUser(r.Context(), r.principal, r.PathValue("id"), in)
}

func (s *Server) listConnectors(*request) (any, error) {
	return map[string]any{"connectors": s.Registry.Describe()}, nil
}

func (s *Server) listConnections(r *request) (any, error) {
	list, err := s.Connections.List(r.Context(), r.principal)
	return map[string]any{"connections": list}, err
}

func (s *Server) createConnection(r *request) (any, error) {
	in, err := decode[struct {
		Connector string            `json:"connector"`
		Name      string            `json:"name"`
		Config    map[string]string `json:"config"`
	}](r)
	if err != nil {
		return nil, err
	}
	id, err := s.Connections.Create(r.Context(), r.principal, in.Connector, in.Name, in.Config)
	if err != nil {
		return nil, err
	}
	return s.Connections.Get(r.Context(), r.principal, id)
}

func (s *Server) getConnection(r *request) (any, error) {
	return s.Connections.Get(r.Context(), r.principal, r.PathValue("id"))
}

func (s *Server) updateConnection(r *request) (any, error) {
	in, err := decode[struct {
		Name   string            `json:"name"`
		Config map[string]string `json:"config"`
	}](r)
	if err != nil {
		return nil, err
	}
	if err := s.Connections.Update(r.Context(), r.principal, r.PathValue("id"), in.Name, in.Config); err != nil {
		return nil, err
	}
	return s.getConnection(r)
}

func (s *Server) deleteConnection(r *request) (any, error) {
	return nil, s.Connections.Delete(r.Context(), r.principal, r.PathValue("id"))
}

func (s *Server) checkConnection(r *request) (any, error) {
	return s.Connections.Check(r.Context(), r.principal, r.PathValue("id"))
}

func (s *Server) requestScan(r *request) (any, error) {
	return s.Scans.Request(r.Context(), r.principal.Tenant, r.principal.Actor(), r.PathValue("id"))
}

func (s *Server) listScans(r *request) (any, error) {
	limit, err := queryInt(r, "limit", 20, 1, 100)
	if err != nil {
		return nil, err
	}
	scans, err := s.Scans.List(r.Context(), r.principal.Tenant, r.PathValue("id"), int(limit))
	return map[string]any{"scans": scans}, err
}

func (s *Server) listCredentials(r *request) (any, error) {
	filter, err := inventory.ParseFilter(r.URL.RawQuery, "limit", "offset")
	if err != nil {
		return nil, err
	}
	limit, err := queryInt(r, "limit", 50, 1, 200)
	if err != nil {
		return nil, err
	}
	offset, err := queryInt(r, "offset", 0, 0, 1<<31)
	if err != nil {
		return nil, err
	}
	return s.Inventory.List(r.Context(), r.principal.Tenant, filter, int(limit), int(offset))
}

func (s *Server) getCredential(r *request) (any, error) {
	return s.Inventory.Get(r.Context(), r.principal.Tenant, r.PathValue("id"))
}

func (s *Server) exportCredentials(r *request) (any, error) {
	if !s.exports.allow(r.principal.User.ID) {
		return nil, errTooMany
	}
	filter, err := inventory.ParseFilter(r.URL.RawQuery, "format")
	if err != nil {
		return nil, err
	}
	format := r.URL.Query().Get("format")
	file, err := s.Inventory.Export(r.Context(), r.principal.Tenant, r.principal.Actor(), filter, format)
	if err != nil {
		return nil, err
	}
	contentType := "application/json"
	if format == "csv" {
		contentType = "text/csv; charset=utf-8"
	}
	h := r.w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Content-Disposition", `attachment; filename="keyphoenix-credentials-`+time.Now().UTC().Format(time.DateOnly)+"."+format+`"`)
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", strconv.Itoa(len(file)))
	_, err = r.w.Write(file)
	if err != nil {
		slog.Warn("an export did not reach its reader", "error", err) // too late for an error answer
	}
	return written{}, nil
}

func (s *Server) downloadCertificate(r *request) (any, error) {
	c, err := s.Connections.Get(r.Context(), r.principal, r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	for _, x := range c.Certificates {
		if x.ID == r.PathValue("certificate") {
			if conn, ok := s.Registry.Get(c.Connector); ok && conn.Describe().PublicKeyOnly {
				key, err := x.JWK()
				if err != nil {
					return nil, err
				}
				r.w.Header().Set("Content-Type", "application/jwk+json")
				r.w.Header().Set("Content-Disposition", `attachment; filename="keyphoenix-`+x.Thumbprint[:8]+`.json"`)
				_, err = r.w.Write(key)
				return written{}, err
			}
			r.w.Header().Set("Content-Type", "application/x-pem-file")
			r.w.Header().Set("Content-Disposition", `attachment; filename="keyphoenix-`+x.Thumbprint[:8]+`.cer"`)
			_, err := r.w.Write(x.PEM())
			return written{}, err
		}
	}
	return nil, connection.ErrNotFound
}

func (s *Server) addCertificate(r *request) (any, error) {
	if err := s.Connections.AddCertificate(r.Context(), r.principal, r.PathValue("id")); err != nil {
		return nil, err
	}
	return s.getConnection(r)
}

func (s *Server) activateCertificate(r *request) (any, error) {
	if err := s.Connections.ActivateCertificate(r.Context(), r.principal, r.PathValue("id")); err != nil {
		return nil, err
	}
	return s.getConnection(r)
}

func page(r *request) (limit, offset int, err error) {
	l, err := queryInt(r, "limit", 50, 1, 200)
	if err != nil {
		return 0, 0, err
	}
	o, err := queryInt(r, "offset", 0, 0, 1<<31-1)
	return int(l), int(o), err
}

func (s *Server) listAlerts(r *request) (any, error) {
	limit, offset, err := page(r)
	if err != nil {
		return nil, err
	}
	state := r.URL.Query().Get("state")
	if state != "" && state != "open" && state != "resolved" {
		return nil, auth.Invalid("state must be open or resolved.")
	}
	list, total, err := s.Alerts.List(r.Context(), r.principal.Tenant, state == "resolved", limit, offset)
	return map[string]any{"alerts": list, "total": total}, err
}

func (s *Server) acknowledgeAlert(r *request) (any, error) {
	return nil, s.Alerts.Acknowledge(r.Context(), r.principal, r.PathValue("id"))
}

func (s *Server) alertSettings(r *request) (any, error) {
	return s.Alerts.Overview(r.Context(), r.principal.Tenant)
}

func (s *Server) saveAlertSettings(r *request) (any, error) {
	in, err := decode[alert.Settings](r)
	if err != nil {
		return nil, err
	}
	if err := s.Alerts.SaveSettings(r.Context(), r.principal, in); err != nil {
		return nil, err
	}
	return s.alertSettings(r)
}

func (s *Server) listMessages(r *request) (any, error) {
	limit, offset, err := page(r)
	if err != nil {
		return nil, err
	}
	list, err := s.Alerts.Messages(r.Context(), r.principal.Tenant, limit, offset)
	return map[string]any{"messages": list}, err
}

func (s *Server) listChannels(r *request) (any, error) {
	list, err := s.Alerts.Channels(r.Context(), r.principal.Tenant)
	return map[string]any{"channels": list}, err
}

func (s *Server) createChannel(r *request) (any, error) {
	in, err := decode[struct {
		Kind     string `json:"kind"`
		Name     string `json:"name"`
		Address  string `json:"address"`
		Receives string `json:"receives"`
	}](r)
	if err != nil {
		return nil, err
	}
	c, secret, err := s.Alerts.CreateChannel(r.Context(), r.principal, in.Kind, in.Name, in.Address, in.Receives)
	out := map[string]any{"channel": c}
	if secret != "" {
		out["signing_secret"] = secret
	}
	return out, err
}

func (s *Server) updateChannel(r *request) (any, error) {
	in, err := decode[struct {
		Name     string `json:"name"`
		Receives string `json:"receives"`
		Enabled  bool   `json:"enabled"`
	}](r)
	if err != nil {
		return nil, err
	}
	return s.Alerts.UpdateChannel(r.Context(), r.principal, r.PathValue("id"), in.Name, in.Receives, in.Enabled)
}

func (s *Server) deleteChannel(r *request) (any, error) {
	return nil, s.Alerts.DeleteChannel(r.Context(), r.principal, r.PathValue("id"))
}

func (s *Server) testChannel(r *request) (any, error) {
	return s.Alerts.TestChannel(r.Context(), r.principal, r.PathValue("id"))
}

func (s *Server) listEvents(r *request) (any, error) {
	before, err := queryInt(r, "before", 0, 1, 1<<62)
	if err != nil {
		return nil, err
	}
	limit, err := queryInt(r, "limit", 100, 1, 500)
	if err != nil {
		return nil, err
	}
	events, err := s.Log.List(r.Context(), r.principal.Tenant, before, int(limit))
	return map[string]any{"events": events}, err
}

func (s *Server) verifyAudit(r *request) (any, error) {
	checkpoints, err := s.Checkpoints()
	if err != nil {
		return nil, err
	}
	return s.Log.Verify(r.Context(), r.principal.Tenant, checkpoints)
}

func (s *Server) auditKey(*request) (any, error) {
	id, key := s.Log.PublicKey()
	return map[string]string{"algorithm": "Ed25519", "key_id": id, "public_key": key}, nil
}

func (s *Server) checkpoint(r *request) (any, error) {
	return s.Log.Checkpoint(r.Context(), r.principal.Tenant)
}
