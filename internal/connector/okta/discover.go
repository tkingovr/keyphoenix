package okta

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/selfcert"
)

// The calls a scan makes, as shown to people.
const (
	callApps    = "GET /api/v1/apps"
	callKeys    = "GET /api/v1/apps/{id}/credentials/keys"
	callSecrets = "GET /api/v1/apps/{id}/credentials/secrets"
	callJWKS    = "GET /api/v1/apps/{id}/credentials/jwks"
	callGroups  = "GET /api/v1/apps/{id}/groups"
)

const (
	// maxFailures ends a scan that keeps failing.
	maxFailures = 100
	// maxShared is how many applications with the same certificate are named one
	// by one. Older orgs can sign for every application with one certificate.
	maxShared = 20
)

// okID is an identifier Okta made. Some are placed in request addresses, so
// anything else becomes empty.
type okID string

var idForm = regexp.MustCompile(`^[A-Za-z0-9_-]{8,100}$`)

func (i *okID) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	*i = ""
	if idForm.MatchString(s) {
		*i = okID(s)
	}
	return nil
}

// moment is a time, or zero if Okta sent something else. One odd date must not
// make a page of applications unreadable.
type moment struct{ time.Time }

func (m *moment) UnmarshalJSON(b []byte) error {
	if m.Time.UnmarshalJSON(b) != nil {
		m.Time = time.Time{}
	}
	return nil
}

// The structures below decode nothing else, so whatever more Okta sends is
// dropped while the answer is read.

type app struct {
	ID          okID   `json:"id"`
	Label       string `json:"label"`
	Status      string `json:"status"`
	SignOnMode  string `json:"signOnMode"`
	Created     moment `json:"created"`
	Credentials struct {
		Signing struct {
			KeyID okID `json:"kid"`
		} `json:"signing"`
		// client_secret can stand beside these, and has no place here.
		OAuth struct {
			ClientID   okID   `json:"client_id"`
			AuthMethod string `json:"token_endpoint_auth_method"`
		} `json:"oauthClient"`
	} `json:"credentials"`
	Settings struct {
		OAuth struct {
			Type string `json:"application_type"`
			JWKS string `json:"jwks_uri"`
		} `json:"oauthClient"`
	} `json:"settings"`
}

// signs reports whether an application's certificates sign people in elsewhere.
func (a app) signs() bool {
	return a.SignOnMode == "SAML_2_0" || a.SignOnMode == "SAML_1_1" || a.SignOnMode == "WS_FEDERATION"
}

type signingKey struct {
	KeyID     okID     `json:"kid"`
	Created   moment   `json:"created"`
	ExpiresAt moment   `json:"expiresAt"`
	Chain     []string `json:"x5c"` // public certificates
}

// clientSecret has no place for client_secret, which can hold the last four
// characters or the whole value, or for secret_hash.
type clientSecret struct {
	ID      okID   `json:"id"`
	Status  string `json:"status"`
	Created moment `json:"created"`
}

type publicKey struct {
	ID      okID   `json:"id"`
	KeyID   string `json:"kid"`
	Status  string `json:"status"`
	Created moment `json:"created"`
}

// keySet accepts both forms in which Okta documents its list of keys.
type keySet []publicKey

func (k *keySet) UnmarshalJSON(b []byte) error {
	var plain []publicKey
	if json.Unmarshal(b, &plain) == nil {
		*k = plain
		return nil
	}
	var wrapped struct {
		JWKS *struct {
			Keys []publicKey `json:"keys"`
		} `json:"jwks"`
	}
	if err := json.Unmarshal(b, &wrapped); err != nil {
		return err
	}
	if wrapped.JWKS == nil {
		return errAnswer // not "no keys"
	}
	*k = wrapped.JWKS.Keys
	return nil
}

type group struct {
	ID       okID `json:"id"`
	Embedded struct {
		Group struct {
			Profile struct {
				Name string `json:"name"`
			} `json:"profile"`
		} `json:"group"`
	} `json:"_embedded"`
}

type discovery struct {
	s         *session
	secrets   bool
	sawGroups bool // Okta showed those of at least one application
	noGroups  bool // Okta refused from the start, so they stay unknown
	emit      func(connector.Application) error
	gaps      []connector.Gap
	failures  int
}

// Discover implements connector.Discoverer. It makes one request at a time:
// Okta limits how many an org may make, and other integrations share that limit.
func (c *Connector) Discover(ctx context.Context, t connector.Target, emit func(connector.Application) error) ([]connector.Gap, error) {
	client := c.client(t.Config["domain"])
	defer client.CloseIdleConnections()
	s, err := c.signIn(ctx, client, t, readApps)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &connector.Failure{Reason: explainSignIn(err)}
	}
	s.patient = true
	d := &discovery{s: s, secrets: t.Config["client_credentials"] == "true", emit: emit}
	err = d.run(ctx)
	return d.gaps, err
}

func (d *discovery) run(ctx context.Context) error {
	// Okta leaves out deactivated applications unless asked.
	listed, listErr := list[app](ctx, d.s, d.api("/apps?limit=200&includeNonDeleted=true"))
	if listErr != nil {
		if stopped(listErr) {
			return listErr
		}
		if len(listed) == 0 {
			_, reason := explain(listErr)
			return &connector.Failure{Reason: "Keyphoenix could not list any application. " + reason}
		}
		if err := d.failed(ctx, callApps, "", listErr); err != nil {
			return err
		}
	}
	var apps []app
	seen := map[okID]bool{}
	sharing := map[okID][]app{} // by the certificate that signs now
	for _, a := range listed {
		if a.ID == "" {
			d.gap(callApps, "", unusableID)
			continue
		}
		if seen[a.ID] || a.Status == "DELETED" { // a list that changes while it is read can repeat a record
			continue
		}
		seen[a.ID] = true
		apps = append(apps, a)
		if a.signs() && a.Credentials.Signing.KeyID != "" {
			sharing[a.Credentials.Signing.KeyID] = append(sharing[a.Credentials.Signing.KeyID], a)
		}
	}
	for _, a := range apps {
		out, err := d.application(ctx, a, sharing[a.Credentials.Signing.KeyID])
		if errors.Is(err, errGone) {
			continue
		}
		if err != nil {
			return err
		}
		if err := d.emit(out); err != nil {
			return err
		}
	}
	return nil
}

func (d *discovery) api(path string) string { return "https://" + d.s.host + "/api/v1" + path }

const unusableID = "Okta sent a record without a usable identifier, so Keyphoenix left it out."

// errGone means that an application was deleted after it was listed. That is no
// gap: it is what the scan would have found a moment later.
var errGone = errors.New("the application was deleted during the scan")

func (d *discovery) gap(call string, id okID, reason string) {
	if id != "" {
		reason = "Application " + string(id) + ": " + reason
	}
	d.gaps = append(d.gaps, connector.Gap{Call: call, Reason: reason})
}

// failed records something that could not be read. It returns an error if the
// scan should end, or if the application is gone.
func (d *discovery) failed(ctx context.Context, call string, id okID, err error) error {
	if stopped(err) {
		return err
	}
	if id != "" && status(err) == http.StatusNotFound {
		// Only a second "not found", for the application itself, counts as deleted.
		_, again := d.s.get(ctx, d.api("/apps/"+string(id)), &anyItem{})
		if status(again) == http.StatusNotFound {
			return errGone
		}
	}
	_, reason := explain(err)
	d.gap(call, id, reason)
	if d.failures++; d.failures >= maxFailures {
		return &connector.Failure{Reason: fmt.Sprintf("Keyphoenix stopped after %d requests to Okta failed. The last one: %s", d.failures, reason)}
	}
	return nil
}

func status(err error) int {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.Status
	}
	return 0
}

// application reads everything about one application. sharing lists those that
// sign with the same certificate, itself included.
func (d *discovery) application(ctx context.Context, a app, sharing []app) (connector.Application, error) {
	out := connector.Application{Kind: "app_registration", ExternalID: string(a.ID), AppID: string(a.Credentials.OAuth.ClientID),
		DisplayName: a.Label, SourceCall: callApps, Attributes: map[string]string{}}
	set := func(key, value string) {
		if value != "" {
			out.Attributes[key] = value
		}
	}
	set("status", strings.ToLower(a.Status))
	set("sign_on_mode", a.SignOnMode)
	set("application_type", a.Settings.OAuth.Type)
	set("client_authentication", a.Credentials.OAuth.AuthMethod)
	if !a.Created.IsZero() {
		set("created_at", a.Created.UTC().Format(time.RFC3339))
	}
	if a.Settings.OAuth.JWKS != "" {
		set("public_keys", "Published by the application, so Okta does not list them")
	}

	if a.signs() {
		keys, err := list[signingKey](ctx, d.s, d.api("/apps/"+string(a.ID)+"/credentials/keys"))
		if err != nil {
			if err := d.failed(ctx, callKeys, a.ID, err); err != nil {
				return out, err
			}
		}
		d.certificates(&out, a, keys, err == nil)
		out.Dependencies = shared(a, sharing)
	}
	// A public client, such as an app on a phone, can hold neither.
	if d.secrets && a.SignOnMode == "OPENID_CONNECT" && a.Credentials.OAuth.AuthMethod != "none" {
		secrets, err := list[clientSecret](ctx, d.s, d.api("/apps/"+string(a.ID)+"/credentials/secrets"))
		if err != nil {
			if err := d.failed(ctx, callSecrets, a.ID, err); err != nil {
				return out, err
			}
		}
		for _, s := range secrets {
			d.add(&out, a.ID, connector.Credential{Kind: connector.ClientSecret, ExternalID: string(s.ID), DisplayName: named("Client secret", s.Status),
				ValidFrom: s.Created.Time, SourceCall: callSecrets})
		}
		var keys keySet
		if _, err := d.s.get(ctx, d.api("/apps/"+string(a.ID)+"/credentials/jwks"), &keys); err != nil {
			if err := d.failed(ctx, callJWKS, a.ID, err); err != nil {
				return out, err
			}
		}
		for _, k := range keys {
			if k.ID == "" && k.KeyID != "" {
				sum := sha256.Sum256([]byte(k.KeyID)) // whoever added the key chose its name
				k.ID = okID("kid-" + hex.EncodeToString(sum[:16]))
			}
			d.add(&out, a.ID, connector.Credential{Kind: connector.Certificate, ExternalID: string(k.ID), DisplayName: named(cmp.Or(k.KeyID, "Public key"), k.Status),
				ValidFrom: k.Created.Time, SourceCall: callJWKS})
		}
	}
	if err := d.groups(ctx, &out, a.ID); err != nil {
		return out, err
	}
	return out, nil
}

func named(name, status string) string {
	if status == "INACTIVE" {
		return name + " (turned off)"
	}
	return name
}

// add keeps each credential once. A list can repeat one, and that must not stop
// the scan.
func (d *discovery) add(out *connector.Application, id okID, c connector.Credential) {
	if c.ExternalID == "" {
		d.gap(c.SourceCall, id, unusableID)
	} else if !slices.ContainsFunc(out.Credentials, func(o connector.Credential) bool { return o.Kind == c.Kind && o.ExternalID == c.ExternalID }) {
		out.Credentials = append(out.Credentials, c)
	}
}

func (d *discovery) certificates(out *connector.Application, a app, keys []signingKey, complete bool) {
	current := a.Credentials.Signing.KeyID
	// If Okta names none, or one that it does not list, that stays unknown.
	known := current != "" && slices.ContainsFunc(keys, func(k signingKey) bool { return k.KeyID == current })
	// Such an application always has a certificate. Okta can answer a lack of
	// permission with an empty list, which must not pass for a removal.
	if complete && (len(keys) == 0 || current != "" && !known) {
		d.gap(callKeys, a.ID, "Okta did not list the certificate that this application signs with.")
	}
	for _, k := range keys {
		c := connector.Credential{Kind: connector.SAMLCertificate, ExternalID: string(k.KeyID), ValidFrom: k.Created.Time, ExpiresAt: k.ExpiresAt.Time, SourceCall: callKeys}
		// The certificate itself is better evidence than what is said about it:
		// it is what the other side checks.
		if cert := parse(k.Chain); cert != nil {
			c.Thumbprint, c.ValidFrom, c.ExpiresAt = selfcert.Thumbprint(cert), cert.NotBefore, cert.NotAfter
		}
		if c.ExpiresAt.IsZero() {
			d.gap(callKeys, a.ID, "Okta sent a certificate without a readable expiry date.")
		}
		if known {
			signs := k.KeyID == current
			c.Signing = &signs
		}
		d.add(out, a.ID, c)
	}
}

func parse(chain []string) *x509.Certificate {
	if len(chain) == 0 {
		return nil
	}
	der, err := base64.StdEncoding.DecodeString(chain[0])
	if err != nil {
		return nil
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	return cert
}

// shared links applications that sign with one certificate. Replacing it for one
// does not replace it for the others, and when it expires all of them stop.
func shared(a app, sharing []app) (out []connector.Dependency) {
	const evidence = "It signs with the same certificate (" + callApps + "), so both stop working when that expires."
	others := slices.DeleteFunc(slices.Clone(sharing), func(o app) bool { return o.ID == a.ID })
	if len(others) > maxShared {
		return []connector.Dependency{{Kind: "other", Name: fmt.Sprintf("%d other applications with the same certificate", len(others)), TargetID: "shared-certificate",
			Evidence: "They sign with the same certificate (" + callApps + "), so all stop working when that expires."}}
	}
	for _, o := range others {
		out = append(out, connector.Dependency{Kind: "application", Name: nameOr(o.Label, o.ID), TargetID: string(o.ID), Evidence: evidence})
	}
	return out
}

func (d *discovery) groups(ctx context.Context, out *connector.Application, id okID) error {
	if d.noGroups {
		return nil
	}
	groups, err := list[group](ctx, d.s, d.api("/apps/"+string(id)+"/groups?limit=200&expand=group"))
	if status(err) == http.StatusForbidden && !d.sawGroups {
		d.noGroups = true // an optional detail without permission, which is no gap
		return nil
	}
	d.sawGroups = d.sawGroups || err == nil
	if err != nil {
		if err := d.failed(ctx, callGroups, id, err); err != nil {
			return err
		}
	}
	seen := map[okID]bool{}
	for _, g := range groups {
		if g.ID == "" {
			d.gap(callGroups, id, unusableID)
		} else if !seen[g.ID] {
			seen[g.ID] = true
			out.Dependencies = append(out.Dependencies, connector.Dependency{Kind: "other", Name: nameOr(g.Embedded.Group.Profile.Name, g.ID), TargetID: string(g.ID),
				Evidence: "This group is assigned to the application (" + callGroups + "). Its members use it to sign in."})
		}
	}
	return nil
}

func nameOr(name string, id okID) string {
	if strings.TrimSpace(name) == "" {
		return string(id)
	}
	return name
}
