package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/servera-build/servera/internal/protocol"
)

// A protected domain lets through only someone who signed in to Servera and can see its project,
// through a one-time grant that becomes the host's own cookie (ADR 0058).
func TestProtectedDomain(t *testing.T) {
	t.Parallel()
	store := newTestStore(t)
	ctx := t.Context()
	owner, workspace, err := store.CreateOwner(ctx, "owner@example.com", "Owner", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	p, env, err := store.CreateProject(ctx, workspace.ID, "Shop", "")
	if err != nil {
		t.Fatal(err)
	}
	sv, err := store.CreateService(ctx, NewService{ProjectID: p.ID, Name: "web", Kind: "app"})
	if err != nil {
		t.Fatal(err)
	}
	dom, err := store.CreateDomain(ctx, sv.ID, env.ID, "preview.example.com", "custom", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.CreateDomain(ctx, sv.ID, env.ID, "open.example.com", "custom", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetDomainProtected(ctx, dom.ID, true); err != nil {
		t.Fatal(err)
	}
	// A rate limit (ADR 0063) is stored with the domain and read back; nil removes it.
	if err := store.SetDomainRateLimit(ctx, dom.ID, &protocol.RateLimit{Requests: 100, WindowSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	if got, err := store.DomainByHost(ctx, dom.Hostname); err != nil || got.RateLimit == nil || *got.RateLimit != (protocol.RateLimit{Requests: 100, WindowSeconds: 60}) || !got.Protected {
		t.Fatalf("rate limit: %+v %v", got.RateLimit, err)
	}
	if err := store.SetDomainRateLimit(ctx, dom.ID, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := store.DomainByHost(ctx, dom.Hostname); got.RateLimit != nil {
		t.Fatalf("rate limit not removed: %+v", got.RateLimit)
	}
	outsider := uuid.New()
	if _, err := store.db.Exec(ctx, `INSERT INTO users (id,email,name,password_hash) VALUES ($1,'outsider@example.com','Outsider','x')`, outsider); err != nil {
		t.Fatal(err)
	}
	session := func(user uuid.UUID) string {
		tok, hash := newToken("s_")
		if err := store.CreateSession(ctx, hash, user, time.Now().Add(time.Hour), "test", "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
		return tok
	}
	srv := &Server{store: store}
	srv.cfg.PanelDomain = "panel.example.com"
	mux := srv.routes()

	// The edge asks about a request to host and uri, with the visitor's cookie.
	check := func(host, uri, method, cookie string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/edge/check", nil)
		req.Header.Set("X-Servera-Host", host)
		req.Header.Set("X-Servera-Uri", uri)
		req.Header.Set("X-Servera-Proto", "https")
		req.Header.Set("X-Servera-Method", method)
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: edgeCookie, Value: cookie})
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	signin := func(query, sess string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/edge/signin?"+query, nil)
		if sess != "" {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	if rec := check("open.example.com", "/", "GET", ""); rec.Code != http.StatusNoContent {
		t.Errorf("an open domain: %d", rec.Code)
	}
	if rec := check("nowhere.example.com", "/", "GET", ""); rec.Code != http.StatusNotFound {
		t.Errorf("an unknown host: %d", rec.Code)
	}
	rec := check("preview.example.com", "/cart?x=1", "GET", "")
	loc := rec.Header().Get("Location")
	if rec.Code != http.StatusFound || !strings.HasPrefix(loc, "https://panel.example.com/api/edge/signin?") {
		t.Fatalf("no cookie: %d %s", rec.Code, loc)
	}
	if rec := check("preview.example.com", "/api/cart", "POST", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("a POST without a cookie: %d", rec.Code)
	}
	query := strings.TrimPrefix(loc, "https://panel.example.com/api/edge/signin?")

	// Not signed in to the dashboard: to the login page, and back here after.
	if rec := signin(query, ""); rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "/login?redirect=%2Fapi%2Fedge%2Fsignin") {
		t.Errorf("signin without a session: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec := signin(query, session(outsider)); rec.Code != http.StatusForbidden {
		t.Errorf("someone outside the project: %d", rec.Code)
	}
	rec = signin(query, session(owner.ID))
	back, err := url.Parse(rec.Header().Get("Location"))
	if rec.Code != http.StatusFound || err != nil || back.Host != "preview.example.com" || back.Path != edgeAuthPath {
		t.Fatalf("signin: %d %s", rec.Code, rec.Header().Get("Location"))
	}

	// The grant becomes the host's cookie, once.
	rec = check("preview.example.com", back.RequestURI(), "GET", "")
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/cart?x=1" {
		t.Fatalf("grant: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	var access string
	for _, c := range rec.Result().Cookies() {
		if c.Name == edgeCookie && c.HttpOnly && c.Secure {
			access = c.Value
		}
	}
	if access == "" {
		t.Fatal("no access cookie")
	}
	if rec := check("preview.example.com", back.RequestURI(), "GET", ""); rec.Code != http.StatusForbidden {
		t.Errorf("a grant used twice: %d", rec.Code)
	}
	if rec := check("preview.example.com", "/cart", "POST", access); rec.Code != http.StatusNoContent {
		t.Errorf("with the cookie: %d", rec.Code)
	}
	// The cookie is the host's alone.
	other, err := store.CreateDomain(ctx, sv.ID, env.ID, "other.example.com", "custom", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.SetDomainProtected(ctx, other.ID, true)
	if rec := check("other.example.com", "/", "GET", access); rec.Code != http.StatusFound {
		t.Errorf("a cookie of another host: %d", rec.Code)
	}
	// A path that leaves the host is not followed.
	if got := safePath("//evil.example.com/x"); got != "/" {
		t.Errorf("safePath kept %s", got)
	}
}

// A name under a wildcard is served by the wildcard, unless it has a domain of its own (ADR 0061).
func TestDomainByHostWildcard(t *testing.T) {
	t.Parallel()
	store := newTestStore(t)
	ctx := t.Context()
	_, workspace, err := store.CreateOwner(ctx, "owner@example.com", "Owner", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	p, env, err := store.CreateProject(ctx, workspace.ID, "Shop", "")
	if err != nil {
		t.Fatal(err)
	}
	sv, err := store.CreateService(ctx, NewService{ProjectID: p.ID, Name: "web", Kind: "app"})
	if err != nil {
		t.Fatal(err)
	}
	wild, err := store.CreateDomain(ctx, sv.ID, env.ID, "*.tenants.example.com", "custom", nil)
	if err != nil {
		t.Fatal(err)
	}
	own, err := store.CreateDomain(ctx, sv.ID, env.ID, "admin.tenants.example.com", "custom", nil)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]uuid.UUID{
		"acme.tenants.example.com":  wild.ID,
		"admin.tenants.example.com": own.ID,
	} {
		if d, err := store.DomainByHost(ctx, host); err != nil || d.ID != want {
			t.Errorf("%s: %v %v", host, d.Hostname, err)
		}
	}
	// Not hostnames: a grant for one would carry its token elsewhere ("evil%2ecom/" reads as evil.com).
	for _, host := range []string{"tenants.example.com", "a.b.tenants.example.com", "com",
		"evil%2ecom/.tenants.example.com", "evil。com/.tenants.example.com", "a b.tenants.example.com", "{x}.tenants.example.com"} {
		if _, err := store.DomainByHost(ctx, host); err == nil {
			t.Errorf("%s was served by a domain", host)
		}
	}
}

// A host with a domain of its own that has no route is served by the wildcard above it: the edge then asks
// for the wildcard's service, and is answered for that one.
func TestProtectedWildcardUnderAnotherDomain(t *testing.T) {
	f := newAskFixture(t)
	ctx := t.Context()
	wild, err := f.store.CreateDomain(ctx, f.web.ID, f.env.ID, "*.corp.example.com", "custom", nil)
	if err != nil {
		t.Fatal(err)
	}
	protect := func(d Domain, on bool) {
		t.Helper()
		if err := f.store.SetDomainProtected(ctx, d.ID, on); err != nil {
			t.Fatal(err)
		}
	}
	protect(wild, true)
	// A project of somebody who cannot see the wildcard's.
	other := f.person(t, "other@example.com", "")
	ws, err := f.store.CreateWorkspace(ctx, other, "Other")
	if err != nil {
		t.Fatal(err)
	}
	p, env, err := f.store.CreateProject(ctx, ws.ID, "Theirs", "")
	if err != nil {
		t.Fatal(err)
	}
	sv, err := f.store.CreateService(ctx, NewService{ProjectID: p.ID, Name: "theirs", Kind: "app"})
	if err != nil {
		t.Fatal(err)
	}
	host := "admin.corp.example.com"
	own, err := f.store.CreateDomain(ctx, sv.ID, env.ID, host, "custom", nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := f.s.routes()
	get := func(path string, set func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
		set(req)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	session := func(user uuid.UUID) (string, []byte) {
		tok, hash := newToken("s_")
		if err := f.store.CreateSession(ctx, hash, user, time.Now().Add(time.Hour), "test", "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
		return tok, hash
	}
	wildcards := "/api/edge/check/" + f.web.ID.String() + "/" + f.env.ID.String()
	theirs := "/api/edge/check/" + sv.ID.String() + "/" + env.ID.String()
	check := func(path string, user uuid.UUID) int {
		t.Helper()
		return get(path, func(r *http.Request) {
			r.Header.Set("X-Servera-Host", host)
			r.Header.Set("X-Servera-Uri", "/")
			if user != uuid.Nil {
				_, hash := session(user)
				r.AddCookie(&http.Cookie{Name: edgeCookie, Value: f.s.sealEdgeToken(edgeToken{Kind: "access", Host: host, User: user, Session: hash, Expiry: time.Now().Add(edgeAccessTTL).Unix()})})
			}
		}).Code
	}
	old := "/api/edge/check" // an edge that still has the routes of an earlier release
	for _, on := range []bool{false, true} {
		protect(own, on)
		for _, c := range []struct {
			who       string
			user      uuid.UUID
			path      string
			want      int
			wantNoOwn int // while the name's own domain is not protected
		}{
			{"nobody, through the wildcard", uuid.Nil, wildcards, http.StatusFound, http.StatusFound},
			{"the other's, through the wildcard", other, wildcards, http.StatusFound, http.StatusFound},
			{"the owner, through the wildcard", f.owner.ID, wildcards, http.StatusNoContent, http.StatusNoContent},
			{"nobody, to the name's own", uuid.Nil, theirs, http.StatusFound, http.StatusNoContent},
			{"the other's, to the name's own", other, theirs, http.StatusNoContent, http.StatusNoContent},
			{"nobody, an older edge", uuid.Nil, old, http.StatusNotFound, http.StatusFound},
			{"the other's, an older edge", other, old, http.StatusNotFound, http.StatusFound},
			{"a service without this host", f.owner.ID, "/api/edge/check/" + f.files.ID.String() + "/" + f.env.ID.String(), http.StatusNotFound, http.StatusNotFound},
			{"no service at all", f.owner.ID, "/api/edge/check/x/y", http.StatusNotFound, http.StatusNotFound},
		} {
			want := c.want
			if !on {
				want = c.wantNoOwn
			}
			if got := check(c.path, c.user); got != want {
				t.Errorf("own domain protected %v: %s: %d, want %d", on, c.who, got, want)
			}
		}
	}

	// Signing in is for the service that was asked for.
	rec := get(wildcards, func(r *http.Request) {
		r.Header.Set("X-Servera-Host", host)
		r.Header.Set("X-Servera-Uri", "/")
	})
	at, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	for who, want := range map[uuid.UUID]int{f.owner.ID: http.StatusFound, other: http.StatusForbidden} {
		tok, _ := session(who)
		if rec := get(at.RequestURI(), func(r *http.Request) { r.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok}) }); rec.Code != want {
			t.Errorf("signing in: %d, want %d", rec.Code, want)
		}
	}
	// While the name's own service runs, its route gets what is sent to the host: a link that names the
	// wildcard would hand that service a grant for the wildcard's.
	var theirsRuns uuid.UUID
	f.one(t, &theirsRuns, `INSERT INTO deployments (id, service_id, environment_id, status, config, trigger) VALUES (gen_random_uuid(), $1, $2, 'active', '{}', 'test') RETURNING id`, sv.ID, env.ID)
	for _, on := range []bool{false, true} {
		protect(own, on)
		tok, _ := session(f.owner.ID)
		if rec := get(at.RequestURI(), func(r *http.Request) { r.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok}) }); rec.Code != http.StatusNotFound {
			t.Errorf("signing in for the wildcard while the name's own runs: %d", rec.Code)
		}
	}
	f.exec(t, `UPDATE deployments SET config='{"deploy":{"cronSchedule":"0 3 * * *"}}' WHERE id=$1`, theirsRuns) // a job has no route
	tokOwner, _ := session(f.owner.ID)
	if rec := get(at.RequestURI(), func(r *http.Request) { r.AddCookie(&http.Cookie{Name: sessionCookie, Value: tokOwner}) }); rec.Code != http.StatusFound {
		t.Errorf("signing in while the name's own is a job: %d", rec.Code)
	}
	f.exec(t, `DELETE FROM deployments WHERE id=$1`, theirsRuns)
	// A grant goes on to no service, one whose domain is open neither.
	protect(own, false)
	for uri, want := range map[string]int{"/": http.StatusNoContent, edgeAuthPath + "?token=x": http.StatusNotFound} {
		if rec := get(theirs, func(r *http.Request) { r.Header.Set("X-Servera-Host", host); r.Header.Set("X-Servera-Uri", uri) }); rec.Code != want {
			t.Errorf("%s at an open domain: %d, want %d", uri, rec.Code, want)
		}
	}
	protect(own, true)
	// A link that names another domain than the host's gives no grant for it.
	q := url.Values{"host": {"evil.example.org"}, "path": {"/"}, "domain": {wild.ID.String()}}.Encode()
	tok, _ := session(f.owner.ID)
	if rec := get("/api/edge/signin?"+q, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok}) }); rec.Code != http.StatusNotFound {
		t.Errorf("a host the domain does not serve: %d", rec.Code)
	}
}
