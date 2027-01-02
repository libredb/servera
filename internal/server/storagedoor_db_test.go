package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/servera-build/servera/internal/offsite"
	"github.com/servera-build/servera/internal/protocol"
)

// memoryStorage keeps a file once all of it has come, as the real ones do.
type memoryStorage struct {
	mu     sync.Mutex
	files  map[string][]byte
	opened atomic.Int32
}

func (m *memoryStorage) Put(ctx context.Context, key string, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[key] = b
	return ctx.Err()
}

func (m *memoryStorage) Get(_ context.Context, key string) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.files[key]
	if !ok {
		return nil, errors.New("no such file: " + key)
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func (m *memoryStorage) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.files, key)
	return nil
}

func (m *memoryStorage) List(_ context.Context, prefix string) ([]string, error) {
	return slices.DeleteFunc(m.keys(), func(k string) bool { return !strings.HasPrefix(k, strings.TrimSuffix(prefix, "/")+"/") }), nil
}

func (m *memoryStorage) keys() (out []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.files {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func (m *memoryStorage) Close() error { m.opened.Add(-1); return nil }

// A server that is not the home makes and reads copies elsewhere without the storage's password and
// without the recovery key, and only those of the request it has (ADR 0142).
func TestStorageDoor(t *testing.T) {
	st := newTestStore(t)
	ctx := t.Context()
	s := newDomainsServer(t, st, "panel.example.com", "apps.example.com")
	s.cfg.BootstrapNodeName = "home"
	nodes := map[string]Node{}
	for _, name := range []string{"home", "worker", "another", "older"} {
		n, err := st.CreateNode(ctx, name, hashToken(name), true)
		if err != nil {
			t.Fatal(err)
		}
		nodes[name] = n
	}
	s.hub.mu.Lock()
	for name, n := range nodes {
		ac := &agentConn{nodeID: n.ID}
		if name != "older" {
			ac.features = []string{protocol.FeatureStorageDoor}
		}
		s.hub.agents[n.ID] = ac
	}
	s.hub.mu.Unlock()
	t.Cleanup(func() {
		s.hub.mu.Lock()
		defer s.hub.mu.Unlock()
		clear(s.hub.agents)
	})
	storage := &memoryStorage{files: map[string][]byte{}}
	s.doors.behind = func(context.Context, offsite.Target) (offsite.Store, error) {
		storage.opened.Add(1)
		return storage, nil
	}
	identity, recipient, err := s.backupIdentity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	target := offsite.Target{Type: "s3", Recipient: recipient, Prefix: "servera", S3: &offsite.S3Config{Endpoint: "s3.example.com", Bucket: "b", AccessKey: "the-access-key", SecretKey: "the-secret-key"}}

	// The home's door, and a proxy before it that loses every fifth answer on the way back.
	var asked atomic.Int32
	lossy := atomic.Bool{}
	mux := s.routes()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if lossy.Load() && asked.Add(1)%5 == 3 {
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, r)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	defer srv.Close()
	as := func(node string) {
		offsite.SetHome(offsite.Home{URL: func() string { return srv.URL }, Client: srv.Client(), Bearer: func() string { return node }})
	}
	as("worker")
	worker := nodes["worker"].ID
	grant := func(files storageFiles) (*offsite.Target, offsite.Store, func()) {
		t.Helper()
		to, done, err := s.storageFor(ctx, worker, target, files)
		if err != nil {
			t.Fatal(err)
		}
		// As it travels to the server.
		raw, _ := json.Marshal(to)
		for _, secret := range []string{"the-access-key", "the-secret-key", identity} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Fatalf("a server is sent %s", raw)
			}
		}
		if to.Place() != target.Place() {
			t.Errorf("the place is %q, want %q", to.Place(), target.Place())
		}
		store, err := offsite.Open(ctx, *to)
		if err != nil {
			t.Fatal(err)
		}
		return to, store, done
	}

	// The home keeps the storage itself; a server from before the door gets nothing.
	if to, _, err := s.storageFor(ctx, nodes["home"].ID, target, storageFiles{}); err != nil || to.S3 == nil {
		t.Errorf("the home: %+v %v", to, err)
	}
	if to, _, err := s.storageFor(ctx, nodes["older"].ID, target, storageFiles{}); !errors.Is(err, errOldStorage) || to != nil {
		t.Errorf("an older server: %+v %v", to, err)
	}

	s.hub.mu.Lock()
	gone := s.hub.agents[nodes["another"].ID]
	delete(s.hub.agents, nodes["another"].ID)
	s.hub.mu.Unlock()
	if _, _, err := s.storageFor(ctx, nodes["another"].ID, target, storageFiles{}); !errors.Is(err, ErrNodeOffline) {
		t.Errorf("a server that is away: %v", err)
	}
	s.hub.mu.Lock()
	s.hub.agents[nodes["another"].ID] = gone
	s.hub.mu.Unlock()
	s.cfg.BootstrapNodeName = "" // nobody said which server the home's is
	if to, done, err := s.storageFor(ctx, nodes["home"].ID, target, storageFiles{}); err != nil || to.S3 != nil {
		t.Errorf("an unknown home: %+v %v", to, err)
	} else {
		done()
	}
	s.cfg.BootstrapNodeName = "home"

	backup := make([]byte, 2*offsite.DoorPart+12345)
	_, _ = rand.Read(backup)
	const key = "backups/env/svc/one.dump.age"
	lossy.Store(true)
	to, store, done := grant(storageFiles{write: []string{key}})
	if _, err := offsite.Upload(ctx, store, to.Recipient, key, bytes.NewReader(backup)); err != nil {
		t.Fatal(err)
	}
	lossy.Store(false)
	var got bytes.Buffer
	if _, err := offsite.Download(ctx, storage, identity, key, &got); err != nil || !bytes.Equal(got.Bytes(), backup) {
		t.Fatalf("the storage has something else: %d bytes, %v", got.Len(), err)
	}
	// Writing one file is not reading it, nor anything about another.
	no := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "not about that file") && !strings.Contains(err.Error(), "is over") {
			t.Errorf("%s: %v", what, err)
		}
	}
	_, err = store.Get(ctx, key)
	no("read what may be written", err)
	no("delete it", store.Delete(ctx, key))
	_, err = store.List(ctx, "backups/env/svc")
	no("list its folder", err)
	no("write another", store.Put(ctx, "backups/env/svc/two.dump.age", strings.NewReader("x")))
	done()
	no("write after the request", store.Put(ctx, key, strings.NewReader("x")))

	// Reading gives the file to the one request: what goes over the wire opens with its key alone.
	to, store, done = grant(storageFiles{read: []string{key}})
	got.Reset()
	if _, err := offsite.Download(ctx, store, "", key, &got); err != nil || !bytes.Equal(got.Bytes(), backup) {
		t.Fatalf("read: %d bytes, %v", got.Len(), err)
	}
	if _, err := offsite.Download(ctx, store, "", "control-plane/x.dump.age", io.Discard); err == nil {
		t.Error("Servera's own backup was read")
	}
	no("write what may be read", store.Put(ctx, key, strings.NewReader("x")))
	as("another")
	other, err := offsite.Open(ctx, *to)
	if err != nil {
		t.Fatal(err)
	}
	_, err = other.Get(ctx, key)
	no("another server with the grant", err)
	as("worker")
	call := func(method, query, mark string) int {
		req, _ := http.NewRequestWithContext(ctx, method, srv.URL+offsite.DoorPath+"?"+query, nil)
		req.Header.Set("Authorization", "Bearer worker")
		req.Header.Set(offsite.DoorGrant, mark)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	q := url.Values{"key": {key}}.Encode()
	if c := call(http.MethodGet, q, offsite.GrantMark(to.Door.Grant, http.MethodGet, q, nil)); c != http.StatusOK {
		t.Errorf("a signed call: %d", c)
	}
	for what, mark := range map[string]string{"the grant's name alone": offsite.GrantID(to.Door.Grant), "the mark of another call": offsite.GrantMark(to.Door.Grant, http.MethodGet, "key=other", nil), "nothing": ""} {
		if c := call(http.MethodGet, q, mark); c != http.StatusForbidden {
			t.Errorf("%s: %d", what, c)
		}
	}
	done()

	// A database's log: its own folder, and not what lies beside or below it.
	for _, k := range []string{"wal/env/svc/A.age", "wal/env/svc/2/A.age", "wal/env/svc2/A.age"} {
		storage.files[k] = []byte("x")
	}
	_, store, done = grant(storageFiles{write: []string{"wal/env/svc/"}, tidy: []string{"wal/env/svc/"}})
	if keys, err := store.List(ctx, "wal/env/svc"); err != nil || !slices.Equal(keys, []string{"wal/env/svc/A.age"}) {
		t.Errorf("listed %v, %v", keys, err)
	}
	if err := store.Put(ctx, "wal/env/svc/B.age", strings.NewReader("y")); err != nil {
		t.Error(err)
	}
	if err := store.Delete(ctx, "wal/env/svc/A.age"); err != nil {
		t.Error(err)
	}
	for _, k := range []string{"wal/env/svc/2/A.age", "wal/env/svc2/A.age", "wal/env/svc/../svc2/A.age", "wal/env/svc/", "wal/env/svc//A.age", key} {
		no("delete "+k, store.Delete(ctx, k))
		no("write "+k, store.Put(ctx, k, strings.NewReader("z")))
	}
	_, err = store.List(ctx, "wal/env")
	no("list above", err)

	// A file that breaks off is never there, and neither is one whose request ends before it does.
	if err := store.Put(ctx, "wal/env/svc/C.age", io.MultiReader(bytes.NewReader(make([]byte, offsite.DoorPart+1)), brokenReader{})); err == nil {
		t.Error("a file that broke off was taken")
	}
	half := make(chan error, 1)
	in, out := io.Pipe()
	go func() { half <- store.Put(ctx, "wal/env/svc/D.age", in) }()
	_, _ = out.Write(make([]byte, offsite.DoorPart))
	done()
	_ = out.Close()
	if err := <-half; err == nil {
		t.Error("a file whose request was over was taken")
	}
	if want := []string{key, "wal/env/svc/2/A.age", "wal/env/svc/B.age", "wal/env/svc2/A.age"}; !slices.Equal(storage.keys(), want) {
		t.Errorf("the storage has %v, want %v", storage.keys(), want)
	}
	for end := time.Now().Add(5 * time.Second); storage.opened.Load() != 0 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	if n := storage.opened.Load(); n != 0 || len(s.doors.grants) != 0 {
		t.Errorf("%d storages still open, %d grants still stand", n, len(s.doors.grants))
	}
}

// A storage that takes the connection and says nothing holds up nobody: neither the end of the request, nor
// the home's other copies after it. The first part asked twice meanwhile begins one file.
func TestStorageDoorBeforeSilence(t *testing.T) {
	storage := &memoryStorage{files: map[string][]byte{}}
	opens := make(chan struct{})
	g := &storageGrant{uploads: map[string]*doorUpload{}, behind: func(context.Context, offsite.Target) (offsite.Store, error) {
		<-opens
		storage.opened.Add(1)
		return storage, nil
	}}
	g.ctx, g.end = context.WithCancel(t.Context())
	first, err := g.upload("k", "one", 0)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := g.upload("k", "one", 0); err != nil || again != first || g.sending != 1 {
		t.Errorf("the same part again began another file: %v, %d on their way", err, g.sending)
	}
	listed := make(chan error, 1)
	go func() { _, err := g.open(); listed <- err }()
	ended := make(chan struct{})
	go func() { g.close(); close(ended) }()
	for _, c := range []struct {
		what string
		said func() error
	}{
		{"the end", func() error { <-ended; return errRequestOver }},
		{"who waits", func() error { return <-listed }},
		{"the file", func() error { return <-first.said }},
		{"another one", func() error { _, err := g.upload("k", "two", 0); return err }},
	} {
		got, what := make(chan error, 1), c.what
		go func() { got <- c.said() }()
		select {
		case err := <-got:
			if !errors.Is(err, errRequestOver) {
				t.Errorf("%s: %v", what, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s waits for a silent storage", what)
		}
	}
	close(opens) // it speaks after all: nobody needs it any more
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		g.mu.Lock()
		over := g.opening == nil
		g.mu.Unlock()
		if over && storage.opened.Load() == 0 {
			break
		}
	}
	if n := storage.opened.Load(); n != 0 || len(storage.files) != 0 {
		t.Errorf("%d connections stay open, %v stored", n, storage.keys())
	}
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, errors.New("the disk broke") }
