package server

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/servera-build/servera/internal/offsite"
	"github.com/servera-build/servera/internal/protocol"
)

// The door to the storage for the copies elsewhere (ADR 0142). Only the home, and the agent beside it,
// hold the storage's password and the recovery key. Any other server that makes or reads such copies gets
// a grant with its request: for the files of that request, in the directions it needs, until it is over.

// storageFiles are the files a request is about: whole keys, or a folder with its slash at the end,
// which means the files directly in it.
type storageFiles struct {
	write []string
	read  []string
	// tidy may be listed and deleted from: a database's own log, outside its recovery window.
	tidy []string
}

func among(patterns []string, key string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool {
		if strings.HasSuffix(p, "/") {
			return isDirectChild(key, p)
		}
		return p == key
	})
}

// plainKey: a key that names a file and nothing above or beside it.
func plainKey(key string) bool {
	return key != "" && len(key) <= 1024 && path.Clean("/"+key) == "/"+key && !strings.ContainsAny(key, "\\\x00")
}

type storageGrant struct {
	behind    func(context.Context, offsite.Target) (offsite.Store, error)
	node      uuid.UUID
	secret    string
	recipient string // of what it reads
	target    offsite.Target
	files     storageFiles
	ctx       context.Context
	end       context.CancelFunc

	mu      sync.Mutex
	over    bool
	opening *storageOpening
	store   offsite.Store
	uploads map[string]*doorUpload // the finished ones too, for a part that is asked about again
	sending int
	using   sync.WaitGroup // those who read or write the store
}

// storageOpening is the storage being opened, which may take as long as it likes: nobody holds g.mu for it.
type storageOpening struct {
	done chan struct{}
	err  error
}

// doorUpload is a file on its way, which the storage has once its last part came.
type doorUpload struct {
	mu   sync.Mutex // a part at a time
	key  string
	next int
	done bool
	end  context.CancelFunc
	to   *io.PipeWriter
	said chan error // of the storage, once
	err  error
}

// doorUploads is how many files one request sends at a time at most.
const doorUploads = 8

type storageDoor struct {
	mu     sync.Mutex
	grants map[string]*storageGrant // by offsite.GrantID
	// behind opens the storage; nil: offsite.Open.
	behind func(context.Context, offsite.Target) (offsite.Store, error)
}

// errOldStorage is why a server from before the door copies nothing elsewhere.
var errOldStorage = errors.New("this server runs an older Servera: update it under Settings → Updates, then its copies go on")

// holdsStorage: the agent beside the home, which may have the storage's password and the recovery key. Where
// the home does not know which one that is, none may.
func (s *Server) holdsStorage(ctx context.Context, node uuid.UUID) bool {
	return s.cfg.BootstrapNodeName != "" && s.isControlPlaneNode(ctx, node)
}

// storageFor is the storage as a server gets it with a request about files. Call done when the request
// is over.
func (s *Server) storageFor(ctx context.Context, node uuid.UUID, t offsite.Target, files storageFiles) (_ *offsite.Target, done func(), _ error) {
	if s.holdsStorage(ctx, node) {
		return &t, func() {}, nil
	}
	if !s.hub.Online(node) {
		return nil, func() {}, ErrNodeOffline
	}
	if !s.hub.hasFeature(node, protocol.FeatureStorageDoor) {
		return nil, func() {}, errOldStorage
	}
	identity, recipient, err := offsite.NewKeyPair()
	if err != nil {
		return nil, func() {}, err
	}
	secret, _ := newToken("g_")
	id := offsite.GrantID(secret)
	g := &storageGrant{behind: s.doors.behind, node: node, secret: secret, recipient: recipient, target: t, files: files, uploads: map[string]*doorUpload{}}
	if g.behind == nil {
		g.behind = offsite.Open
	}
	g.ctx, g.end = context.WithCancel(context.WithoutCancel(ctx))
	s.doors.mu.Lock()
	if s.doors.grants == nil {
		s.doors.grants = map[string]*storageGrant{}
	}
	s.doors.grants[id] = g
	s.doors.mu.Unlock()
	return &offsite.Target{Type: "door", Door: &offsite.DoorConfig{Grant: secret, Identity: identity, In: t.Place()}, Recipient: t.Recipient}, func() {
		s.doors.mu.Lock()
		delete(s.doors.grants, id)
		s.doors.mu.Unlock()
		g.close()
	}, nil
}

// copyTo is where a server sends the copy of a file it makes, with the key of that one file.
func (s *Server) copyTo(ctx context.Context, node uuid.UUID, key string) *copyPlace {
	t, err := s.backupTarget(ctx)
	if err != nil || t == nil {
		return &copyPlace{done: func() {}}
	}
	to, done, err := s.storageFor(ctx, node, *t, storageFiles{write: []string{key}})
	p := &copyPlace{to: to, in: t.Place(), done: done}
	if err != nil {
		p.why = err.Error()
	}
	if p.key = key; to != nil {
		p.sent = key
	}
	return p
}

// copyPlace is where a copy goes. Without in, no storage is set; with why, the server cannot send it there.
type copyPlace struct {
	to        *offsite.Target
	in        string // offsite.Target.Place
	key, sent string // sent: what the request names, nothing without to
	why       string
	done      func()
}

// failed is why the copy is not there, from what the server said of it.
func (p *copyPlace) failed(said string) string {
	if p.why != "" {
		return p.why
	}
	return said
}

// copyOf is the copy of b elsewhere for a server to read, nil when there is none. why is not nil when
// there is one and this server cannot read it. Call done when the request is over.
func (s *Server) copyOf(ctx context.Context, node uuid.UUID, b Backup) (ref *protocol.OffsiteRef, done func(), why error) {
	ref = s.offsiteRef(ctx, b)
	if ref == nil || s.holdsStorage(ctx, node) {
		return ref, func() {}, nil
	}
	t, done, err := s.storageFor(ctx, node, ref.Target, storageFiles{read: []string{ref.Key}})
	if err != nil {
		return nil, done, err
	}
	return &protocol.OffsiteRef{Target: *t, Key: ref.Key}, done, nil
}

// logStorage is the storage for a PostgreSQL server's log: its own folder, which it also keeps to the
// recovery window. Without a target, nil.
func (s *Server) logStorage(ctx context.Context, node uuid.UUID, t *offsite.Target, prefix string) (*offsite.Target, func(), error) {
	if t == nil {
		return nil, func() {}, nil
	}
	folder := []string{prefix + "/"}
	return s.storageFor(ctx, node, *t, storageFiles{write: folder, tidy: folder})
}

// withoutCopy is err, or why when the server asked for a copy that it was not given.
func withoutCopy(err, why error) error {
	if err != nil && why != nil && strings.Contains(err.Error(), "no copy of it is kept elsewhere") {
		return why
	}
	return err
}

// deleteCopy deletes one file from the storage. The home does it itself: no server needs to.
func deleteCopy(ctx context.Context, t offsite.Target, key string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	st, err := offsite.Open(ctx, t)
	if err != nil {
		return err
	}
	defer st.Close()
	return st.Delete(ctx, key)
}

func (g *storageGrant) close() {
	g.mu.Lock()
	g.over = true
	g.mu.Unlock()
	g.end()
	// Nobody waits for a storage that does not answer: closing it ends what still uses it.
	go func() {
		idle := make(chan struct{})
		go func() { g.using.Wait(); close(idle) }()
		select {
		case <-idle:
		case <-time.After(15 * time.Second):
		}
		g.mu.Lock()
		st := g.store
		g.mu.Unlock()
		if st != nil {
			_ = st.Close()
		}
	}()
}

// open gives the storage to one who calls g.using.Done after it.
func (g *storageGrant) open() (offsite.Store, error) {
	g.mu.Lock()
	if g.store == nil && !g.over {
		o := g.opening
		if o == nil {
			o = &storageOpening{done: make(chan struct{})}
			g.opening = o
			go g.opened(o)
		}
		g.mu.Unlock()
		select {
		case <-o.done:
			if o.err != nil {
				return nil, o.err
			}
		case <-g.ctx.Done():
		}
		g.mu.Lock()
	}
	defer g.mu.Unlock()
	if g.over || g.store == nil {
		return nil, errRequestOver
	}
	g.using.Add(1)
	return g.store, nil
}

var errRequestOver = errors.New("this request is over")

func (g *storageGrant) opened(o *storageOpening) {
	defer close(o.done)
	st, err := g.behind(g.ctx, g.target)
	g.mu.Lock()
	g.opening, o.err = nil, err // one that failed may be tried again
	over := g.over
	if err == nil && !over {
		g.store = st
	}
	g.mu.Unlock()
	if err == nil && over {
		_ = st.Close()
	}
}

// useStorage answers a server with a grant: the files of its request, and nothing else.
func (s *Server) useStorage(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	node, err := s.store.NodeByDownload(r.Context(), tok)
	if err != nil || tok == "" {
		http.Error(w, "invalid node token", http.StatusUnauthorized)
		return
	}
	// The answer is Servera's own, and not that of a proxy in front of it.
	w.Header().Set(offsite.DoorGrant, "1")
	w.Header().Set("Cache-Control", "no-store")
	id, _, _ := strings.Cut(r.Header.Get(offsite.DoorGrant), ".")
	s.doors.mu.Lock()
	g := s.doors.grants[id]
	s.doors.mu.Unlock()
	if g == nil || g.node != node.ID {
		http.Error(w, "this request is over", http.StatusForbidden)
		return
	}
	// Whole before any of it goes on: a part whose connection broke comes again.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, offsite.DoorPart))
	if err != nil {
		w.Header().Del(offsite.DoorGrant) // worth asking again
		http.Error(w, "the part did not arrive", http.StatusBadRequest)
		return
	}
	if !hmac.Equal([]byte(r.Header.Get(offsite.DoorGrant)), []byte(offsite.GrantMark(g.secret, r.Method, r.URL.RawQuery, body))) {
		http.Error(w, "this request is over", http.StatusForbidden)
		return
	}
	q := r.URL.Query()
	key, prefix, upload := q.Get("key"), q.Get("prefix"), q.Get("upload")
	allowed := false
	switch {
	case r.Method == http.MethodPut:
		allowed = plainKey(key) && among(g.files.write, key)
	case r.Method == http.MethodDelete && upload != "":
		g.drop(upload)
		w.WriteHeader(http.StatusNoContent)
		return
	case r.Method == http.MethodDelete:
		allowed = plainKey(key) && among(g.files.tidy, key)
	case prefix != "":
		folder := strings.TrimSuffix(prefix, "/") + "/"
		allowed = plainKey(strings.TrimSuffix(prefix, "/")) && (slices.Contains(g.files.read, folder) || slices.Contains(g.files.tidy, folder))
	default:
		allowed = plainKey(key) && among(g.files.read, key)
	}
	if !allowed {
		http.Error(w, "this request is not about that file", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodPut {
		g.take(w, r, body, key, upload)
		return
	}
	st, err := g.open()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer g.using.Done()
	// Over with the connection, or with the request the grant is for.
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer context.AfterFunc(g.ctx, cancel)()
	switch {
	case r.Method == http.MethodDelete:
		if err := st.Delete(ctx, key); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case prefix != "":
		keys, err := st.List(ctx, prefix)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		keys = slices.DeleteFunc(keys, func(k string) bool { return !isDirectChild(k, prefix) })
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(append([]string{}, keys...))
	default:
		s.sendCopy(ctx, w, g, st, key)
	}
}

// sendCopy sends a copy encrypted anew, for the one server and the one request.
func (s *Server) sendCopy(ctx context.Context, w http.ResponseWriter, g *storageGrant, st offsite.Store, key string) {
	identity, _, err := s.backupIdentity(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := &firstWrite{w: w}
	if err := offsite.Reseal(ctx, st, identity, key, g.recipient, out); err != nil {
		if !out.began {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		s.log.Warn("storage: a copy broke off on its way to a server", "key", key, "err", err)
		panic(http.ErrAbortHandler) // the other side sees a file cut short, not a whole one
	}
}

// firstWrite knows whether the answer has begun: until then an error still has a status.
type firstWrite struct {
	w     http.ResponseWriter
	began bool
}

func (f *firstWrite) Write(p []byte) (int, error) {
	if !f.began {
		f.began = true
		f.w.Header().Set("Content-Type", "application/octet-stream")
	}
	return f.w.Write(p)
}

// take receives a part of a file. One that was taken already is answered again, as its answer may have
// been lost on the way.
func (g *storageGrant) take(w http.ResponseWriter, r *http.Request, body []byte, key, id string) {
	part, err := strconv.Atoi(r.URL.Query().Get("part"))
	if err != nil || part < 0 || id == "" || len(id) > 64 {
		http.Error(w, "which part?", http.StatusBadRequest)
		return
	}
	u, err := g.upload(key, id, part)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	switch {
	case u.key != key || part != u.next && part != u.next-1 || part == u.next && u.done:
		http.Error(w, "that is not the next part", http.StatusConflict)
		return
	case part == u.next:
		u.next++
		_, err := u.to.Write(body)
		if err == nil && r.URL.Query().Get("last") == "" {
			break
		}
		u.done = true
		_ = u.to.CloseWithError(err) // nil: the file ends here
		if u.err = <-u.said; u.err == nil {
			u.err = err
		}
	}
	if u.err != nil {
		http.Error(w, u.err.Error(), http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// upload is the file on its way with this id; its first part begins it.
func (g *storageGrant) upload(key, id string, part int) (*doorUpload, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if u := g.uploads[id]; u != nil {
		return u, nil
	}
	switch {
	case g.over:
		return nil, errRequestOver
	case part != 0:
		return nil, errors.New("the beginning of this file is not here")
	case g.sending >= doorUploads:
		return nil, fmt.Errorf("more than %d files at a time", doorUploads)
	}
	in, to := io.Pipe()
	ctx, cancel := context.WithCancel(g.ctx)
	u := &doorUpload{key: key, to: to, said: make(chan error, 1), end: cancel}
	g.uploads[id] = u
	g.sending++
	stop := context.AfterFunc(ctx, func() { _ = to.CloseWithError(errors.New("the file was not sent to its end")) })
	go func() {
		defer cancel()
		st, err := g.open()
		if err == nil {
			err = st.Put(ctx, key, in)
			g.using.Done()
		}
		stop()
		_ = in.CloseWithError(errors.Join(err, io.ErrClosedPipe)) // whoever still writes hears why
		u.said <- err
		g.mu.Lock()
		g.sending--
		g.mu.Unlock()
	}()
	return u, nil
}

// drop ends a file that will not come whole.
func (g *storageGrant) drop(id string) {
	g.mu.Lock()
	u := g.uploads[id]
	g.mu.Unlock()
	if u != nil {
		u.end()
	}
}
