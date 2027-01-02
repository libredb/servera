package offsite

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/servera-build/servera/internal/ids"
)

// DoorPath is where the home keeps its door to the storage, and DoorGrant the header with the grant.
const (
	DoorPath  = "/api/agent/storage"
	DoorGrant = "X-Servera-Grant"
)

// DoorPart is how much of a file goes through the door in one request: well under what a proxy in front
// of the home takes (Cloudflare: 100 MB).
const DoorPart = 8 << 20

// DoorConfig is a target of type "door" (ADR 0142): the server reaches the storage through the home,
// which alone holds the storage's password and the recovery key. A grant opens the files of one request,
// until that request is over.
type DoorConfig struct {
	// Grant signs every call and is never sent: the way home may be plain HTTP (GrantMark).
	Grant string `json:"grant"`
	// Identity opens what comes through the door: the home encrypts it anew to this key, made for the
	// one request.
	Identity string `json:"identity"`
	// In names the storage behind the door, as its own target's Place does.
	In string `json:"in"`
}

// GrantID names a grant without giving it away.
func GrantID(grant string) string {
	h := sha256.Sum256([]byte("id " + grant))
	return hex.EncodeToString(h[:16])
}

// GrantMark is what DoorGrant carries: which grant it is, and that the caller holds it, for this call alone.
func GrantMark(grant, method, query string, body []byte) string {
	sum := sha256.Sum256(body)
	m := hmac.New(sha256.New, []byte(grant))
	fmt.Fprintf(m, "%s\n%s\n%x", method, query, sum)
	return GrantID(grant) + "." + hex.EncodeToString(m.Sum(nil))
}

// Home is how a server calls the home.
type Home struct {
	URL    func() string // http(s)://host
	Client *http.Client
	Bearer func() string
}

var atHome atomic.Pointer[Home]

// SetHome is called once, by the agent, before it takes requests.
func SetHome(h Home) { atHome.Store(&h) }

type doorStore struct {
	home     Home
	grant    string
	identity string
}

func openDoor(c DoorConfig) (*doorStore, error) {
	h := atHome.Load()
	if h == nil {
		return nil, errors.New("this server does not know where its home is")
	}
	return &doorStore{home: *h, grant: c.Grant, identity: c.Identity}, nil
}

// errDoor is an answer of the home that asking again does not change.
type errDoor struct{ error }

func (s *doorStore) do(ctx context.Context, method string, q url.Values, body []byte) (*http.Response, error) {
	var in io.Reader
	query := q.Encode()
	if body != nil {
		in = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.home.URL()+DoorPath+"?"+query, in)
	if err != nil {
		return nil, errDoor{err}
	}
	req.Header.Set("Authorization", "Bearer "+s.home.Bearer())
	req.Header.Set(DoorGrant, GrantMark(s.grant, method, query, body))
	resp, err := s.home.Client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 == 2 {
		return resp, nil
	}
	defer resp.Body.Close()
	said, _ := io.ReadAll(io.LimitReader(resp.Body, 2000))
	err = errors.New(strings.TrimSpace(string(said)))
	if resp.Header.Get(DoorGrant) == "" { // not the home's own answer: a proxy's page says nothing here
		return nil, fmt.Errorf("the home answered %s", resp.Status)
	}
	return nil, errDoor{err}
}

// call asks up to five times: a home that restarts its edge is back within seconds.
func (s *doorStore) call(ctx context.Context, method string, q url.Values, body []byte) (*http.Response, error) {
	for wait := time.Second; ; wait *= 2 {
		resp, err := s.do(ctx, method, q, body)
		if err == nil || errors.As(err, new(errDoor)) || wait > 8*time.Second {
			return resp, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

// Put sends a file in parts. The home keeps it only once the last is there.
func (s *doorStore) Put(ctx context.Context, key string, r io.Reader) error {
	q := url.Values{"key": {key}, "upload": {ids.New().String()}}
	buf := make([]byte, DoorPart)
	for part := 0; ; part++ {
		n, err := 0, error(nil)
		for n < len(buf) && err == nil {
			var m int
			m, err = r.Read(buf[n:])
			n += m
		}
		// The end is io.EOF itself: an error that wraps one is a file that broke off.
		last := err == io.EOF //nolint:errorlint // see above
		if err == nil || last {
			q.Set("part", strconv.Itoa(part))
			if last {
				q.Set("last", "1")
			}
			var resp *http.Response
			if resp, err = s.call(ctx, http.MethodPut, q, buf[:n]); err == nil {
				resp.Body.Close()
				if last {
					return nil
				}
				continue
			}
		}
		// What came so far is no file: the home drops it now, or when the grant ends.
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if resp, derr := s.do(dctx, http.MethodDelete, url.Values{"upload": q["upload"]}, nil); derr == nil {
			resp.Body.Close()
		}
		return err
	}
}

// Get is a file as the home encrypted it anew, to the door's own key.
func (s *doorStore) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	resp, err := s.call(ctx, http.MethodGet, url.Values{"key": {key}}, nil)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

func (s *doorStore) Delete(ctx context.Context, key string) error {
	resp, err := s.call(ctx, http.MethodDelete, url.Values{"key": {key}}, nil)
	if err == nil {
		resp.Body.Close()
	}
	return err
}

// List returns the files directly under prefix.
func (s *doorStore) List(ctx context.Context, prefix string) ([]string, error) {
	resp, err := s.call(ctx, http.MethodGet, url.Values{"prefix": {prefix}}, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var keys []string
	if err := json.NewDecoder(resp.Body).Decode(&keys); err != nil {
		return nil, fmt.Errorf("list %s: %w", prefix, err)
	}
	return keys, nil
}

func (s *doorStore) Close() error { return nil }
