package offsite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func listen(t *testing.T, serve func(net.Conn)) SFTPConfig {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
			go serve(c)
		}
	}()
	return SFTPConfig{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, User: "u", Password: "p", InsecureIgnoreHostKey: true}
}

// soon fails when f takes longer than a storage that is silent may hold anybody up.
func soon(t *testing.T, what string, f func() error) error {
	t.Helper()
	got := make(chan error, 1)
	go func() { got <- f() }()
	select {
	case err := <-got:
		return err
	case <-time.After(10 * time.Second):
		t.Fatalf("%s still waits", what)
		return nil
	}
}

// A storage that takes the connection and never speaks.
func TestSilentStorage(t *testing.T) {
	c := listen(t, func(net.Conn) {})
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if err := soon(t, "opening it", func() error { _, err := openSFTP(ctx, c, ""); return err }); err == nil {
		t.Error("it was opened")
	}
}

// stalling passes on what the client sends until it is told to stop.
type stalling struct {
	ssh.Channel
	stalled *atomic.Bool
}

func (s stalling) Read(p []byte) (int, error) {
	n, err := s.Channel.Read(p)
	if s.stalled.Load() {
		select {}
	}
	return n, err
}

// A storage that stops answering in the middle of its work.
func TestStorageThatStops(t *testing.T) {
	sftpGrace, sftpStill = 200*time.Millisecond, 400*time.Millisecond
	defer func() { sftpGrace, sftpStill = 10*time.Second, 15*time.Minute }()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	var stalled atomic.Bool
	c := listen(t, func(conn net.Conn) {
		cfg := &ssh.ServerConfig{NoClientAuth: true}
		cfg.AddHostKey(signer)
		_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for nc := range chans {
			ch, reqs, err := nc.Accept()
			if err != nil {
				return
			}
			go func() {
				for r := range reqs {
					_ = r.Reply(r.Type == "subsystem", nil)
				}
			}()
			srv, err := sftp.NewServer(stalling{ch, &stalled})
			if err != nil {
				return
			}
			go func() { _ = srv.Serve() }()
		}
	})
	dir := t.TempDir()
	_, recipient, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	half := io.MultiReader(bytes.NewReader(make([]byte, 300_000)), failing{fmt.Errorf("error during connect: %w", io.EOF)})
	if st, err := openSFTP(t.Context(), c, dir); err != nil {
		t.Fatal(err)
	} else if _, err := Upload(t.Context(), st, recipient, "half", half); err == nil {
		t.Error("a file that broke off was taken as a whole one")
	} else if keys, err := st.List(t.Context(), ""); err != nil || len(keys) != 0 {
		t.Errorf("it left %v, %v", keys, err)
	}
	for what, call := range map[string]func(context.Context, *sftpStore) error{
		"deleting": func(ctx context.Context, s *sftpStore) error { return s.Delete(ctx, "a") },
		"listing":  func(ctx context.Context, s *sftpStore) error { _, err := s.List(ctx, ""); return err },
		"writing":  func(ctx context.Context, s *sftpStore) error { return s.Put(ctx, "b", strings.NewReader("x")) },
		"writing without a limit": func(_ context.Context, s *sftpStore) error {
			return s.Put(t.Context(), "b", strings.NewReader("x"))
		},
		"reading": func(ctx context.Context, s *sftpStore) error {
			r, err := s.Get(ctx, "a")
			if err == nil {
				_, err = io.ReadAll(r)
				r.Close()
			}
			return err
		},
	} {
		stalled.Store(false)
		st, err := openSFTP(t.Context(), c, dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Put(t.Context(), "a", strings.NewReader("x")); err != nil {
			t.Fatal(err)
		}
		stalled.Store(true)
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		if err := soon(t, what, func() error { return call(ctx, st) }); err == nil {
			t.Errorf("%s: no error", what)
		}
		cancel()
		_ = soon(t, "closing after "+what, func() error { _ = st.Close(); return nil })
	}
}

// A source that breaks off with an error that speaks of an end is not at its end.
func TestDoorTakesNoHalfFile(t *testing.T) {
	_, recipient, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	var last, dropped atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Query().Get("last") != "" {
			last.Add(1)
		}
		if r.Method == http.MethodDelete {
			dropped.Add(1)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	SetHome(Home{URL: func() string { return srv.URL }, Client: srv.Client(), Bearer: func() string { return "n" }})
	st, err := openDoor(DoorConfig{Grant: "g"})
	if err != nil {
		t.Fatal(err)
	}
	for i, broke := range []error{io.ErrUnexpectedEOF, fmt.Errorf("error during connect: %w", io.EOF), errors.New("gone")} {
		if _, err := Upload(t.Context(), st, recipient, "k", io.MultiReader(bytes.NewReader(make([]byte, 100)), failing{broke})); err == nil {
			t.Errorf("%v: taken as a whole file", broke)
		}
		if last.Load() != 0 || int(dropped.Load()) != i+1 {
			t.Errorf("%v: %d ends and %d drops were sent", broke, last.Load(), dropped.Load())
		}
	}
	if _, err := Upload(t.Context(), st, recipient, "k", bytes.NewReader(nil)); err != nil || last.Load() != 1 {
		t.Errorf("an empty file: %v, %d ends", err, last.Load())
	}
}

type failing struct{ err error }

func (f failing) Read([]byte) (int, error) { return 0, f.err }
