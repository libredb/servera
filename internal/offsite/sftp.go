package offsite

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/servera-build/servera/internal/ids"
)

type sftpStore struct {
	ssh    *ssh.Client
	client *sftp.Client
	root   string
}

func openSFTP(ctx context.Context, c SFTPConfig, prefix string) (*sftpStore, error) {
	var auth []ssh.AuthMethod
	if c.PrivateKey != "" {
		signer, err := ssh.ParsePrivateKey([]byte(c.PrivateKey))
		if err != nil {
			return nil, fmt.Errorf("sftp private key: %w", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if c.Password != "" {
		auth = append(auth, ssh.Password(c.Password))
	}
	hostKeyCallback := ssh.InsecureIgnoreHostKey() //nolint:gosec // only when explicitly requested
	if !c.InsecureIgnoreHostKey {
		cb, err := pinnedHostKey(c.HostKey)
		if err != nil {
			return nil, err
		}
		hostKeyCallback = cb
	}
	port := c.Port
	if port == 0 {
		port = 22
	}
	cfg := &ssh.ClientConfig{User: c.User, Auth: auth, HostKeyCallback: hostKeyCallback, Timeout: 20 * time.Second}
	addr := net.JoinHostPort(c.Host, strconv.Itoa(port))
	d := net.Dialer{Timeout: 20 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", addr, err)
	}
	// A server that takes the connection and then says nothing ends here too: cfg.Timeout is only ssh.Dial's.
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	sc, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("ssh %s: %w", addr, err)
	}
	client := ssh.NewClient(sc, chans, reqs)
	sf, err := sftp.NewClient(client, sftp.UseConcurrentWrites(true))
	if err != nil {
		client.Close()
		return nil, fmt.Errorf("sftp %s: %w", addr, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return &sftpStore{ssh: client, client: sf, root: strings.TrimSuffix(prefix, "/")}, nil
}

// pinnedHostKey accepts only the given key (one or more lines in authorized_keys or
// known_hosts format, e.g. the output of ssh-keyscan).
func pinnedHostKey(keys string) (ssh.HostKeyCallback, error) {
	var allowed []ssh.PublicKey
	for _, line := range strings.Split(keys, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		// known_hosts lines start with the host name; skip it.
		if len(fields) >= 3 && !strings.HasPrefix(fields[0], "ssh-") && !strings.HasPrefix(fields[0], "ecdsa-") {
			line = strings.Join(fields[1:], " ")
		}
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return nil, fmt.Errorf("sftp host key: %w", err)
		}
		allowed = append(allowed, k)
	}
	if len(allowed) == 0 {
		return nil, errors.New("sftp host key is empty")
	}
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		for _, a := range allowed {
			if a.Type() == key.Type() && string(a.Marshal()) == string(key.Marshal()) {
				return nil
			}
		}
		return errors.New("sftp host key does not match the pinned key")
	}, nil
}

func (s *sftpStore) path(key string) string {
	if s.root == "" {
		return key
	}
	return path.Join(s.root, key)
}

// sftpGrace is how long a call may still take once its context is over.
var sftpGrace = 10 * time.Second

// within ends the connection when a call does not return although its context is over: the library's calls
// know no context, and wait for a server that stopped answering for as long as it holds the connection.
func (s *sftpStore) within(ctx context.Context) (returned func()) {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		select {
		case <-done:
		case <-time.After(sftpGrace):
			s.ssh.Close()
		}
	})
	return func() { stop(); close(done) }
}

// sftpStill is how long a file may not move at all before it counts as stuck. A slow one goes on.
var sftpStill = 15 * time.Minute

// moving is a context that ends once moved has not been called for sftpStill.
func moving(ctx context.Context) (_ context.Context, moved, cancel func()) {
	ctx, end := context.WithCancelCause(ctx)
	t := time.AfterFunc(sftpStill, func() { end(errors.New("the storage stopped answering")) })
	return ctx, func() { t.Reset(sftpStill) }, func() { t.Stop(); end(nil) }
}

type movingReader struct {
	io.Reader
	moved func()
}

func (m movingReader) Read(p []byte) (int, error) {
	n, err := m.Reader.Read(p)
	m.moved()
	return n, err
}

func (s *sftpStore) Put(ctx context.Context, key string, r io.Reader) error {
	ctx, moved, cancel := moving(ctx)
	defer cancel()
	defer s.within(ctx)()
	r = movingReader{r, moved}
	final := s.path(key)
	if err := s.client.MkdirAll(path.Dir(final)); err != nil {
		return fmt.Errorf("sftp mkdir: %w", err)
	}
	tmp := final + ".partial-" + ids.New().String()
	f, err := s.client.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL)
	if err != nil {
		return fmt.Errorf("sftp create: %w", err)
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			f.Close()
		case <-done:
		}
	}()
	_, err = f.ReadFrom(r)
	close(done)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = s.client.Remove(tmp)
		return fmt.Errorf("sftp write: %w", err)
	}
	// PosixRename replaces atomically where supported; fall back to remove + rename.
	if err := s.client.PosixRename(tmp, final); err != nil {
		_ = s.client.Remove(final)
		if err := s.client.Rename(tmp, final); err != nil {
			_ = s.client.Remove(tmp)
			return fmt.Errorf("sftp rename: %w", err)
		}
	}
	return nil
}

func (s *sftpStore) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	returned := s.within(ctx)
	f, err := s.client.Open(s.path(key))
	if err != nil {
		returned()
		return nil, fmt.Errorf("sftp open %s: %w", key, err)
	}
	return &sftpFile{File: f, returned: sync.OnceFunc(returned)}, nil
}

// sftpFile is being read until it is closed.
type sftpFile struct {
	*sftp.File
	returned func()
}

func (f *sftpFile) Close() error {
	defer f.returned()
	return f.File.Close()
}

func (s *sftpStore) Delete(ctx context.Context, key string) error {
	defer s.within(ctx)()
	err := s.client.Remove(s.path(key))
	if err != nil && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s *sftpStore) List(ctx context.Context, prefix string) ([]string, error) {
	defer s.within(ctx)()
	base := s.path(prefix)
	var out []string
	w := s.client.Walk(base)
	for w.Step() {
		if err := w.Err(); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil
			}
			return nil, err
		}
		if w.Stat().IsDir() || strings.Contains(path.Base(w.Path()), ".partial-") {
			continue
		}
		rel := strings.TrimPrefix(w.Path(), s.root)
		out = append(out, strings.TrimPrefix(rel, "/"))
	}
	return out, nil
}

func (s *sftpStore) Close() error {
	// It waits for the server to end the session, which one that stopped answering never does.
	t := time.AfterFunc(5*time.Second, func() { s.ssh.Close() })
	defer t.Stop()
	s.client.Close()
	return s.ssh.Close()
}
