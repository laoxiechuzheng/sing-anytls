package anytls

import (
	std_bufio "bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime/pprof"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
)

const testTimeout = 3 * time.Second

var echoDestination = M.ParseSocksaddr("example.org:443")

type echoHandler struct{}

func (echoHandler) NewConnectionEx(ctx context.Context, conn net.Conn, _ M.Socksaddr, destination M.Socksaddr, _ N.CloseHandlerFunc) {
	defer conn.Close()
	if _, ok := auth.UserFromContext[string](ctx); !ok {
		return
	}
	switch destination.Fqdn {
	case uot.MagicAddress, uot.LegacyMagicAddress:
		var request uot.Request
		if destination.Fqdn == uot.MagicAddress {
			req, err := uot.ReadRequest(conn)
			if err != nil {
				return
			}
			request = *req
		}
		packet := uot.NewConn(conn, request)
		data := make([]byte, 4096)
		for {
			n, addr, err := packet.ReadFrom(data)
			if err != nil {
				return
			}
			if _, err = packet.WriteTo(data[:n], addr); err != nil {
				return
			}
		}
	default:
		stream := conn.(*stream)
		stream.InitializeReadWaiter(N.ReadWaitOptions{FrontHeadroom: stream.FrontHeadroom()})
		for {
			block, err := stream.WaitReadBuffer()
			if err != nil || stream.WriteBuffer(block) != nil {
				return
			}
		}
	}
}

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func await(t testing.TB, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(testTimeout):
		t.Fatalf("timeout waiting for %s", what)
	}
}

type testServer struct {
	*MultiService[string]
	address string
}

func startServer(t testing.TB, ctx context.Context, scheme []byte) *testServer {
	t.Helper()
	s, err := NewMultiService[string](ServiceOptions{Handler: echoHandler{}, PaddingScheme: scheme})
	check(t, err)
	check(t, s.UpdateUsers([]string{"alice", "bob"}, []string{"one", "two"}))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	var parents sync.WaitGroup
	parents.Add(1)
	go func() {
		defer parents.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			parents.Add(1)
			go func() {
				defer parents.Done()
				s.NewConnection(ctx, conn, M.SocksaddrFromNet(conn.RemoteAddr()), nil)
			}()
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		s.Close()
		done := make(chan struct{})
		go func() {
			parents.Wait()
			close(done)
		}()
		await(t, done, "all server connections to exit")
		s.sessionAccess.Lock()
		defer s.sessionAccess.Unlock()
		if len(s.active)+len(s.byPassword)+len(s.byUser) != 0 {
			t.Error("session indexes not empty after shutdown")
		}
	})
	return &testServer{s, listener.Addr().String()}
}

func (s *testServer) client(t testing.TB, password string) *Client {
	t.Helper()
	c, err := NewClient(ClientOptions{
		Password: password,
		DialOut: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{Timeout: testTimeout}).DialContext(ctx, "tcp", s.address)
		},
	})
	check(t, err)
	t.Cleanup(func() { c.Close() })
	return c
}

func roundTrip(conn net.Conn, data []byte) error {
	if _, err := conn.Write(data); err != nil {
		return err
	}
	reply := make([]byte, len(data))
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if !bytes.Equal(reply, data) {
		return errors.New("echo mismatch")
	}
	return nil
}

func (s *testServer) open(t testing.TB, password string) *stream {
	t.Helper()
	conn, err := s.client(t, password).DialContext(context.Background(), echoDestination)
	check(t, err)
	check(t, conn.SetDeadline(time.Now().Add(testTimeout)))
	check(t, roundTrip(conn, []byte("ready")))
	return conn.(*stream)
}

// Wait for the server to consume FIN. Merely closing the local stream does
// not prove the parent has reached the zero-stream state on the server.
func (s *testServer) idle(t testing.TB, password string) *session {
	t.Helper()
	stream := s.open(t, password)
	parent := stream.session
	check(t, stream.Close())
	until := time.Now().Add(testTimeout)
	for time.Now().Before(until) {
		s.sessionAccess.Lock()
		for h := range s.active {
			if h.conn.RemoteAddr().String() == parent.conn.LocalAddr().String() && h.sess != nil && !h.sess.hasStreams() {
				s.sessionAccess.Unlock()
				if parent.IsClosed() || parent.hasStreams() {
					t.Fatal("expected idle reusable parent")
				}
				return parent
			}
		}
		s.sessionAccess.Unlock()
		time.Sleep(time.Millisecond)
	}
	t.Fatal("server did not reach idle state")
	return nil
}

func TestMultiServiceRemove(t *testing.T) {
	s := startServer(t, context.Background(), nil)
	active := s.open(t, "one")
	idle := s.idle(t, "one")
	kept := s.open(t, "two")
	for _, passwords := range [][]string{nil, {"one", "two"}} {
		err := s.UpdateUsers([]string{"alice"}, passwords)
		if err == nil || err.Error() != "anytls: user and password count mismatch" {
			t.Fatalf("unexpected mismatch error: %v", err)
		}
	}
	check(t, roundTrip(active, []byte("still authorized")))
	check(t, s.UpdateUsers([]string{"bob"}, []string{"two"}))
	await(t, idle.done, "idle parent close without a new SYN")
	await(t, active.session.done, "active parent close")
	await(t, active.done, "active stream close")
	check(t, roundTrip(kept, []byte("retained")))
	if n := s.CloseUserSessions("alice"); n != 0 {
		t.Fatalf("removed parent remained registered: %d", n)
	}
}

func TestMultiServiceHandshakeCleanup(t *testing.T) {
	s, err := NewMultiService[string](ServiceOptions{})
	check(t, err)
	check(t, s.UpdateUsers([]string{"alice"}, []string{"one"}))
	check(t, s.UpdateUsers([]string{"alice"}, []string{"new"}))
	for _, tc := range []struct {
		name, password string
		padding        []byte
	}{
		{"old password", "one", nil},
		{"short length", "new", []byte{0}},
		{"short padding", "new", []byte{0, 2, 1}},
		{"peer closed", "new", []byte{0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, peer := net.Pipe()
			defer peer.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := make(chan error, 1)
			go func() {
				result <- s.NewConnection(ctx, server, M.Socksaddr{}, nil)
			}()
			hash := sha256.Sum256([]byte(tc.password))
			_, err := peer.Write(append(hash[:], tc.padding...))
			check(t, err)
			peer.Close()
			select {
			case err = <-result:
				if errors.Is(err, ErrAuthentication) != (tc.password == "one") {
					t.Fatalf("unexpected authentication result: %v", err)
				}
				if (err == nil) != (tc.name == "peer closed") {
					t.Fatalf("unexpected handshake result: %v", err)
				}
			case <-time.After(testTimeout):
				t.Fatal("handshake did not return")
			}
			s.sessionAccess.Lock()
			defer s.sessionAccess.Unlock()
			if len(s.active)+len(s.byPassword)+len(s.byUser) != 0 {
				t.Fatal("disconnected parent still registered")
			}
		})
	}
}

func TestMultiServiceUoT(t *testing.T) {
	for _, version := range []uint8{uot.LegacyVersion, uot.Version} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			s := startServer(t, context.Background(), nil)
			conn, err := s.client(t, "one").DialContext(context.Background(), uot.RequestDestination(version))
			check(t, err)
			check(t, conn.SetDeadline(time.Now().Add(testTimeout)))
			req := uot.Request{IsConnect: version == uot.Version, Destination: M.ParseSocksaddr("127.0.0.1:53")}
			if version == uot.Version {
				check(t, uot.WriteRequest(conn, req))
			}
			packet := uot.NewConn(conn, req)
			check(t, roundTrip(packet, []byte("datagram")))
			check(t, s.UpdateUsers(nil, nil))
			await(t, conn.(*stream).session.done, "UoT parent close")
			await(t, conn.(*stream).done, "UoT stream close")
			if _, err := packet.Write([]byte("stale")); err == nil {
				t.Fatal("UoT write succeeded after revocation")
			}
		})
	}
}

func TestMultiServiceRotatePassword(t *testing.T) {
	s := startServer(t, context.Background(), nil)
	old := s.open(t, "one")
	idle := s.idle(t, "one")
	// Overlap the credentials so the new parent is already registered at cutover.
	check(t, s.UpdateUsers([]string{"alice", "alice"}, []string{"one", "new"}))
	kept := s.open(t, "new")
	check(t, s.UpdateUsers([]string{"alice"}, []string{"new"}))
	fresh := s.open(t, "new")
	await(t, old.session.done, "old active password")
	await(t, idle.done, "old idle password")
	check(t, roundTrip(kept, []byte("before")))
	check(t, roundTrip(fresh, []byte("after")))
	// A hash that remains present but belongs to a different user is revoked too.
	check(t, s.UpdateUsers([]string{"bob"}, []string{"new"}))
	await(t, kept.session.done, "reassigned password")
	await(t, fresh.session.done, "reassigned password")
	s.open(t, "new")
}

func TestMultiServiceABA(t *testing.T) {
	s := startServer(t, context.Background(), nil)
	active := s.open(t, "one")
	idle := s.idle(t, "one")
	check(t, s.UpdateUsers(nil, nil))
	check(t, s.UpdateUsers([]string{"alice"}, []string{"one"}))
	fresh := s.open(t, "one")
	await(t, active.session.done, "old active parent")
	await(t, idle.done, "old idle parent")
	check(t, roundTrip(fresh, []byte("new generation")))
}

func TestMultiServiceCloseUserSessions(t *testing.T) {
	s := startServer(t, context.Background(), nil)
	active := s.open(t, "one")
	idle := s.idle(t, "one")
	kept := s.open(t, "two")
	if n := s.CloseUserSessions("alice", "alice", "missing"); n != 2 {
		t.Fatalf("closed %d parents, want 2", n)
	}
	if n := s.CloseUserSessions("alice"); n != 0 {
		t.Fatalf("repeat close selected %d parents", n)
	}
	fresh := s.idle(t, "one")
	await(t, active.session.done, "kicked active parent")
	await(t, idle.done, "kicked idle parent")
	check(t, roundTrip(kept, []byte("unaffected")))
	check(t, s.Close())
	check(t, s.Close())
	await(t, fresh.done, "shutdown idle parent")
	await(t, kept.session.done, "shutdown active parent")
}

func TestMultiServiceCancelIdle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := startServer(t, ctx, nil)
	idle := s.idle(t, "one")
	cancel()
	await(t, idle.done, "context cancellation")
	if s.CloseUserSessions("alice") != 0 {
		t.Fatal("canceled parent still indexed")
	}
}

type readHookConn struct {
	net.Conn
	read func([]byte) (int, error)
}

func (c *readHookConn) Read(p []byte) (int, error) { return c.read(p) }

type testHandler func(net.Conn)

func (h testHandler) NewConnectionEx(_ context.Context, conn net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	h(conn)
}

// Return only once the service has entered its first Read. The peer has not
// written any bytes yet, so admission must use the table at the later read.
func silentParent(t *testing.T, s *MultiService[string], ctx context.Context) (net.Conn, <-chan error) {
	t.Helper()
	server, peer := net.Pipe()
	t.Cleanup(func() { peer.Close() })
	entered := make(chan struct{})
	signal := sync.OnceFunc(func() { close(entered) })
	conn := &readHookConn{server, func(p []byte) (int, error) {
		signal()
		return server.Read(p)
	}}
	result := make(chan error, 1)
	go func() { result <- s.NewConnection(ctx, conn, M.Socksaddr{}, nil) }()
	await(t, entered, "first read")
	return peer, result
}

func parentResult(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(testTimeout):
		t.Fatal("NewConnection did not return")
		return nil
	}
}

func expectPeerEOF(t *testing.T, peer net.Conn) {
	t.Helper()
	peer.SetReadDeadline(time.Now().Add(testTimeout))
	if n, err := peer.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("peer read = (%d, %v), want (0, EOF)", n, err)
	}
}

func TestMultiServiceCancelFirstRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, err := NewMultiService[string](ServiceOptions{})
	check(t, err)
	peer, result := silentParent(t, s, ctx)
	cancel()
	if err := parentResult(t, result); err == nil {
		t.Fatal("silent connection was accepted")
	}
	expectPeerEOF(t, peer)
}

// Build a complete request including a valid destination, so even a single
// read can supply enough cached bytes to dispatch to the handler.
func cachedRequest(t *testing.T, s *MultiService[string]) []byte {
	t.Helper()
	hash := sha256.Sum256([]byte("one"))
	request := append(hash[:], 0, 1, 0)
	frame := func(command byte, id uint32, data []byte) {
		var header [frameOverhead]byte
		putFrameHeader(header[:], command, id, len(data))
		request = append(request, header[:]...)
		request = append(request, data...)
	}
	frame(commandSettings, 0, settings{settingVersion: "1", settingPaddingMD5: s.padding.Load().md5Sum}.Bytes())
	frame(commandSYN, 1, nil)
	var address bytes.Buffer
	check(t, M.SocksaddrSerializer.WriteAddrPort(&address, echoDestination))
	frame(commandPSH, 1, address.Bytes())
	return request
}

// Delay asynchronous cancellation so it cannot mask missing synchronous
// checks at authentication or at session attachment.
type delayedCancelContext struct {
	context.Context
	release <-chan struct{}
}

func (delayedCancelContext) Value(any) any { return nil }

func (c delayedCancelContext) AfterFunc(f func()) func() bool {
	return context.AfterFunc(c.Context, func() {
		<-c.release
		f()
	})
}

func TestMultiServiceCancelCachedRequest(t *testing.T) {
	for cancelAt, name := range []string{"preCanceled", "authenticate", "attach"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			release := make(chan struct{})
			defer close(release)
			var dispatched atomic.Bool
			handler := testHandler(func(conn net.Conn) {
				dispatched.Store(true)
				conn.Close()
			})
			s, err := NewMultiService[string](ServiceOptions{Handler: handler, FallbackHandler: handler})
			check(t, err)
			check(t, s.UpdateUsers([]string{"alice"}, []string{"one"}))
			request := cachedRequest(t, s)
			server, peer := net.Pipe()
			defer peer.Close()
			// Deliver the entire request before NewConnection. Closing the
			// transport cannot prevent a read from this already-filled cache.
			cache := std_bufio.NewReader(io.LimitReader(server, int64(len(request))))
			go peer.Write(request)
			_, err = cache.Peek(len(request))
			check(t, err)
			reads := 0
			conn := &readHookConn{server, func(p []byte) (int, error) {
				reads++
				if reads == cancelAt {
					cancel()
				}
				if cancelAt == 2 && reads == 1 {
					// Leave only the last padding byte for the next Read.
					p = p[:passwordLen+2]
				}
				return cache.Read(p)
			}}
			if cancelAt == 0 {
				cancel()
			}
			err = s.NewConnection(delayedCancelContext{ctx, release}, conn, M.Socksaddr{}, nil)
			if cancelAt < 2 && !errors.Is(err, context.Canceled) {
				t.Fatalf("expected synchronous cancellation, got %v", err)
			}
			if reads != cancelAt || dispatched.Load() {
				t.Fatalf("reads = %d, want %d, dispatched = %v", reads, cancelAt, dispatched.Load())
			}
			expectPeerEOF(t, peer)
		})
	}
}

func TestMultiServiceFallbackHandoff(t *testing.T) {
	for _, size := range []int{1, passwordLen} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var handedOff net.Conn
			s, err := NewMultiService[string](ServiceOptions{FallbackHandler: testHandler(func(conn net.Conn) {
				handedOff = conn
				cancel()
			})})
			check(t, err)
			peer, result := silentParent(t, s, ctx)
			data := bytes.Repeat([]byte{1}, size)
			_, err = peer.Write(data)
			check(t, err)
			check(t, parentResult(t, result))
			if handedOff == nil {
				t.Fatal("fallback did not receive the connection")
			}
			defer handedOff.Close()
			check(t, handedOff.SetDeadline(time.Now().Add(testTimeout)))
			got := make([]byte, size)
			_, err = io.ReadFull(handedOff, got)
			check(t, err)
			if !bytes.Equal(data, got) {
				t.Fatal("fallback lost the cached prologue")
			}
			go peer.Write([]byte("x"))
			_, err = io.ReadFull(handedOff, got[:1])
			check(t, err)
		})
	}
}

func TestMultiServiceRevokeUsers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := startServer(t, ctx, nil)
	check(t, s.UpdateUsers([]string{"alice", "alice", "bob"}, []string{"one", "alias", "two"}))
	active := s.open(t, "one")
	idle := s.idle(t, "alias")
	kept := s.open(t, "two")
	late, denied := silentParent(t, s.MultiService, ctx)
	alias, aliasDenied := silentParent(t, s.MultiService, ctx)
	other, accepted := silentParent(t, s.MultiService, ctx)
	before := s.users.Load()
	if n := s.RevokeUsers(); n != 0 {
		t.Fatalf("empty revocation selected %d parents", n)
	}
	if n := s.RevokeUsers("alice", "alice", "missing"); n != 2 {
		t.Fatalf("revoked %d parents, want 2", n)
	}
	if len(before) != 3 || len(s.users.Load()) != 1 {
		t.Fatal("revocation did not publish a separate, reduced credential table")
	}
	await(t, active.session.done, "revoked active parent")
	await(t, idle.done, "revoked idle parent")
	if n := s.RevokeUsers("alice"); n != 0 {
		t.Fatalf("repeat revocation selected %d parents", n)
	}
	reject := func(late net.Conn, denied <-chan error, password string) {
		t.Helper()
		hash := sha256.Sum256([]byte(password))
		check(t, late.SetWriteDeadline(time.Now().Add(testTimeout)))
		_, err := late.Write(append(hash[:], 0, 0))
		check(t, err)
		if err := parentResult(t, denied); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("late credential was not rejected: %v", err)
		}
		expectPeerEOF(t, late)
	}
	reject(late, denied, "one")
	reject(alias, aliasDenied, "alias")
	client, err := NewClient(ClientOptions{
		Password: "two",
		DialOut:  func(context.Context) (net.Conn, error) { return other, nil },
	})
	check(t, err)
	defer client.Close()
	conn, err := client.DialContext(ctx, echoDestination)
	check(t, err)
	check(t, conn.SetDeadline(time.Now().Add(testTimeout)))
	check(t, roundTrip(conn, []byte("late retained user")))
	check(t, roundTrip(kept, []byte("existing retained user")))
	check(t, client.Close())
	check(t, parentResult(t, accepted))
}

// A successful final read can race with Close, e.g. if all the remaining
// handshake bytes were already decrypted. Any further read is a readLoop bug.
type paddingConn struct {
	net.Conn
	blockAt  int
	reads    int
	entered  chan struct{}
	closed   chan struct{}
	release  chan struct{}
	once     sync.Once
	complete bool
}

func (c *paddingConn) Read(p []byte) (int, error) {
	c.reads++
	if c.reads < c.blockAt {
		return c.Conn.Read(p)
	}
	if c.reads > c.blockAt {
		return 0, net.ErrClosed
	}
	close(c.entered)
	<-c.closed
	if c.complete {
		clear(p)
		return len(p), nil
	}
	return 0, net.ErrClosed
}

func (c *paddingConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	<-c.release
	return c.Conn.Close()
}

func TestMultiServiceRevokeDuringPadding(t *testing.T) {
	for _, tc := range []struct {
		name     string
		blockAt  int
		complete bool
	}{
		{"length", 2, false},
		{"body", 3, false},
		{"ABAAfterSuccessfulRead", 3, true},
		{"kick", 3, true},
		{"revoke", 3, true},
		{"cancel", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startServer(t, context.Background(), nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			server, peer := net.Pipe()
			defer peer.Close()
			conn := &paddingConn{
				Conn: server, blockAt: tc.blockAt, complete: tc.complete,
				entered: make(chan struct{}), closed: make(chan struct{}), release: make(chan struct{}),
			}
			release := sync.OnceFunc(func() { close(conn.release) })
			defer release()
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.NewConnection(ctx, conn, M.Socksaddr{}, nil)
			}()
			check(t, peer.SetWriteDeadline(time.Now().Add(testTimeout)))
			password := sha256.Sum256([]byte("one"))
			_, err := peer.Write(password[:])
			check(t, err)
			if tc.blockAt == 3 {
				_, err = peer.Write([]byte{0, 8})
				check(t, err)
			}
			await(t, conn.entered, "padding read")
			updated := make(chan struct{})
			go func() {
				defer close(updated)
				switch tc.name {
				case "cancel":
					cancel()
				case "kick":
					if n := s.CloseUserSessions("alice"); n != 1 {
						t.Errorf("closed %d parents, want 1", n)
					}
				case "revoke":
					if n := s.RevokeUsers("alice"); n != 1 {
						t.Errorf("revoked %d parents, want 1", n)
					}
					if err := s.UpdateUsers([]string{"alice"}, []string{"one"}); err != nil {
						t.Error(err)
					}
				default:
					if err := s.UpdateUsers(nil, nil); err != nil {
						t.Error(err)
					}
					if err := s.UpdateUsers([]string{"alice"}, []string{"one"}); err != nil {
						t.Error(err)
					}
				}
			}()
			await(t, updated, "revocation to return despite blocked Close")
			await(t, conn.closed, "padding interrupted by Close")
			fresh := s.open(t, "one")
			release()
			await(t, done, "revoked handshake to exit")
			if conn.reads != tc.blockAt {
				t.Fatalf("entered readLoop after revocation: %d reads", conn.reads)
			}
			check(t, roundTrip(fresh, []byte("not revoked")))
		})
	}
}

const padding9 = `stop=8
0=64-96
1=200-600
2=300-700,c,400-900
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000`

const padding11 = `stop=10
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000
8=300-700,c,400-900
9=64-128`

func TestMultiServicePaddingVersions(t *testing.T) {
	for _, scheme := range []string{padding9, padding11} {
		for _, version := range []byte{'1', '2'} {
			t.Run(fmt.Sprintf("%d/v%c", 1+bytes.Count([]byte(scheme), []byte("\n")), version), func(t *testing.T) {
				s := startServer(t, context.Background(), []byte(scheme))
				c := s.client(t, "one")
				// First negotiate the scheme, then use it from the prologue
				// onward on a second parent. Change only the wire version.
				for range 2 {
					parent, err := c.createSession(context.Background())
					check(t, err)
					check(t, parent.lockWrite())
					payload := parent.pending.Bytes()[frameOverhead:]
					offset := bytes.Index(payload, []byte("v=2"))
					if offset >= 0 {
						payload[offset+2] = version
					}
					parent.unlockWrite()
					if offset < 0 {
						t.Fatal("missing client version")
					}
					stream, err := parent.openStream(echoDestination)
					check(t, err)
					check(t, stream.SetDeadline(time.Now().Add(testTimeout)))
					for i := range 12 {
						check(t, roundTrip(stream, bytes.Repeat([]byte{byte(i)}, 1200)))
					}
					if string(c.padding.Load().rawScheme) != scheme {
						t.Fatal("custom scheme not negotiated")
					}
					if (parent.peerVersion.Load() == 2) != (version == '2') {
						t.Fatalf("unexpected server version %d", parent.peerVersion.Load())
					}
					check(t, parent.Close())
				}
			})
		}
	}
}

func makeBlock(conn *stream, data []byte) *buf.Buffer {
	headroom := conn.FrontHeadroom()
	block := buf.NewSize(headroom + len(data))
	block.Resize(headroom, 0)
	copy(block.Extend(len(data)), data)
	return block
}

func TestMultiServiceConcurrentRevocation(t *testing.T) {
	// Check our own goroutines after the listener and all clients have
	// shut down. Unrelated runtime and test runner goroutines may fluctuate.
	t.Cleanup(func() {
		var dump bytes.Buffer
		until := time.Now().Add(testTimeout)
		for {
			dump.Reset()
			check(t, pprof.Lookup("goroutine").WriteTo(&dump, 2))
			if !bytes.Contains(dump.Bytes(), []byte("sing-anytls.(*session).")) &&
				!bytes.Contains(dump.Bytes(), []byte("sing-anytls.(*stream).")) &&
				!bytes.Contains(dump.Bytes(), []byte("sing-anytls.(*Service).acceptStream")) {
				return
			}
			if time.Now().After(until) {
				t.Fatalf("session goroutines still running:\n%s", dump.String())
			}
			time.Sleep(time.Millisecond)
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := startServer(t, ctx, nil)
	kept := s.open(t, "two")
	client := s.client(t, "one")
	const workers = 16
	start := make(chan struct{})
	var ready, wg sync.WaitGroup
	ready.Add(workers)
	var attempts, successes atomic.Int32
	for id := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			data := bytes.Repeat([]byte{byte(id)}, 4096)
			reply := make([]byte, len(data))
			// Establish real, live streams before starting the revokers.
			first, err := client.DialContext(ctx, echoDestination)
			if err == nil {
				first.SetDeadline(time.Now().Add(testTimeout))
				err = roundTrip(first, data)
			}
			ready.Done()
			if err != nil {
				t.Errorf("initial stream: %v", err)
				return
			}
			<-start
			for i := range 24 {
				conn := first
				if i != 0 {
					conn, err = client.DialContext(ctx, echoDestination)
					if err != nil {
						continue // denied or closed at cutover
					}
				}
				conn.SetDeadline(time.Now().Add(testTimeout))
				attempts.Add(1)
				stream := conn.(*stream)
				block := makeBlock(stream, data)
				writeErr := stream.WriteBuffer(block)
				if block.Cap() != 0 {
					t.Error("managed WriteBuffer block was not released")
				}
				if writeErr == nil {
					if _, err := io.ReadFull(conn, reply); err == nil {
						if !bytes.Equal(data, reply) {
							t.Error("corrupt echo during user update")
						}
						successes.Add(1)
					}
				}
				conn.Close()
			}
		}()
	}
	ready.Wait()
	for action := range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range 32 {
				switch action {
				case 0:
					if err := s.UpdateUsers([]string{"bob"}, []string{"two"}); err != nil {
						t.Error(err)
					}
				case 1:
					s.CloseUserSessions("alice")
				case 2:
					s.RevokeUsers("alice")
				}
				if action != 1 {
					if err := s.UpdateUsers([]string{"alice", "bob"}, []string{"one", "two"}); err != nil {
						t.Error(err)
					}
				}
				time.Sleep(time.Millisecond)
			}
		}()
	}
	close(start)
	finished := make(chan struct{})
	go func() {
		wg.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(30 * time.Second):
		t.Fatal("concurrent operations stalled")
	}
	t.Logf("WriteBuffer attempts=%d, complete echoes=%d", attempts.Load(), successes.Load())
	if attempts.Load() < workers {
		t.Fatal("no concurrent stream workload")
	}
	restored := s.open(t, "one")
	check(t, roundTrip(restored, []byte("restored")))
	check(t, kept.SetDeadline(time.Now().Add(testTimeout)))
	check(t, roundTrip(kept, []byte("retained")))
	client.Close()
	cancel()
	await(t, kept.session.done, "remaining parent cancellation")
}
