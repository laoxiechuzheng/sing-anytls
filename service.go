package anytls

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"sync"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type ServiceOptions struct {
	PaddingScheme   []byte
	Handler         N.TCPConnectionHandlerEx
	FallbackHandler N.TCPConnectionHandlerEx
	Logger          logger.ContextLogger
}

type Service struct {
	password        [passwordLen]byte
	padding         common.TypedValue[*paddingFactory]
	handler         N.TCPConnectionHandlerEx
	fallbackHandler N.TCPConnectionHandlerEx
	logger          logger.ContextLogger
}

func newService(options ServiceOptions) (*Service, error) {
	paddingScheme := options.PaddingScheme
	if len(paddingScheme) == 0 {
		paddingScheme = DefaultPaddingScheme
	}
	factory, err := newPaddingFactory(paddingScheme)
	if err != nil {
		return nil, err
	}
	service := &Service{
		handler:         options.Handler,
		fallbackHandler: options.FallbackHandler,
		logger:          options.Logger,
	}
	if service.logger == nil {
		service.logger = logger.NOP()
	}
	service.padding.Store(factory)
	return service, nil
}

func NewService(password string, options ServiceOptions) (*Service, error) {
	service, err := newService(options)
	if err != nil {
		return nil, err
	}
	service.password = sha256.Sum256([]byte(password))
	return service, nil
}

func (s *Service) UpdatePaddingScheme(rawScheme []byte) error {
	factory, err := newPaddingFactory(rawScheme)
	if err != nil {
		return err
	}
	s.padding.Store(factory)
	return nil
}

// sing-anytls 0.0.13 Service.NewConnection reads the prologue with a single ReadOnceFrom
// and hands whatever arrived to the fallback handler, so a peer that speaks a
// server-first protocol is never kept waiting for 32 bytes it will not send.
func (s *Service) handleConnection(ctx context.Context, conn net.Conn, source M.Socksaddr, onClose N.CloseHandlerFunc, authenticate func(password []byte) (context.Context, error), attach func(*session) bool) error {
	buffer := buf.NewPacket()
	requestLen, err := buffer.ReadOnceFrom(conn)
	if err != nil {
		buffer.Release()
		conn.Close()
		return E.Cause(err, "anytls: read request")
	}
	// A short prologue yields a nil password. It must go through the same
	// ownership handoff as a complete but unrecognized password.
	password, _ := buffer.ReadBytes(passwordLen)
	serveContext, err := authenticate(password)
	if err == ErrAuthentication {
		buffer.Resize(0, requestLen)
		cachedConn := bufio.NewCachedConn(conn, buffer)
		buffer.Release()
		return s.fallback(ctx, cachedConn, source, ErrAuthentication, onClose)
	}
	if err != nil {
		buffer.Release()
		conn.Close()
		return err
	}
	// Only the reader owns the prologue cache. A concurrent session close must
	// interrupt the underlying connection without releasing a buffer being read.
	reader := bufio.NewCachedReader(conn, buffer)
	buffer.Release()
	defer reader.Close()
	return s.serve(serveContext, conn, reader, source, onClose, attach)
}

func (s *Service) NewConnection(ctx context.Context, conn net.Conn, source M.Socksaddr, onClose N.CloseHandlerFunc) error {
	return s.handleConnection(ctx, conn, source, onClose, func(password []byte) (context.Context, error) {
		if len(password) != passwordLen || [passwordLen]byte(password) != s.password {
			return nil, ErrAuthentication
		}
		return ctx, nil
	}, nil)
}

func (s *Service) fallback(ctx context.Context, conn net.Conn, source M.Socksaddr, cause error, onClose N.CloseHandlerFunc) error {
	if s.fallbackHandler == nil {
		conn.Close()
		return E.Errors(cause, ErrFallbackClosed)
	}
	s.fallbackHandler.NewConnectionEx(ctx, conn, source, M.Socksaddr{}, onClose)
	return nil
}

func (s *Service) serve(ctx context.Context, conn net.Conn, reader io.Reader, source M.Socksaddr, onClose N.CloseHandlerFunc, attach func(*session) bool) error {
	var paddingLenBytes [2]byte
	_, err := io.ReadFull(reader, paddingLenBytes[:])
	if err != nil {
		conn.Close()
		return E.Cause(err, "anytls: read padding length")
	}
	paddingLen := int(binary.BigEndian.Uint16(paddingLenBytes[:]))
	if paddingLen > 0 {
		padding := buf.NewSize(paddingLen)
		_, err = padding.ReadFullFrom(reader, paddingLen)
		padding.Release()
		if err != nil {
			conn.Close()
			return E.Cause(err, "anytls: read padding")
		}
	}
	serving := newServerSession(ctx, s, conn, reader, source)
	if attach == nil || attach(serving) {
		err = serving.readLoop()
	}
	serving.Close()
	if err == nil || E.IsClosedOrCanceled(err) {
		err = nil
	} else {
		s.logger.DebugContext(ctx, E.Cause(err, "anytls: session closed"))
	}
	if onClose != nil {
		onClose(err)
	}
	return nil
}

func (s *Service) acceptStream(parent *session, accepted *stream) {
	ctx := parent.serviceContext
	destination, err := M.SocksaddrSerializer.ReadAddrPort(accepted)
	if err != nil {
		if !E.IsClosedOrCanceled(err) {
			s.logger.ErrorContext(ctx, E.Cause(err, "anytls: read destination"))
		}
		N.CloseOnHandshakeFailure(accepted, nil, err)
		return
	}
	s.handler.NewConnectionEx(ctx, accepted, parent.source, destination, nil)
}

type MultiService[U comparable] struct {
	*Service
	users common.TypedValue[map[[passwordLen]byte]U]

	sessionAccess sync.Mutex
	epoch         uint64
	active        map[*sessionHandle[U]]struct{}
	byPassword    map[[passwordLen]byte]map[*sessionHandle[U]]struct{}
	byUser        map[U]map[*sessionHandle[U]]struct{}
}

// A handle is registered at authentication, before the first padding read.
// Its identity survives credential removal and re-addition during that read.
type sessionHandle[U comparable] struct {
	user     U
	password [passwordLen]byte
	epoch    uint64
	conn     net.Conn
	sess     *session
	revoked  bool
}

func NewMultiService[U comparable](options ServiceOptions) (*MultiService[U], error) {
	service, err := newService(options)
	if err != nil {
		return nil, err
	}
	multiService := &MultiService[U]{
		Service:    service,
		active:     make(map[*sessionHandle[U]]struct{}),
		byPassword: make(map[[passwordLen]byte]map[*sessionHandle[U]]struct{}),
		byUser:     make(map[U]map[*sessionHandle[U]]struct{}),
	}
	multiService.users.Store(make(map[[passwordLen]byte]U))
	return multiService, nil
}

// UpdateUsers replaces the credentials and asynchronously closes parents
// whose exact (password, user) pair is no longer authorized.
func (s *MultiService[U]) UpdateUsers(users []U, passwords []string) error {
	if len(users) != len(passwords) {
		return E.New("anytls: user and password count mismatch")
	}
	userMap := make(map[[passwordLen]byte]U, len(users))
	for index, user := range users {
		userMap[sha256.Sum256([]byte(passwords[index]))] = user
	}
	var closing []io.Closer
	s.sessionAccess.Lock()
	s.epoch++
	s.users.Store(userMap)
	for password, handles := range s.byPassword {
		user, ok := userMap[password]
		for h := range handles {
			if !ok || user != h.user {
				closing = append(closing, s.revokeLocked(h))
			}
		}
	}
	s.sessionAccess.Unlock()
	closeRevoked(closing)
	return nil
}

func (s *MultiService[U]) NewConnection(ctx context.Context, conn net.Conn, source M.Socksaddr, onClose N.CloseHandlerFunc) error {
	if err := ctx.Err(); err != nil {
		conn.Close()
		return err
	}
	// sessionAccess protects both variables, including the transition from
	// the unauthenticated first read to a registered parent or fallback.
	var handle *sessionHandle[U]
	var done bool
	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() {
			var closer io.Closer
			s.sessionAccess.Lock()
			if !done {
				done = true
				if handle == nil {
					closer = conn
				} else if !handle.revoked {
					closer = s.revokeLocked(handle)
				}
			}
			s.sessionAccess.Unlock()
			if closer != nil {
				closer.Close()
			}
		})
		defer stop()
	}
	defer func() {
		s.sessionAccess.Lock()
		done = true
		if handle != nil && !handle.revoked {
			s.removeLocked(handle)
		}
		s.sessionAccess.Unlock()
	}()
	return s.handleConnection(ctx, conn, source, onClose, func(password []byte) (context.Context, error) {
		s.sessionAccess.Lock()
		if err := ctx.Err(); err != nil {
			done = true
			s.sessionAccess.Unlock()
			return nil, err
		}
		var hash [passwordLen]byte
		var user U
		var loaded bool
		if len(password) == passwordLen {
			hash = [passwordLen]byte(password)
			user, loaded = s.users.Load()[hash]
		}
		if !loaded {
			done = true // fallback takes ownership, including the cached prologue
			s.sessionAccess.Unlock()
			return nil, ErrAuthentication
		}
		handle = &sessionHandle[U]{user: user, password: hash, epoch: s.epoch, conn: conn}
		s.active[handle] = struct{}{}
		if s.byPassword[hash] == nil {
			s.byPassword[hash] = make(map[*sessionHandle[U]]struct{})
		}
		s.byPassword[hash][handle] = struct{}{}
		if s.byUser[user] == nil {
			s.byUser[user] = make(map[*sessionHandle[U]]struct{})
		}
		s.byUser[user][handle] = struct{}{}
		s.sessionAccess.Unlock()
		return auth.ContextWithUser(ctx, user), nil
	}, func(serving *session) bool {
		s.sessionAccess.Lock()
		defer s.sessionAccess.Unlock()
		if ctx.Err() != nil || handle.revoked {
			return false
		}
		handle.sess = serving
		return true
	})
}

func (s *MultiService[U]) removeLocked(h *sessionHandle[U]) {
	delete(s.active, h)
	delete(s.byPassword[h.password], h)
	if len(s.byPassword[h.password]) == 0 {
		delete(s.byPassword, h.password)
	}
	delete(s.byUser[h.user], h)
	if len(s.byUser[h.user]) == 0 {
		delete(s.byUser, h.user)
	}
}

// Snapshot the closer while holding sessionAccess. After unlocking, no
// closing goroutine needs to inspect the handle or race session attachment.
func (s *MultiService[U]) revokeLocked(h *sessionHandle[U]) io.Closer {
	h.revoked = true
	s.removeLocked(h)
	if h.sess != nil {
		return h.sess
	}
	return h.conn
}

func closeRevoked(closing []io.Closer) {
	for _, closer := range closing {
		go closer.Close()
	}
}

// RevokeUsers atomically removes the specified users from the authentication table
// and asynchronously disconnects all their active, idle, and padding-read parent sessions.
func (s *MultiService[U]) RevokeUsers(users ...U) int {
	if len(users) == 0 {
		return 0
	}
	s.sessionAccess.Lock()
	revokeSet := make(map[U]struct{}, len(users))
	for _, user := range users {
		revokeSet[user] = struct{}{}
	}
	current := s.users.Load()
	nextMap := make(map[[passwordLen]byte]U, len(current))
	for hash, user := range current {
		if _, revoked := revokeSet[user]; !revoked {
			nextMap[hash] = user
		}
	}
	s.epoch++
	s.users.Store(nextMap)
	var closing []io.Closer
	for user := range revokeSet {
		for h := range s.byUser[user] {
			closing = append(closing, s.revokeLocked(h))
		}
	}
	s.sessionAccess.Unlock()
	closeRevoked(closing)
	return len(closing)
}

// CloseUserSessions disconnects the specified users without removing their
// credentials. It returns the number of parent sessions selected for closure.
func (s *MultiService[U]) CloseUserSessions(users ...U) int {
	var closing []io.Closer
	s.sessionAccess.Lock()
	for _, user := range users {
		for h := range s.byUser[user] {
			closing = append(closing, s.revokeLocked(h))
		}
	}
	s.sessionAccess.Unlock()
	closeRevoked(closing)
	return len(closing)
}

// Close asynchronously disconnects all currently registered parent sessions.
func (s *MultiService[U]) Close() error {
	s.sessionAccess.Lock()
	closing := make([]io.Closer, 0, len(s.active))
	for h := range s.active {
		closing = append(closing, s.revokeLocked(h))
	}
	s.sessionAccess.Unlock()
	closeRevoked(closing)
	return nil
}
