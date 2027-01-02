package sftp

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"github.com/mythicalltd/featherwings/internal/metrics"
	"io"
	"net"
	"net/netip"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ed25519"
	"golang.org/x/crypto/ssh"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/internal/network"
	"github.com/mythicalltd/featherwings/remote"
	"github.com/mythicalltd/featherwings/server"
	"github.com/mythicalltd/featherwings/server/filesystem"
)

// Usernames all follow the same format, so don't even bother hitting the API if the username is not
// at least in the expected format. This is very basic protection against random bots finding the SFTP
// server and sending a flood of usernames.
var validUsernameRegexp = regexp.MustCompile(`^(?i)(.+)\.([a-z0-9]{8})$`)

// maxUsernameLength is the longest username that is checked. Anything longer is
// refused and only the start of it is logged.
const maxUsernameLength = 256

// connectionLimits are the limits applied to connections.
type connectionLimits struct {
	// handshakeTimeout is the amount of time a connection has to complete the
	// handshake and authenticate.
	handshakeTimeout time.Duration
	// maxPending is the maximum number of connections that may be handshaking
	// at once.
	maxPending int
	// maxPendingPerIP is the maximum number of connections from a single IP
	// address, or IPv6 /64 network, that may be handshaking at once.
	maxPendingPerIP int
	// maxPerUser is the maximum number of authenticated connections a single
	// user may have open at once.
	maxPerUser int
}

// defaultLimits are the connection limits used by the SFTP server. The time
// allowed to authenticate matches the default LoginGraceTime of OpenSSH.
var defaultLimits = connectionLimits{
	handshakeTimeout: 2 * time.Minute,
	maxPending:       128,
	maxPendingPerIP:  16,
	maxPerUser:       32,
}

//goland:noinspection GoNameStartsWithPackageName
type SFTPServer struct {
	manager  *server.Manager
	BasePath string
	ReadOnly bool
	Listen   string
	// MaxConnections is the maximum number of connections that may be open at
	// once, or zero for no limit.
	MaxConnections int

	limits   connectionLimits
	pending  connectionCounter
	sessions connectionCounter
	// Dropped connections are logged separately for each reason, so that one
	// reason does not hide the other.
	droppedPending droppedLog
	droppedUser    droppedLog
}

// connectionCounter counts open connections in total and by a key, such as the
// address or the user they belong to.
type connectionCounter struct {
	mu    sync.Mutex
	total int
	byKey map[string]int
}

// acquire counts a new connection for the key, returning false if that would
// exceed either limit. A limit of zero is not enforced.
func (cc *connectionCounter) acquire(key string, maxTotal int, maxPerKey int) bool {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if cc.byKey == nil {
		cc.byKey = make(map[string]int)
	}
	if (maxTotal > 0 && cc.total >= maxTotal) || (maxPerKey > 0 && cc.byKey[key] >= maxPerKey) {
		return false
	}
	cc.total++
	cc.byKey[key]++
	return true
}

func (cc *connectionCounter) release(key string) {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	cc.total--
	if cc.byKey[key] <= 1 {
		delete(cc.byKey, key)
	} else {
		cc.byKey[key]--
	}
}

// droppedLog limits how often dropped connections are logged.
type droppedLog struct {
	mu    sync.Mutex
	last  time.Time
	count int
}

func (d *droppedLog) log(message string, key string) {
	d.mu.Lock()
	d.count++
	if time.Since(d.last) < time.Second*10 {
		d.mu.Unlock()
		return
	}
	count := d.count
	d.count = 0
	d.last = time.Now()
	d.mu.Unlock()
	log.WithField("key", key).WithField("dropped", count).Warn("sftp: " + message)
}

// connectionKey returns the key used to limit connections from the address. All
// of the addresses in an IPv6 /64 network belong to the same user, so they share
// a key.
func connectionKey(addr net.Addr) string {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	ip = ip.Unmap().WithZone("")
	if ip.Is6() {
		if p, err := ip.Prefix(64); err == nil {
			return p.String()
		}
	}
	return ip.String()
}

func New(m *server.Manager) *SFTPServer {
	cfg := config.Get().System
	return &SFTPServer{
		manager:  m,
		BasePath: cfg.Data,
		ReadOnly: cfg.Sftp.ReadOnly,
		Listen:   cfg.Sftp.Address + ":" + strconv.Itoa(cfg.Sftp.Port),
		limits:   configuredLimits(cfg.Sftp),
	}
}

// configuredLimits returns the default connection limits with any overrides
// from the configuration applied.
func configuredLimits(cfg config.SftpConfiguration) connectionLimits {
	limits := defaultLimits
	if cfg.MaxConnectionsPerUser > 0 {
		limits.maxPerUser = cfg.MaxConnectionsPerUser
	}
	if cfg.MaxAuthenticatingConnectionsPerIP > 0 {
		limits.maxPendingPerIP = cfg.MaxAuthenticatingConnectionsPerIP
		// Every connection may come from the address of a proxy, so the limit for
		// all addresses must allow at least as many.
		limits.maxPending = max(limits.maxPending, limits.maxPendingPerIP)
	}
	return limits
}

// Run starts the SFTP server and add a persistent listener to handle inbound
// SFTP connections. This will automatically generate an ED25519 key if one does
// not already exist on the system for host key verification purposes.
func (c *SFTPServer) Run() error {
	if _, err := os.Stat(c.PrivateKeyPath()); os.IsNotExist(err) {
		if err := c.generateED25519PrivateKey(); err != nil {
			return err
		}
	} else if err != nil {
		return errors.Wrap(err, "sftp: could not stat private key file")
	}
	pb, err := os.ReadFile(c.PrivateKeyPath())
	if err != nil {
		return errors.Wrap(err, "sftp: could not read private key file")
	}
	private, err := ssh.ParsePrivateKey(pb)
	if err != nil {
		return err
	}

	conf := &ssh.ServerConfig{
		Config: ssh.Config{
			KeyExchanges: []string{
				"curve25519-sha256", "curve25519-sha256@libssh.org",
				"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
				"diffie-hellman-group14-sha256",
			},
			Ciphers: []string{
				"aes128-gcm@openssh.com",
				"chacha20-poly1305@openssh.com",
				"aes128-ctr", "aes192-ctr", "aes256-ctr",
			},
			MACs: []string{
				"hmac-sha2-256-etm@openssh.com", "hmac-sha2-256",
			},
		},
		NoClientAuth: false,
		MaxAuthTries: 6,
		PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			return c.makeCredentialsRequest(conn, remote.SftpAuthPassword, string(password))
		},
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			return c.makeCredentialsRequest(conn, remote.SftpAuthPublicKey, string(ssh.MarshalAuthorizedKey(key)))
		},
	}
	conf.AddHostKey(private)

	listener, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return err
	}
	if c.MaxConnections > 0 {
		listener = network.LimitListener(listener, c.MaxConnections, "sftp")
	}

	metrics.SetSFTPListening(true)
	defer metrics.SetSFTPListening(false)

	public := string(ssh.MarshalAuthorizedKey(private.PublicKey()))
	log.WithField("listen", c.Listen).WithField("public_key", strings.Trim(public, "\n")).Info("sftp server listening for connections")

	return c.serve(listener, conf)
}

// serve accepts connections on the listener until it is closed.
func (c *SFTPServer) serve(listener net.Listener, conf *ssh.ServerConfig) error {
	var delay time.Duration
	for {
		conn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Accept fails immediately while the process is out of file descriptors,
			// so back off rather than spinning on it.
			if delay == 0 {
				delay = 5 * time.Millisecond
			} else {
				delay *= 2
			}
			if delay > time.Second {
				delay = time.Second
			}
			log.WithField("error", err).WithField("retry_in", delay).Error("sftp: failed to accept connection")
			time.Sleep(delay)
			continue
		}
		delay = 0

		key := connectionKey(conn.RemoteAddr())
		if !c.pending.acquire(key, c.limits.maxPending, c.limits.maxPendingPerIP) {
			c.droppedPending.log("too many unauthenticated connections, dropping connections", key)
			_ = conn.Close()
			continue
		}

		go func(conn net.Conn, key string) {
			defer conn.Close()
			sconn, chans, reqs, err := handshake(conn, conf, c.limits.handshakeTimeout)
			c.pending.release(key)
			if err != nil {
				logHandshakeFailure(err, conn.RemoteAddr().String())
				return
			}
			user := sessionKey(sconn)
			if !c.sessions.acquire(user, 0, c.limits.maxPerUser) {
				c.droppedUser.log("too many connections for user, dropping connections", user)
				_ = sconn.Close()
				return
			}
			defer c.sessions.release(user)
			metrics.SFTPSessions.Inc()
			defer metrics.SFTPSessions.Dec()
			if err := c.handle(sconn, chans, reqs); err != nil {
				log.WithField("error", err).WithField("ip", conn.RemoteAddr().String()).Error("sftp: failed to accept inbound connection")
			}
		}(conn, key)
	}
}

// sessionKey returns the key used to limit the connections of a user, which is
// the user and server the Panel authenticated.
func sessionKey(sconn *ssh.ServerConn) string {
	if sconn.Permissions != nil {
		if user := sconn.Permissions.Extensions["user"]; user != "" {
			return user + ":" + sconn.Permissions.Extensions["uuid"]
		}
	}
	return strings.ToLower(sconn.User())
}

// logHandshakeFailure logs a connection that did not complete the SSH handshake.
//
// A peer that simply closes the connection (io.EOF) is what a TCP port check,
// a load balancer health probe or a port scanner does. That is not an error of
// this daemon, and logging it at error level every minute buries the failures
// that matter (bad protocol, failed key exchange, timeouts), so it is only
// logged at debug level.
func logHandshakeFailure(err error, ip string) {
	entry := log.WithField("error", err).WithField("ip", ip)
	if errors.Is(err, io.EOF) {
		entry.Debug("sftp: connection closed before the handshake completed")
		return
	}
	entry.Error("sftp: failed to accept inbound connection")
}

// handshake performs the SSH handshake, including authentication, on the
// connection. The connection is closed if this does not complete in time.
func handshake(conn net.Conn, config *ssh.ServerConfig, timeout time.Duration) (*ssh.ServerConn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, nil, nil, errors.WithStack(err)
	}
	sconn, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return nil, nil, nil, errors.WithStack(err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = sconn.Close()
		return nil, nil, nil, errors.WithStack(err)
	}
	return sconn, chans, reqs, nil
}

// AcceptInbound handles an inbound connection to the instance and determines if we should
// serve the request or not.
func (c *SFTPServer) AcceptInbound(conn net.Conn, config *ssh.ServerConfig) error {
	// Before beginning a handshake must be performed on the incoming net.Conn
	sconn, chans, reqs, err := handshake(conn, config, defaultLimits.handshakeTimeout)
	if err != nil {
		return err
	}
	return c.handle(sconn, chans, reqs)
}

// maxChannelsPerConnection limits the channels that may be open at once on one
// connection. It is the default MaxSessions of OpenSSH.
const maxChannelsPerConnection = 10

// authenticatedAt returns when the credentials of the connection were checked.
func authenticatedAt(sconn *ssh.ServerConn) time.Time {
	if ns, err := strconv.ParseInt(sconn.Permissions.Extensions["auth_at"], 10, 64); err == nil && ns > 0 {
		return time.Unix(0, ns)
	}
	return time.Now()
}

// connectionServer returns the server the connection was authenticated for, or
// nil when it is not on this node.
func (c *SFTPServer) connectionServer(sconn *ssh.ServerConn) *server.Server {
	if c.manager == nil || sconn.Permissions == nil {
		return nil
	}
	srv, _ := c.manager.Get(sconn.Permissions.Extensions["uuid"])
	return srv
}

// handle serves the channels of an authenticated connection.
func (c *SFTPServer) handle(sconn *ssh.ServerConn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request) error {
	defer sconn.Close()
	go ssh.DiscardRequests(reqs)

	// Tracks every session goroutine spawned for this connection so that we can
	// wait for them to finish before this function returns. Without this, channels
	// could still be in use after "sconn" is closed by the deferred call above.
	var wg sync.WaitGroup
	defer wg.Wait()

	// The permissions were checked once, when the connection was authenticated,
	// and are used by every channel. Close the whole connection when the user's
	// access is revoked, otherwise the client could open a new channel with them.
	var ctx context.Context
	if srv := c.connectionServer(sconn); srv != nil {
		var ok bool
		if ctx, ok = srv.Sftp().ContextSince(sconn.Permissions.Extensions["user"], authenticatedAt(sconn)); !ok {
			return nil
		}
		done := make(chan struct{})
		defer close(done)
		go func() {
			select {
			case <-ctx.Done():
				_ = sconn.Close()
			case <-done:
			}
		}()
	}

	var open atomic.Int32
	for ch := range chans {
		// If not a session channel we just move on because it's not something we
		// know how to handle at this point.
		if ch.ChannelType() != "session" {
			_ = ch.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}

		srv, ok := c.manager.Get(sconn.Permissions.Extensions["uuid"])
		if !ok || ctx == nil {
			_ = ch.Reject(ssh.ConnectionFailed, "server not found")
			continue
		}
		if ctx.Err() != nil {
			_ = ch.Reject(ssh.Prohibited, "access revoked")
			return nil
		}
		if open.Load() >= maxChannelsPerConnection {
			_ = ch.Reject(ssh.ResourceShortage, "too many open channels")
			continue
		}

		channel, requests, err := ch.Accept()
		if err != nil {
			continue
		}
		open.Add(1)

		// Handle each channel concurrently so a slow or stuck client on one channel
		// (e.g. gvfs holding a session open) can't block the rest of the connection.
		wg.Add(1)
		go func(channel ssh.Channel, requests <-chan *ssh.Request) {
			defer wg.Done()
			defer open.Add(-1)
			c.dispatchSession(ctx, sconn, srv, channel, requests)
		}(channel, requests)
	}

	return nil
}

// dispatchSession handles SSH session channels: SFTP subsystem (file transfer) or an interactive
// shell that mirrors the panel websocket console when the user has control.console.
func (c *SFTPServer) dispatchSession(ctx context.Context, conn *ssh.ServerConn, srv *server.Server, channel ssh.Channel, requests <-chan *ssh.Request) {
	userUUID := conn.Permissions.Extensions["user"]
	ip := conn.RemoteAddr().String()
	perms := splitPermissions(conn.Permissions.Extensions["permissions"])

	// Wait for SFTP/console handlers started from this session so AcceptInbound's
	// WaitGroup does not return (and close sconn) while they are still running.
	var wg sync.WaitGroup
	defer wg.Wait()

	subsysStarted := false
	shellStarted := false

	for req := range requests {
		switch req.Type {
		case "pty-req":
			_ = req.Reply(true, nil)
		case "env":
			_ = req.Reply(true, nil)
		case "subsystem":
			if shellStarted {
				_ = req.Reply(false, nil)
				continue
			}
			if isSftpSubsystem(req.Payload) {
				if subsysStarted {
					_ = req.Reply(false, nil)
					continue
				}
				_ = req.Reply(true, nil)
				subsysStarted = true
				wg.Add(1)
				go func() {
					defer wg.Done()
					if err := c.handleSftp(ctx, conn, srv, channel); err != nil {
						_ = channel.Close()
						log.WithField("error", err).
							WithField("ip", ip).
							Error("sftp: error handling channel")
					}
				}()
				continue
			}
			_ = req.Reply(false, nil)
		case "shell":
			if subsysStarted || shellStarted {
				_ = req.Reply(false, nil)
				continue
			}
			if !config.Get().System.Sftp.AllowConsoleShell && !hasPermission(perms, permissionConsole) {
				_ = req.Reply(false, nil)
				continue
			}
			_ = req.Reply(true, nil)
			shellStarted = true
			wg.Add(1)
			go func() {
				defer wg.Done()
				c.handleConsole(ctx, conn, srv, channel, userUUID, ip, perms)
			}()
			continue
		case "window-change":
			_ = req.Reply(true, nil)
		default:
			_ = req.Reply(false, nil)
		}
	}
}

// handleSftp spins up a SFTP server instance for the authenticated user's server allowing
// them access to the underlying filesystem. The session ends when ctx is canceled.
func (c *SFTPServer) handleSftp(ctx context.Context, conn *ssh.ServerConn, srv *server.Server, channel ssh.Channel) error {
	handler, err := NewHandler(conn, srv)
	if err != nil {
		return errors.WithStackIf(err)
	}

	rs := sftp.NewRequestServer(channel, handler.Handlers())

	// Close the session when access is revoked, and stop waiting for that once
	// the session ends on its own.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			srv.Log().WithField("user", conn.User()).Warn("sftp: terminating active session")
			_ = rs.Close()
		case <-done:
		}
	}()

	err = rs.Serve()
	_ = rs.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}

	return nil
}

// Generates a new ED25519 private key that is used for host authentication when
// a user connects to the SFTP server.
func (c *SFTPServer) generateED25519PrivateKey() error {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return errors.Wrap(err, "sftp: failed to generate ED25519 private key")
	}
	if err := os.MkdirAll(path.Dir(c.PrivateKeyPath()), 0o700); err != nil {
		return errors.Wrap(err, "sftp: could not create internal sftp data directory")
	}
	o, err := os.OpenFile(c.PrivateKeyPath(), os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return errors.WithStack(err)
	}
	defer o.Close()

	b, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return errors.Wrap(err, "sftp: failed to marshal private key into bytes")
	}
	if err := pem.Encode(o, &pem.Block{Type: "PRIVATE KEY", Bytes: b}); err != nil {
		return errors.Wrap(err, "sftp: failed to write ED25519 private key to disk")
	}
	return nil
}

func (c *SFTPServer) makeCredentialsRequest(conn ssh.ConnMetadata, t remote.SftpAuthRequestType, p string) (*ssh.Permissions, error) {
	request := remote.SftpAuthRequest{
		Type:          t,
		User:          conn.User(),
		Pass:          p,
		IP:            conn.RemoteAddr().String(),
		SessionID:     conn.SessionID(),
		ClientVersion: conn.ClientVersion(),
	}

	logger := log.WithFields(log.Fields{"subsystem": "sftp", "method": request.Type, "username": request.User[:min(len(request.User), maxUsernameLength)], "ip": request.IP})
	logger.Debug("validating credentials for SFTP connection")

	if len(request.User) > maxUsernameLength || !validUsernameRegexp.MatchString(request.User) {
		logger.Warn("failed to validate user credentials (invalid format)")
		return nil, &remote.SftpInvalidCredentialsError{}
	}

	if t == remote.SftpAuthPassword && config.Get().System.Sftp.KeyOnly {
		logger.Warn("failed to validate user credentials (password authentication is disabled; only SSH keys are allowed)")
		return nil, &remote.SftpKeyOnlyError{}
	}

	// Taken before asking the Panel, so access that is revoked while it answers
	// counts as revoked after this check.
	authAt := time.Now()
	resp, err := c.manager.Client().ValidateSftpCredentials(context.Background(), request)
	if err != nil {
		if _, ok := err.(*remote.SftpInvalidCredentialsError); ok {
			logger.Warn("failed to validate user credentials (invalid username or password)")
		} else {
			logger.WithField("error", err).Error("encountered an error while trying to validate user credentials")
		}
		return nil, err
	}

	logger.WithField("server", resp.Server).Debug("credentials validated and matched to server instance")
	permissions := ssh.Permissions{
		Extensions: map[string]string{
			"ip":          conn.RemoteAddr().String(),
			"uuid":        resp.Server,
			"user":        resp.User,
			"permissions": strings.Join(resp.Permissions, ","),
			"auth_at":     strconv.FormatInt(authAt.UnixNano(), 10),
		},
	}
	if ignored := filesystem.NormalizeUserIgnorePatterns(resp.IgnoredFiles); len(ignored) > 0 {
		if b, err := json.Marshal(ignored); err == nil {
			permissions.Extensions["ignored_files"] = string(b)
		}
	}

	return &permissions, nil
}

// PrivateKeyPath returns the path the host private key for this server instance.
func (c *SFTPServer) PrivateKeyPath() string {
	return path.Join(c.BasePath, ".sftp/id_ed25519")
}
