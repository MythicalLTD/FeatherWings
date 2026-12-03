package alwaysmotd

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"
)

// MotdServer handles Minecraft protocol connections and serves custom MOTD
type MotdServer struct {
	port       int
	config     *StateConfig
	javaConfig *JavaConfig
	favicon    string
	server     net.Listener
	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	logger     *log.Entry

	slotsOnce sync.Once
	slots     chan struct{}
}

// NewMotdServer creates a new MOTD server instance
func NewMotdServer(port int, config *StateConfig, javaConfig *JavaConfig, favicon string) *MotdServer {
	ctx, cancel := context.WithCancel(context.Background())
	return &MotdServer{
		port:       port,
		config:     config,
		javaConfig: javaConfig,
		favicon:    favicon,
		ctx:        ctx,
		cancel:     cancel,
		logger:     log.WithField("port", port),
	}
}

// Start starts the MOTD server
func (s *MotdServer) Start() error {
	listener, err := net.Listen("tcp", net.JoinHostPort("0.0.0.0", fmt.Sprintf("%d", s.port)))
	if err != nil {
		return errors.Wrapf(err, "failed to listen on port %d", s.port)
	}

	s.server = listener
	s.logger.Info("MOTD server started")

	s.wg.Add(1)
	go s.acceptConnections()

	return nil
}

// acceptConnections accepts incoming connections
func (s *MotdServer) acceptConnections() {
	defer s.wg.Done()

	for {
		select {
		case <-s.ctx.Done():
			return
		default:
			conn, err := s.server.Accept()
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					s.logger.WithError(err).Error("failed to accept connection")
				}
				return
			}

			s.wg.Add(1)
			go s.handleConnection(conn)
		}
	}
}

const (
	// javaMaxPacketLength is the largest packet accepted from a client. The
	// handshake, status, ping and login start packets are all far smaller.
	javaMaxPacketLength = 32 * 1024
	// javaMaxConnections is the most connections handled at once for a port.
	javaMaxConnections = 128
)

var (
	// javaReadTimeout is how long a client may take to send the next data.
	javaReadTimeout = 10 * time.Second
	// javaWriteTimeout is how long a single write to a client may take.
	javaWriteTimeout = 10 * time.Second
	// javaConnectionLifetime is the longest a connection is kept open, not
	// counting the configured response delays.
	javaConnectionLifetime = 30 * time.Second
)

// handleConnection handles a single client connection
func (s *MotdServer) handleConnection(conn net.Conn) {
	defer s.wg.Done()
	defer conn.Close()
	defer func() {
		if r := recover(); r != nil {
			s.logger.WithField("panic", r).Error("recovered from a panic while handling a MOTD connection")
		}
	}()

	if !s.acquireSlot() {
		return
	}
	defer s.releaseSlot()

	lifetime := javaConnectionLifetime
	if s.javaConfig != nil {
		lifetime += time.Duration(max(s.javaConfig.StatusResponseDelay, 0)+max(s.javaConfig.DisconnectDelay, 0)) * time.Millisecond
	}
	closeAt := time.Now().Add(lifetime)

	var buffer []byte
	state := "handshake"
	readBuf := make([]byte, 4096)

	for {
		select {
		case <-s.ctx.Done():
			return
		default:
			// Read data
			deadline := time.Now().Add(javaReadTimeout)
			if deadline.After(closeAt) {
				deadline = closeAt
			}
			_ = conn.SetReadDeadline(deadline)
			n, err := conn.Read(readBuf)
			if err != nil {
				return
			}

			buffer = append(buffer, readBuf[:n]...)

			// Process packets
			for len(buffer) > 0 {
				if !time.Now().Before(closeAt) {
					return
				}
				length, lengthBytes, ok := readVarInt(buffer, 0)
				if !ok {
					// Wait for the rest of the length, unless it can never be valid.
					if len(buffer) >= 5 {
						return
					}
					break
				}

				packetLength := int(length)
				if packetLength < 0 || packetLength > javaMaxPacketLength {
					return
				}
				totalLength := lengthBytes + packetLength

				if len(buffer) < totalLength {
					break
				}

				// Save the full packet before slicing buffer
				fullPacket := make([]byte, totalLength)
				copy(fullPacket, buffer[:totalLength])

				packet := buffer[lengthBytes:totalLength]
				buffer = buffer[totalLength:]

				packetID, idBytes, ok := readVarInt(packet, 0)
				if !ok {
					continue
				}

				// Handle handshake
				if state == "handshake" && packetID == 0x00 {
					if len(packet) > idBytes {
						nextState := packet[len(packet)-1]
						if nextState == 1 {
							state = "status"
						} else {
							state = "login"
						}
					}
				} else if state == "status" && packetID == 0x00 {
					// Status request - send response immediately with status info.
					// Only one status response is sent per connection, after which
					// only the ping is answered.
					if !s.sendStatusResponse(conn, closeAt) {
						return
					}
					state = "ping"
				} else if (state == "status" || state == "ping") && packetID == 0x01 {
					// Ping request - handle based on config
					if s.javaConfig != nil && !s.javaConfig.ShowAsUnhealthy {
						// Respond to ping if configured to show as healthy
						// Send ping response (same data back)
						_ = writeWithTimeout(conn, fullPacket, closeAt)
					}
					// Otherwise don't respond to make server show as unhealthy/trying to connect
					// Not responding to ping makes the client mark it as unhealthy
					// Close connection to indicate server is not actually available
					return
				} else if state == "login" && packetID == 0x00 {
					// Login attempt - send disconnect
					s.sendDisconnect(conn, closeAt)
					return
				}
			}
		}
	}
}

// acquireSlot reserves one of the connections that may be handled at once,
// returning false when all of them are in use.
func (s *MotdServer) acquireSlot() bool {
	s.slotsOnce.Do(func() {
		s.slots = make(chan struct{}, javaMaxConnections)
	})
	select {
	case s.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *MotdServer) releaseSlot() {
	<-s.slots
}

// writeWithTimeout writes b to the connection, giving up after javaWriteTimeout
// or when the connection reaches the end of its lifetime at closeAt.
func writeWithTimeout(conn net.Conn, b []byte, closeAt time.Time) error {
	deadline := time.Now().Add(javaWriteTimeout)
	if deadline.After(closeAt) {
		deadline = closeAt
	}
	_ = conn.SetWriteDeadline(deadline)
	_, err := conn.Write(b)
	return err
}

// wait waits for the given delay, returning false without waiting when the
// delay would end after closeAt, or early when the server is stopped.
func (s *MotdServer) wait(delay time.Duration, closeAt time.Time) bool {
	if delay <= 0 {
		return true
	}
	if time.Now().Add(delay).After(closeAt) {
		return false
	}
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-s.ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// sendStatusResponse sends a status response to the client, returning false
// when the connection should be closed.
func (s *MotdServer) sendStatusResponse(conn net.Conn, closeAt time.Time) bool {
	// Apply status response delay if configured
	if s.javaConfig != nil && s.javaConfig.StatusResponseDelay > 0 {
		if !s.wait(time.Duration(s.javaConfig.StatusResponseDelay)*time.Millisecond, closeAt) {
			return false
		}
	}

	// Use Java-specific description if available, otherwise fall back to regular description
	descToUse := s.config.Description
	if s.config.JavaDescription != nil {
		descToUse = s.config.JavaDescription
	}

	// Parse description - can be string or JSON text component
	description, rawDescription := s.parseDescription(descToUse)

	// Determine protocol version
	protocol := s.config.Protocol
	if s.javaConfig != nil && s.javaConfig.ProtocolVersion > 0 {
		protocol = s.javaConfig.ProtocolVersion
	}

	response := StatusResponse{
		Version: VersionInfo{
			Name:     s.config.Version,
			Protocol: protocol,
		},
		Players: PlayersInfo{
			Max:    s.config.MaxPlayers,
			Online: s.config.OnlinePlayers,
		},
		Description:    description,
		DescriptionRaw: rawDescription,
	}

	// Use favicon if enabled and available
	if s.javaConfig == nil || s.javaConfig.FaviconEnabled {
		if s.favicon != "" {
			response.Favicon = s.favicon
		}
	}

	packet, err := createStatusPacket(response)
	if err != nil {
		s.logger.WithError(err).Error("failed to create status packet")
		return false
	}

	return writeWithTimeout(conn, packet, closeAt) == nil
}

// parseDescription converts description config to DescriptionInfo
// Returns both the DescriptionInfo struct and the raw JSON map for direct use
// Supports:
// 1. Simple string
// 2. Minecraft color codes (e.g., "§4Red text§r\n§aGreen text")
// 3. JSON text component format
func (s *MotdServer) parseDescription(desc interface{}) (DescriptionInfo, interface{}) {
	switch v := desc.(type) {
	case string:
		// Check if it contains Minecraft color codes
		if strings.Contains(v, "§") || strings.Contains(v, "\u00A7") || strings.Contains(v, "\\n") {
			// Parse Minecraft color codes - return raw JSON map for direct use
			parsed := parseMinecraftColorCodes(v)
			return s.parseJSONComponent(parsed), parsed
		}
		// Simple string - convert to text component
		info := DescriptionInfo{Text: v}
		rawJSON := map[string]interface{}{"text": v}
		return info, rawJSON
	case map[string]interface{}:
		// JSON text component format - use raw map directly
		return s.parseJSONComponent(v), v
	default:
		// Fallback to empty
		info := DescriptionInfo{Text: ""}
		rawJSON := map[string]interface{}{"text": ""}
		return info, rawJSON
	}
}

// parseJSONComponent converts a JSON component map to DescriptionInfo
func (s *MotdServer) parseJSONComponent(v map[string]interface{}) DescriptionInfo {
	info := DescriptionInfo{}
	if text, ok := v["text"].(string); ok {
		info.Text = text
	}
	if extra, ok := v["extra"].([]interface{}); ok {
		info.Extra = make([]map[string]interface{}, 0, len(extra))
		for _, item := range extra {
			if itemMap, ok := item.(map[string]interface{}); ok {
				info.Extra = append(info.Extra, itemMap)
			}
		}
	}
	if color, ok := v["color"].(string); ok {
		info.Color = color
	}
	if bold, ok := v["bold"].(bool); ok {
		info.Bold = bold
	}
	if italic, ok := v["italic"].(bool); ok {
		info.Italic = italic
	}
	if underlined, ok := v["underlined"].(bool); ok {
		info.Underlined = underlined
	}
	if strikethrough, ok := v["strikethrough"].(bool); ok {
		info.Strikethrough = strikethrough
	}
	if obfuscated, ok := v["obfuscated"].(bool); ok {
		info.Obfuscated = obfuscated
	}
	return info
}

// sendDisconnect sends a disconnect message to the client
func (s *MotdServer) sendDisconnect(conn net.Conn, closeAt time.Time) {
	var message string

	// Use Java-specific description if available, otherwise fall back to regular description
	descToUse := s.config.Description
	if s.config.JavaDescription != nil {
		descToUse = s.config.JavaDescription
	}

	// Extract text from description (can be string or JSON object)
	switch v := descToUse.(type) {
	case string:
		message = v
	case map[string]interface{}:
		if text, ok := v["text"].(string); ok {
			message = text
		}
		// If it's a JSON component, we could use the full structure, but for disconnect
		// we'll just use the text for simplicity
	}

	if message == "" {
		message = "Server is currently unavailable"
	}

	// Format message based on Java config
	if s.javaConfig != nil {
		message = s.formatDisconnectMessage(message)
	}

	packet, err := createDisconnectPacket(message)
	if err != nil {
		s.logger.WithError(err).Error("failed to create disconnect packet")
		return
	}

	if err := writeWithTimeout(conn, packet, closeAt); err != nil {
		return
	}

	// Apply disconnect delay if configured
	if s.javaConfig != nil && s.javaConfig.DisconnectDelay > 0 {
		s.wait(time.Duration(s.javaConfig.DisconnectDelay)*time.Millisecond, closeAt)
	}
}

// formatDisconnectMessage formats the disconnect message based on Java config
func (s *MotdServer) formatDisconnectMessage(message string) string {
	if s.javaConfig == nil {
		return message
	}

	format := s.javaConfig.DisconnectMessageFormat
	if format == "" {
		format = "normal"
	}

	prefix := s.javaConfig.DisconnectMessagePrefix
	suffix := s.javaConfig.DisconnectMessageSuffix

	var formatted string
	switch format {
	case "bold":
		// Make it bold
		formatted = fmt.Sprintf("%s§l%s§r%s", prefix, message, suffix)
	case "large":
		// Make it bold and add spacing
		formatted = fmt.Sprintf("%s§l%s§r%s", prefix, message, suffix)
		if prefix == "" {
			formatted = "\n" + formatted
		}
		if suffix == "" {
			formatted = formatted + "\n"
		}
	case "normal":
		// Just use prefix/suffix
		formatted = fmt.Sprintf("%s%s%s", prefix, message, suffix)
	default:
		formatted = message
	}

	return formatted
}

// Close stops the MOTD server
func (s *MotdServer) Close() error {
	s.cancel()
	if s.server != nil {
		if err := s.server.Close(); err != nil {
			return err
		}
	}
	s.wg.Wait()
	return nil
}
