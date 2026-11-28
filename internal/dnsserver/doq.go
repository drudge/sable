package dnsserver

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime/debug"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// doqALPN is the ALPN token RFC 9250 registers for DNS-over-QUIC. A QUIC
// handshake that does not offer it is rejected before any DNS data is read.
const doqALPN = "doq"

// RFC 9250 section 4.3 application error codes. Every abnormal connection
// close carries one so clients can distinguish a protocol violation from an
// overloaded or failing server.
const (
	doqNoError          quic.ApplicationErrorCode = 0x0
	doqInternalError    quic.ApplicationErrorCode = 0x1
	doqProtocolError    quic.ApplicationErrorCode = 0x2
	doqRequestCancelled quic.ApplicationErrorCode = 0x3
	doqExcessiveLoad    quic.ApplicationErrorCode = 0x4
	doqUnspecifiedError quic.ApplicationErrorCode = 0x5
)

const (
	doqHandshakeTimeout   = 5 * time.Second
	doqIdleTimeout        = 30 * time.Second
	doqStreamTimeout      = 10 * time.Second
	doqMaxIncomingStreams = 512
	doqMaxMessageBytes    = 65_535
	// doqMaxConnectionsPerClient keeps one address from holding every slot
	// in the shared connection cap. A resolver behind NAT opens a handful.
	doqMaxConnectionsPerClient = 32
)

// doqServer serves RFC 9250 DNS-over-QUIC. Each query arrives on its own
// bidirectional stream carrying a two-octet length prefix, exactly like DNS
// over TCP, and the response is written back on the same stream.
type doqServer struct {
	handler   dns.Handler
	logger    *slog.Logger
	transport *quic.Transport
	listener  *quic.Listener
	packets   net.PacketConn
	tsig      dns.TsigProvider
	// slots caps open connections. It is shared with the group's other DoQ
	// listeners; nil means no cap, which only tests use.
	slots connectionSlots

	connections sync.WaitGroup
	closeOnce   sync.Once

	// live tracks accepted connections so shutdown can close them. Closing the
	// QUIC listener stops new handshakes but leaves established connections
	// running until they idle out, which is far longer than a controlled
	// shutdown should wait.
	liveMu sync.Mutex
	live   map[*quic.Conn]struct{}
	// perClient counts live connections by remote address.
	perClient map[netip.Addr]int
	closed    bool

	// acceptDone closes once serve has drained the accept queue. Close waits
	// for it so connections still queued at shutdown are refused while the
	// socket can carry their CONNECTION_CLOSE; otherwise the peer waits out
	// the idle timeout. It stays nil until serve starts.
	acceptDone chan struct{}
}

func newDoQServer(
	handler dns.Handler,
	logger *slog.Logger,
	transport *quic.Transport,
	listener *quic.Listener,
	packets net.PacketConn,
) *doqServer {
	return &doqServer{
		handler:   handler,
		logger:    logger,
		transport: transport,
		listener:  listener,
		packets:   packets,
		tsig:      tsigProvider(handler),
		live:      make(map[*quic.Conn]struct{}),
		perClient: make(map[netip.Addr]int),
	}
}

// doqClientAddress is the remote address a connection counts against.
func doqClientAddress(connection *quic.Conn) netip.Addr {
	if address, ok := connection.RemoteAddr().(*net.UDPAddr); ok {
		if parsed, ok := netip.AddrFromSlice(address.IP); ok {
			return parsed.Unmap()
		}
	}
	return netip.Addr{}
}

// errDoQClientBusy refuses a connection from an address that already holds
// doqMaxConnectionsPerClient.
var errDoQClientBusy = errors.New("too many connections from this client")

// track registers an accepted connection. It refuses one once the server is
// closing, so a connection still in the accept queue is torn down at once, and
// one from an address that already holds its share of connections.
func (server *doqServer) track(connection *quic.Conn, client netip.Addr) error {
	server.liveMu.Lock()
	defer server.liveMu.Unlock()

	if server.closed {
		return net.ErrClosed
	}
	if server.perClient[client] >= doqMaxConnectionsPerClient {
		return errDoQClientBusy
	}
	server.perClient[client]++
	server.live[connection] = struct{}{}
	return nil
}

func (server *doqServer) untrack(connection *quic.Conn, client netip.Addr) {
	server.liveMu.Lock()
	defer server.liveMu.Unlock()

	if _, found := server.live[connection]; !found {
		return
	}
	delete(server.live, connection)
	if server.perClient[client]--; server.perClient[client] <= 0 {
		delete(server.perClient, client)
	}
}

func (server *doqServer) closeLiveConnections() {
	server.liveMu.Lock()
	connections := make([]*quic.Conn, 0, len(server.live))
	for connection := range server.live {
		connections = append(connections, connection)
	}
	server.closed = true
	server.liveMu.Unlock()

	for _, connection := range connections {
		_ = connection.CloseWithError(doqNoError, "server shutting down")
	}
}

func doqQUICConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout: doqHandshakeTimeout,
		MaxIdleTimeout:       doqIdleTimeout,
		MaxIncomingStreams:   doqMaxIncomingStreams,
		// RFC 9250 section 5.2 forbids unidirectional streams for DNS
		// payloads, so none are granted to the peer.
		MaxIncomingUniStreams: -1,
		Allow0RTT:             false,
	}
}

// serve accepts connections until the listener is closed. It mirrors the
// blocking contract of dns.Server.ActivateAndServe and http.Server.ServeTLS.
func (server *doqServer) serve() error {
	acceptDone := make(chan struct{})
	server.liveMu.Lock()
	server.acceptDone = acceptDone
	server.liveMu.Unlock()

	for {
		connection, err := server.listener.Accept(context.Background())
		if err != nil {
			close(acceptDone)
			server.connections.Wait()
			return err
		}
		if server.slots != nil && !server.slots.tryAcquire() {
			_ = connection.CloseWithError(doqExcessiveLoad, "too many connections")
			continue
		}
		client := doqClientAddress(connection)
		if err := server.track(connection, client); err != nil {
			server.releaseSlot()
			if errors.Is(err, errDoQClientBusy) {
				_ = connection.CloseWithError(doqExcessiveLoad, err.Error())
			} else {
				_ = connection.CloseWithError(doqNoError, "server shutting down")
			}
			continue
		}
		server.connections.Add(1)
		go func() {
			defer server.connections.Done()
			defer server.releaseSlot()
			server.serveConnection(connection, client)
		}()
	}
}

func (server *doqServer) releaseSlot() {
	if server.slots != nil {
		server.slots.release()
	}
}

func (server *doqServer) serveConnection(connection *quic.Conn, client netip.Addr) {
	var streams sync.WaitGroup
	defer func() {
		streams.Wait()
		server.untrack(connection, client)
		_ = connection.CloseWithError(doqNoError, "")
	}()
	for {
		stream, err := connection.AcceptStream(context.Background())
		if err != nil {
			return
		}
		streams.Add(1)
		go func() {
			defer streams.Done()
			server.serveStream(connection, stream)
		}()
	}
}

func (server *doqServer) serveStream(connection *quic.Conn, stream *quic.Stream) {
	defer stream.Close()
	// Each stream runs on its own goroutine, so a panic here would take down
	// the whole process rather than one query.
	defer func() {
		if value := recover(); value != nil {
			server.logger.Error(
				"DoQ stream panicked",
				"client", connection.RemoteAddr().String(),
				"panic", fmt.Sprint(value),
				"stack", string(debug.Stack()),
			)
		}
	}()
	_ = stream.SetDeadline(time.Now().Add(doqStreamTimeout))

	wire, err := readDoQMessage(stream)
	if err != nil {
		server.abort(connection, doqProtocolError, "read DoQ query", err)
		return
	}
	request := new(dns.Msg)
	if err := request.Unpack(wire); err != nil {
		server.abort(connection, doqProtocolError, "unpack DoQ query", err)
		return
	}
	action, reply := screenRequest(wire)
	if reply != nil {
		writer := newDoQResponseWriter(connection, stream, nil)
		_ = writer.WriteMsg(reply)
		return
	}
	if action != dns.MsgAccept {
		// dns.Server sends nothing back for a message that is not a request,
		// since any reply could be used to reflect traffic.
		return
	}
	if hasEDNSTCPKeepalive(request) {
		// RFC 9250 section 5.5.2 makes edns-tcp-keepalive a fatal error on
		// DoQ because the option is specific to TCP connection management.
		server.abort(connection, doqProtocolError, "reject DoQ query", errors.New("edns-tcp-keepalive is not allowed over DoQ"))
		return
	}

	writer := newDoQResponseWriter(connection, stream, server.tsig)
	if signature := request.IsTsig(); signature != nil {
		writer.requestMAC = signature.MAC
		writer.tsigStatus = errors.New("TSIG verification is unavailable")
		if server.tsig != nil {
			writer.tsigStatus = dns.TsigVerifyWithProvider(wire, server.tsig, "", false)
		}
	}
	server.handler.ServeDNS(writer, request)
	if writer.err != nil {
		server.logger.Warn(
			"DoQ response write failed",
			"client", connection.RemoteAddr().String(),
			"error", writer.err,
		)
	}
}

// abort tears the whole connection down. RFC 9250 treats a malformed length
// prefix, an unparsable message, or a forbidden EDNS option as fatal for the
// connection rather than for the individual stream.
func (server *doqServer) abort(connection *quic.Conn, code quic.ApplicationErrorCode, message string, cause error) {
	if errors.Is(cause, io.EOF) || errors.Is(cause, context.Canceled) {
		// The peer closed the stream without sending a query, or the
		// connection went away first. Neither is a protocol violation.
		return
	}
	description := message
	if cause != nil {
		description = fmt.Sprintf("%s: %s", message, cause)
	}
	server.logger.Debug("DoQ connection aborted", "client", connection.RemoteAddr().String(), "reason", description)
	_ = connection.CloseWithError(code, description)
}

func (server *doqServer) Close() error {
	var err error
	server.closeOnce.Do(func() {
		// Closing the listener waits for in-flight handshakes, after which
		// Accept only drains the connections already queued.
		listenerErr := server.listener.Close()
		server.closeLiveConnections()
		server.liveMu.Lock()
		acceptDone := server.acceptDone
		server.liveMu.Unlock()
		if acceptDone != nil {
			<-acceptDone
		}
		err = errors.Join(listenerErr, server.transport.Close(), server.packets.Close())
	})
	return err
}

func (server *doqServer) shutdown(ctx context.Context) error {
	err := server.Close()
	done := make(chan struct{})
	go func() {
		server.connections.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		return errors.Join(err, ctx.Err())
	}
	return err
}

func readDoQMessage(stream io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(stream, header[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint16(header[:])
	if length == 0 {
		return nil, errors.New("DoQ message length is zero")
	}
	// Grow the buffer as bytes arrive rather than allocating the whole
	// declared length up front: a peer can open hundreds of streams that each
	// claim 64 KiB and then send nothing.
	var wire bytes.Buffer
	if _, err := io.CopyN(&wire, stream, int64(length)); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return wire.Bytes(), nil
}

func hasEDNSTCPKeepalive(message *dns.Msg) bool {
	opt := message.IsEdns0()
	if opt == nil {
		return false
	}
	for _, option := range opt.Option {
		if option.Option() == dns.EDNS0TCPKEEPALIVE {
			return true
		}
	}
	return false
}

type doqResponseWriter struct {
	connection     *quic.Conn
	stream         *quic.Stream
	tsig           dns.TsigProvider
	requestMAC     string
	tsigStatus     error
	tsigTimersOnly bool
	err            error
}

func newDoQResponseWriter(connection *quic.Conn, stream *quic.Stream, provider dns.TsigProvider) *doqResponseWriter {
	return &doqResponseWriter{connection: connection, stream: stream, tsig: provider}
}

func (writer *doqResponseWriter) LocalAddr() net.Addr { return writer.connection.LocalAddr() }

// carriesWholeMessages tells writeResponse never to truncate: RFC 9250 frames
// each message on its own stream, like TCP.
func (*doqResponseWriter) carriesWholeMessages()        {}
func (writer *doqResponseWriter) RemoteAddr() net.Addr  { return writer.connection.RemoteAddr() }
func (writer *doqResponseWriter) QueryProtocol() string { return "QUIC" }

func (writer *doqResponseWriter) WriteMsg(message *dns.Msg) error {
	var (
		wire []byte
		err  error
	)
	if signature := message.IsTsig(); signature != nil && writer.tsig != nil {
		wire, _, err = dns.TsigGenerateWithProvider(message, writer.tsig, writer.requestMAC, writer.tsigTimersOnly)
	} else {
		wire, err = message.Pack()
	}
	if err != nil {
		writer.err = err
		return err
	}
	_, err = writer.Write(wire)
	return err
}

func (writer *doqResponseWriter) Write(wire []byte) (int, error) {
	if len(wire) > doqMaxMessageBytes {
		writer.err = errors.New("DNS response exceeds the DoQ message limit")
		return 0, writer.err
	}
	framed := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(wire)))
	copy(framed[2:], wire)
	written, err := writer.stream.Write(framed)
	if err != nil {
		writer.err = err
	}
	return max(written-2, 0), err
}

func (writer *doqResponseWriter) Close() error             { return writer.stream.Close() }
func (writer *doqResponseWriter) TsigStatus() error        { return writer.tsigStatus }
func (writer *doqResponseWriter) TsigTimersOnly(only bool) { writer.tsigTimersOnly = only }
func (writer *doqResponseWriter) Hijack()                  {}
