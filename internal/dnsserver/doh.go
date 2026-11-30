package dnsserver

import (
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"

	"github.com/miekg/dns"
)

const (
	dohPath        = "/dns-query"
	dohContentType = "application/dns-message"
	dohMaximumSize = 65_535
)

func NewDoHHandler(handler dns.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle(dohPath, &dohHandler{dnsHandler: handler})
	return mux
}

type dohHandler struct {
	dnsHandler dns.Handler
}

func (handler *dohHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	wire, err := readDoHRequest(writer, request)
	if err != nil {
		writeDoHError(writer, err)
		return
	}
	// A body that does not parse is an HTTP-level error. One that parses but
	// fails the header check gets the DNS reply any other listener would send.
	message := new(dns.Msg)
	if err := message.Unpack(wire); err != nil {
		http.Error(writer, "invalid DNS message", http.StatusBadRequest)
		return
	}
	action, reply := screenRequest(wire)
	if reply != nil {
		packed, err := reply.Pack()
		if err != nil {
			http.Error(writer, "invalid DNS message", http.StatusBadRequest)
			return
		}
		writeDoHMessage(writer, packed, "no-store")
		return
	}
	if action != dns.MsgAccept {
		http.Error(writer, "DNS message is not a request", http.StatusBadRequest)
		return
	}

	response := newDoHResponseWriter(request)
	if message.IsTsig() != nil {
		// Nothing on this path verifies a TSIG MAC, so a signed request must
		// read as unverified. Zone transfers, NOTIFY, and dynamic updates
		// then refuse it the same way they refuse a bad MAC on any listener.
		response.tsigStatus = errDoHTSIG
	}
	handler.dnsHandler.ServeDNS(response, message)
	packed, err := response.pack()
	if err != nil {
		http.Error(writer, "DNS handler did not produce a valid response", http.StatusInternalServerError)
		return
	}
	// DNS answers depend on the source client; shared HTTP caches must not reuse them.
	writeDoHMessage(writer, packed, response.httpCacheControl())
}

func writeDoHMessage(writer http.ResponseWriter, packed []byte, cacheControl string) {
	writer.Header().Set("Content-Type", dohContentType)
	writer.Header().Set("Cache-Control", cacheControl)
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(packed)
}

var (
	errDoHMethod      = errors.New("DNS-over-HTTPS requires GET or POST")
	errDoHContentType = errors.New("DNS-over-HTTPS POST requires application/dns-message")
	errDoHMissingData = errors.New("DNS-over-HTTPS GET requires the dns query parameter")
	errDoHTSIG        = errors.New("TSIG is not verified over DNS-over-HTTPS")
)

func readDoHRequest(writer http.ResponseWriter, request *http.Request) ([]byte, error) {
	switch request.Method {
	case http.MethodGet:
		encoded := request.URL.Query().Get("dns")
		if encoded == "" {
			return nil, errDoHMissingData
		}
		wire, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil || len(wire) > dohMaximumSize {
			return nil, errors.New("invalid DNS-over-HTTPS query parameter")
		}
		return wire, nil
	case http.MethodPost:
		mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
		if err != nil || mediaType != dohContentType {
			return nil, errDoHContentType
		}
		request.Body = http.MaxBytesReader(writer, request.Body, dohMaximumSize)
		wire, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, errors.New("invalid DNS-over-HTTPS request body")
		}
		return wire, nil
	default:
		return nil, errDoHMethod
	}
}

func writeDoHError(writer http.ResponseWriter, err error) {
	status := http.StatusBadRequest
	if errors.Is(err, errDoHMethod) {
		writer.Header().Set("Allow", "GET, POST")
		status = http.StatusMethodNotAllowed
	} else if errors.Is(err, errDoHContentType) {
		status = http.StatusUnsupportedMediaType
	}
	http.Error(writer, err.Error(), status)
}

type dohResponseWriter struct {
	localAddress  net.Addr
	remoteAddress net.Addr
	message       *dns.Msg
	wire          []byte
	tsigStatus    error
}

func newDoHResponseWriter(request *http.Request) *dohResponseWriter {
	localAddress, _ := request.Context().Value(http.LocalAddrContextKey).(net.Addr)
	return &dohResponseWriter{
		localAddress:  localAddress,
		remoteAddress: parseRemoteAddress(request.RemoteAddr),
	}
}

func (writer *dohResponseWriter) LocalAddr() net.Addr  { return writer.localAddress }
func (writer *dohResponseWriter) RemoteAddr() net.Addr { return writer.remoteAddress }

// WriteMsg packs the response straight away, so the writer never needs its own
// copy of it. The message is kept only to work out the HTTP cache lifetime.
func (writer *dohResponseWriter) WriteMsg(message *dns.Msg) error {
	wire, err := message.Pack()
	if err != nil {
		writer.message, writer.wire = nil, nil
		return err
	}
	writer.message, writer.wire = message, wire
	return nil
}

func (writer *dohResponseWriter) Write(wire []byte) (int, error) {
	writer.wire = append(writer.wire[:0], wire...)
	writer.message = nil
	return len(wire), nil
}

func (writer *dohResponseWriter) Close() error          { return nil }
func (writer *dohResponseWriter) TsigStatus() error     { return writer.tsigStatus }
func (writer *dohResponseWriter) TsigTimersOnly(bool)   {}
func (writer *dohResponseWriter) Hijack()               {}
func (writer *dohResponseWriter) QueryProtocol() string { return "HTTPS" }

func (writer *dohResponseWriter) pack() ([]byte, error) {
	if len(writer.wire) == 0 {
		return nil, errors.New("empty DNS response")
	}
	return writer.wire, nil
}

func (writer *dohResponseWriter) httpCacheControl() string {
	if writer.message != nil {
		// responseTTL rewrites a negative answer's TTLs as it works them out,
		// and the handler has already given this message to the query log,
		// which reads it on another goroutine. It works on a copy.
		if ttl, cacheable := responseTTL(writer.message.Copy()); cacheable {
			return "private, max-age=" + strconv.FormatUint(uint64(ttl), 10)
		}
	}
	return "no-store"
}

func isDoHWriter(writer dns.ResponseWriter) bool {
	_, ok := writer.(*dohResponseWriter)
	return ok
}

func parseRemoteAddress(address string) net.Addr {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return &net.IPAddr{IP: net.ParseIP(address)}
	}
	portNumber, _ := strconv.Atoi(port)
	return &net.TCPAddr{IP: net.ParseIP(host), Port: portNumber}
}
