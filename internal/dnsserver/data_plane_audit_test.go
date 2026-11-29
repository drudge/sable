package dnsserver

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// sizedResponseWriter records what writeResponse sends, posing as a UDP
// listener so truncation applies unless the writer says otherwise.
type sizedResponseWriter struct {
	written *dns.Msg
}

func (writer *sizedResponseWriter) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 53), Port: 53}
}
func (writer *sizedResponseWriter) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 5353}
}
func (writer *sizedResponseWriter) WriteMsg(message *dns.Msg) error {
	writer.written = message
	return nil
}
func (*sizedResponseWriter) Write([]byte) (int, error) { return 0, nil }
func (*sizedResponseWriter) Close() error              { return nil }
func (*sizedResponseWriter) TsigStatus() error         { return nil }
func (*sizedResponseWriter) TsigTimersOnly(bool)       {}
func (*sizedResponseWriter) Hijack()                   {}

type streamSizedResponseWriter struct{ sizedResponseWriter }

func (*streamSizedResponseWriter) carriesWholeMessages() {}

func bigTXTResponse(request *dns.Msg) *dns.Msg {
	response := new(dns.Msg)
	response.SetReply(request)
	for range 40 {
		response.Answer = append(response.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
			Txt: []string{strings.Repeat("x", 200)},
		})
	}
	return response
}

// DoQ frames whole messages like TCP. Its LocalAddr is a UDP address, which
// used to make writeResponse cut every DoQ answer down to 512 bytes.
func TestWriteResponseNeverTruncatesStreamTransports(t *testing.T) {
	handler := &Handler{}
	request := new(dns.Msg)
	request.SetQuestion("big.example.", dns.TypeTXT)

	udp := &sizedResponseWriter{}
	handler.writeResponse(udp, request, bigTXTResponse(request))
	if !udp.written.Truncated {
		t.Fatal("plain UDP answer was not truncated")
	}

	stream := &streamSizedResponseWriter{}
	handler.writeResponse(stream, request, bigTXTResponse(request))
	if stream.written.Truncated || len(stream.written.Answer) != 40 {
		t.Fatalf("stream answer truncated = %v with %d records", stream.written.Truncated, len(stream.written.Answer))
	}
}

func TestWriteResponseClampsTheClientsUDPSize(t *testing.T) {
	handler := &Handler{}
	request := new(dns.Msg)
	request.SetQuestion("big.example.", dns.TypeTXT)
	request.SetEdns0(65_000, false)
	writer := &sizedResponseWriter{}
	handler.writeResponse(writer, request, bigTXTResponse(request))
	wire, err := writer.written.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if !writer.written.Truncated || len(wire) > maximumDNSUDPSize {
		t.Fatalf("answer is %d bytes, truncated = %v; want at most %d", len(wire), writer.written.Truncated, maximumDNSUDPSize)
	}
}

func TestReadDoQMessageReadsWholeAndRefusesShortStreams(t *testing.T) {
	framed := func(declared int, body []byte) io.Reader {
		var buffer bytes.Buffer
		_ = binary.Write(&buffer, binary.BigEndian, uint16(declared))
		buffer.Write(body)
		return &buffer
	}
	wire, err := readDoQMessage(framed(3, []byte{1, 2, 3}))
	if err != nil || !bytes.Equal(wire, []byte{1, 2, 3}) {
		t.Fatalf("readDoQMessage = %v, %v", wire, err)
	}
	if _, err := readDoQMessage(framed(65_535, []byte{1})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short stream error = %v; want unexpected EOF", err)
	}
}

func TestDoQCapsConnectionsPerClient(t *testing.T) {
	server := &doqServer{live: make(map[*quic.Conn]struct{}), perClient: make(map[netip.Addr]int)}
	busy := netip.MustParseAddr("192.0.2.10")
	connections := make([]*quic.Conn, doqMaxConnectionsPerClient)
	for index := range connections {
		connections[index] = new(quic.Conn)
		if err := server.track(connections[index], busy); err != nil {
			t.Fatalf("connection %d refused: %v", index, err)
		}
	}
	if err := server.track(new(quic.Conn), busy); !errors.Is(err, errDoQClientBusy) {
		t.Fatalf("connection past the cap = %v; want %v", err, errDoQClientBusy)
	}
	if err := server.track(new(quic.Conn), netip.MustParseAddr("192.0.2.11")); err != nil {
		t.Fatalf("another client was refused: %v", err)
	}
	server.untrack(connections[0], busy)
	server.untrack(connections[0], busy) // a second untrack must not free another slot
	if err := server.track(new(quic.Conn), busy); err != nil {
		t.Fatalf("freed slot was not reusable: %v", err)
	}
	if err := server.track(new(quic.Conn), busy); !errors.Is(err, errDoQClientBusy) {
		t.Fatalf("double untrack freed two slots: %v", err)
	}
}

func TestForwarderPoolClosesConnectionsReturnedAfterClose(t *testing.T) {
	pool := newForwarderPool()
	pool.Close()
	client, server := net.Pipe()
	defer server.Close()
	pool.put("192.0.2.53:853", &dns.Conn{Conn: client})
	if len(pool.idle) != 0 {
		t.Fatalf("closed pool kept %d idle endpoints", len(pool.idle))
	}
	if _, err := client.Write([]byte{0}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("connection returned after Close is still open: %v", err)
	}
}

func TestAliasRecordsKeepTheSignedDNAME(t *testing.T) {
	answer, err := dns.NewRR("old.example. 300 IN DNAME new.example.")
	if err != nil {
		t.Fatal(err)
	}
	signature, _ := dns.NewRR("old.example. 300 IN RRSIG DNAME 13 2 300 20270101000000 20260101000000 1 example. AAAA")
	synthesized, _ := dns.NewRR("www.old.example. 300 IN CNAME www.new.example.")
	unrelated, _ := dns.NewRR("other.example. 300 IN DNAME elsewhere.example.")
	response := new(dns.Msg)
	response.Answer = []dns.RR{answer, signature, synthesized, unrelated}

	records := aliasRecords(response, "www.old.example.")
	if len(records) != 3 {
		t.Fatalf("alias records = %v; want DNAME, its RRSIG and the CNAME", records)
	}
	for _, record := range records {
		if record == unrelated {
			t.Fatal("kept a DNAME that does not cover the name")
		}
	}
}

// Transferred TXT data must survive byte for byte: re-joining whitespace
// fields collapsed "a  b" into "a b" and broke RRSIGs on signed secondaries.
func TestZoneRecordsFromRRKeepInnerWhitespace(t *testing.T) {
	record, err := dns.NewRR(`note.example.test. 300 IN TXT "two  spaces" "tab	here"`)
	if err != nil {
		t.Fatal(err)
	}
	records, err := zoneRecordsFromRR(normalizeName("example.test."), []dns.RR{record})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || !strings.HasPrefix(records[0].Value, `"two  spaces" `) {
		t.Fatalf("transferred TXT value = %#v; inner spaces collapsed", records)
	}
}

func TestReceiveTransferCapsRecordsAndDrainsTheSender(t *testing.T) {
	envelopes := make(chan *dns.Envelope)
	sent := make(chan struct{})
	record, _ := dns.NewRR("a.example. 60 IN A 192.0.2.1")
	batch := make([]dns.RR, maximumTransferRecords/2+1)
	for index := range batch {
		batch[index] = record
	}
	go func() {
		defer close(sent)
		defer close(envelopes)
		for range 4 {
			envelopes <- &dns.Envelope{RR: batch}
		}
	}()
	client, server := net.Pipe()
	defer server.Close()
	transfer := &dns.Transfer{Conn: &dns.Conn{Conn: client}}
	if _, err := receiveTransfer(context.Background(), transfer, envelopes); err == nil {
		t.Fatal("endless transfer was accepted")
	}
	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("transfer sender was left blocked on its channel")
	}
}

func TestNameServerAddressFilter(t *testing.T) {
	for address, allowed := range map[string]bool{
		"192.0.2.53":       true,
		"10.0.7.88":        true, // homelab delegations to private servers stay allowed
		"2001:db8::53":     true,
		"127.0.0.1":        false,
		"::1":              false,
		"0.0.0.0":          false,
		"169.254.169.254":  false,
		"fe80::1":          false,
		"224.0.0.251":      false,
		"::ffff:127.0.0.1": false,
	} {
		parsed := netip.MustParseAddr(address).Unmap()
		if got := nameServerAddressAllowed(parsed); got != allowed {
			t.Errorf("nameServerAddressAllowed(%s) = %v; want %v", address, got, allowed)
		}
	}
	glue, _ := dns.NewRR("ns1.example. 60 IN A 127.0.0.1")
	if _, ok := addressFromRecord(glue); ok {
		t.Fatal("loopback glue was accepted")
	}
}

// When the stale copy is gone by the time the wait runs out, the client gets
// the network's answer, which goes through the same failure handling as one
// that came back in time, and is never a nil response.
func TestStaleWaitWithoutAStaleCopyStillAnswers(t *testing.T) {
	configuration := testRuntimeConfig()
	configuration.CacheSize = 4
	configuration.ServeStale = true
	configuration.CacheStaleTTL = 60
	configuration.CacheStaleAnswerTTL = 12
	configuration.CacheStaleResetTTL = 10
	configuration.CacheStaleMaxWait = time.Millisecond
	configuration.Timeout = 30 * time.Millisecond
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, time.August, 8, 0, 0, 0, 0, time.UTC)
	runtime.cache.now = func() time.Time { return clock }
	request := cacheRequest("vanishing-stale.example.", 1)
	runtime.cache.Set(request, positiveResponse(request, 5), true)
	clock = clock.Add(5 * time.Second)
	handler := NewHandler(runtime)
	handler.upstreamExchange = func(ctx context.Context, _ *dns.Msg, _ string, _ time.Duration) (*dns.Msg, error) {
		runtime.cache.Clear()
		<-ctx.Done()
		return nil, ctx.Err()
	}
	result := handler.resolve(request, runtime)
	if result.response == nil {
		t.Fatal("stale wait returned no response")
	}
}
