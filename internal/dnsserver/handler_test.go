package dnsserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/drudge/sable/internal/querylog"
	"github.com/drudge/sable/internal/trustanchor"
)

type eventCollector struct {
	events chan querylog.Event
}

func (collector *eventCollector) Enabled() bool { return true }

// Record formats the answer as the query-log recorder does before it writes.
func (collector *eventCollector) Record(event querylog.Event) {
	event.ResolveAnswer()
	collector.events <- event
}

type responseCapture struct {
	message *dns.Msg
	// remoteIP overrides the querying client, so a test can send from more than
	// one device. Empty means the default below.
	remoteIP string
}

func (capture *responseCapture) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8053}
}
func (capture *responseCapture) RemoteAddr() net.Addr {
	if capture.remoteIP != "" {
		return &net.UDPAddr{IP: net.ParseIP(capture.remoteIP), Port: 53000}
	}
	return &net.UDPAddr{IP: net.ParseIP("192.0.2.44"), Port: 53000}
}
func (capture *responseCapture) WriteMsg(message *dns.Msg) error {
	capture.message = message.Copy()
	return nil
}
func (capture *responseCapture) Write(buffer []byte) (int, error) { return len(buffer), nil }
func (capture *responseCapture) Close() error                     { return nil }
func (capture *responseCapture) TsigStatus() error                { return nil }
func (capture *responseCapture) TsigTimersOnly(bool)              {}
func (capture *responseCapture) Hijack()                          {}

type countingRemoteWriter struct {
	responseCapture
	remoteCalls int
}

func (writer *countingRemoteWriter) RemoteAddr() net.Addr {
	writer.remoteCalls++
	return writer.responseCapture.RemoteAddr()
}

// discardWriter drops the reply so a handler benchmark measures resolution
// rather than the copy responseCapture makes to inspect it.
type discardWriter struct{}

// The addresses are built once, as a real listener's are, so benchmarks don't
// count the writer's own allocations as the handler's.
var (
	discardLocalAddress  net.Addr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8053}
	discardRemoteAddress net.Addr = &net.UDPAddr{IP: net.ParseIP("192.0.2.44"), Port: 53000}
)

func (discardWriter) LocalAddr() net.Addr              { return discardLocalAddress }
func (discardWriter) RemoteAddr() net.Addr             { return discardRemoteAddress }
func (discardWriter) WriteMsg(*dns.Msg) error          { return nil }
func (discardWriter) Write(buffer []byte) (int, error) { return len(buffer), nil }
func (discardWriter) Close() error                     { return nil }
func (discardWriter) TsigStatus() error                { return nil }
func (discardWriter) TsigTimersOnly(bool)              {}
func (discardWriter) Hijack()                          {}

type transferCapture struct {
	remote   net.Addr
	messages []*dns.Msg
}

func (capture *transferCapture) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8053}
}
func (capture *transferCapture) RemoteAddr() net.Addr { return capture.remote }
func (capture *transferCapture) WriteMsg(message *dns.Msg) error {
	capture.messages = append(capture.messages, message.Copy())
	return nil
}
func (capture *transferCapture) Write(buffer []byte) (int, error) { return len(buffer), nil }
func (capture *transferCapture) Close() error                     { return nil }
func (capture *transferCapture) TsigStatus() error                { return nil }
func (capture *transferCapture) TsigTimersOnly(bool)              {}
func (capture *transferCapture) Hijack()                          {}

func TestActivateZonesReusesCompiledPolicyAndCache(t *testing.T) {
	t.Parallel()
	configuration := testRuntimeConfig()
	configuration.BlockedDomains = []string{"blocked.test"}
	configuration.Routes = []ForwardingRoute{{Domain: "corp.test", Forwarders: []string{"192.0.2.53:53"}}}
	configuration.Zones = []AuthoritativeZone{testAuthoritativeZone("old.test", "192.0.2.10")}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(runtime)
	activeCache := runtime.cache
	activeBlocked := runtime.blocked
	if err := handler.ActivateZones([]AuthoritativeZone{testAuthoritativeZone("new.test", "192.0.2.20")}, nil); err != nil {
		t.Fatal(err)
	}
	activated := handler.runtime.Load()
	if activated.cache != activeCache || len(activated.blocked) != len(activeBlocked) {
		t.Fatal("zone activation rebuilt the response cache or blocking policy")
	}
	if _, found := activated.zones["new.test"]; !found {
		t.Fatalf("new zone was not activated: %#v", activated.zones)
	}
	if _, found := activated.zones["old.test"]; found {
		t.Fatal("old zone remains active")
	}
	if got := activated.routes["corp.test"].endpoints; !slices.Equal(got, []string{"192.0.2.53:53"}) {
		t.Fatalf("base forwarding route = %v", got)
	}
}

func testAuthoritativeZone(name, address string) AuthoritativeZone {
	return AuthoritativeZone{
		Name: name, Type: "primary", ZoneTransfer: "deny",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1." + name + ". hostmaster." + name + ". 1 3600 600 1209600 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1." + name + "."},
			{Name: "www", Type: "A", TTL: 300, Value: address},
		},
	}
}

// Alias zones carry mirrored records of their own, so the handler answers them
// like any other authoritative zone. Only dynamic updates stay reserved for
// primary zones.
func TestHandlerAnswersAliasZonesAuthoritativelyAndRefusesDynamicUpdates(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	alias := testAuthoritativeZone("example.lan", "192.0.2.10")
	alias.Type = "alias"
	alias.DynamicUpdates = true
	configuration.Zones = []AuthoritativeZone{alias}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)

	request := new(dns.Msg)
	request.SetQuestion("www.example.lan.", dns.TypeA)
	answered := new(responseCapture)
	handler.ServeDNS(answered, request)
	if answered.message == nil || answered.message.Rcode != dns.RcodeSuccess || !answered.message.Authoritative {
		t.Fatalf("alias zone query = %v, want an authoritative NOERROR", answered.message)
	}
	if !slices.ContainsFunc(answered.message.Answer, func(record dns.RR) bool {
		address, ok := record.(*dns.A)
		return ok && address.A.String() == "192.0.2.10"
	}) {
		t.Fatalf("alias zone answer = %v, want the mirrored A record", answered.message.Answer)
	}

	update := new(dns.Msg)
	update.SetUpdate("example.lan.")
	update.Insert([]dns.RR{testRR(t, "new.example.lan. 300 IN A 192.0.2.99")})
	refused := new(responseCapture)
	handler.ServeDNS(refused, update)
	if refused.message == nil || refused.message.Rcode == dns.RcodeSuccess {
		t.Fatalf("alias zone dynamic update = %v, want a rejection", refused.message)
	}
}

func testRR(t testing.TB, text string) dns.RR {
	t.Helper()
	record, err := dns.NewRR(text)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestHandlerServesAuthorizedZoneTransfersAndRefusesOthers(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "example.test", ZoneTransfer: "acl", TransferACL: []string{"192.0.2.0/24"},
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 2026080801 3600 600 1209600 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."},
			{Name: "www", Type: "A", TTL: 60, Value: "192.0.2.10"},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	request := new(dns.Msg)
	request.SetAxfr("example.test.")
	authorized := &transferCapture{remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.44"), Port: 53000}}
	handler.ServeDNS(authorized, request)

	var transferred []dns.RR
	for _, message := range authorized.messages {
		transferred = append(transferred, message.Answer...)
	}
	if len(transferred) != 4 || transferred[0].Header().Rrtype != dns.TypeSOA || transferred[len(transferred)-1].Header().Rrtype != dns.TypeSOA {
		t.Fatalf("AXFR records = %v, want opening SOA, body, and closing SOA", transferred)
	}
	if !slices.ContainsFunc(transferred, func(record dns.RR) bool {
		return record.Header().Rrtype == dns.TypeA && record.Header().Name == "www.example.test."
	}) {
		t.Fatalf("AXFR records = %v, want www A record", transferred)
	}

	refused := &transferCapture{remote: &net.TCPAddr{IP: net.ParseIP("198.51.100.9"), Port: 53000}}
	handler.ServeDNS(refused, request)
	if len(refused.messages) != 1 || refused.messages[0].Rcode != dns.RcodeRefused {
		t.Fatalf("unauthorized AXFR messages = %+v, want REFUSED", refused.messages)
	}
	udp := new(responseCapture)
	handler.ServeDNS(udp, request)
	if udp.message == nil || udp.message.Rcode != dns.RcodeRefused {
		t.Fatalf("UDP AXFR response = %+v, want REFUSED", udp.message)
	}
}

func TestHandlerRefusesZoneTransferOverDoH(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "example.test", ZoneTransfer: "allow",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 2026080801 3600 600 1209600 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."},
			{Name: "www", Type: "A", TTL: 60, Value: "192.0.2.10"},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)

	request := new(dns.Msg)
	request.SetAxfr("example.test.")

	// A DoH request whose connection LocalAddr is a *net.TCPAddr, exactly as the
	// HTTP server supplies it. Its network is "tcp", so the transport check alone
	// would let the transfer through if DoH were not refused explicitly. DoH
	// cannot verify a TSIG MAC, so a transfer over it must never be honored.
	ctx := context.WithValue(context.Background(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443})
	httpRequest := httptest.NewRequest(http.MethodPost, "/dns-query", nil).WithContext(ctx)
	httpRequest.RemoteAddr = "192.0.2.44:53000"
	doh := newDoHResponseWriter(httpRequest)

	handler.ServeDNS(doh, request)
	if doh.message == nil || doh.message.Rcode != dns.RcodeRefused {
		t.Fatalf("DoH AXFR response = %+v, want REFUSED", doh.message)
	}
	if len(doh.message.Answer) != 0 {
		t.Fatalf("DoH AXFR leaked %d answer records", len(doh.message.Answer))
	}

	// The same request over TCP from an allowed source still transfers, so the
	// guard is specific to DoH and does not break ordinary zone transfers.
	tcp := &transferCapture{remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.44"), Port: 53000}}
	handler.ServeDNS(tcp, request)
	var transferred []dns.RR
	for _, message := range tcp.messages {
		transferred = append(transferred, message.Answer...)
	}
	if len(transferred) == 0 {
		t.Fatalf("TCP AXFR = %+v, want a successful transfer", tcp.messages)
	}
}

func TestHandlerServesJournaledIXFRAndFallsBackToAXFR(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "example.test", ZoneTransfer: "allow",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 1 10 3 30 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."},
			{Name: "old", Type: "A", TTL: 60, Value: "192.0.2.1"},
		},
	}}
	oldRuntime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile(old) error = %v", err)
	}
	handler := NewHandler(oldRuntime)
	configuration.Zones[0].Records = []ZoneRecord{
		{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 2 10 3 30 300"},
		{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."},
		{Name: "new", Type: "AAAA", TTL: 60, Value: "2001:db8::1"},
	}
	newRuntime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile(new) error = %v", err)
	}
	handler.Activate(newRuntime)

	request := new(dns.Msg)
	request.SetIxfr("example.test.", 1, "ns1.example.test.", "hostmaster.example.test.")
	capture := &transferCapture{remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.44"), Port: 53000}}
	handler.ServeDNS(capture, request)
	var records []dns.RR
	for _, message := range capture.messages {
		records = append(records, message.Answer...)
	}
	markers := soaMarkerIndexes(records)
	if len(markers) != 4 {
		t.Fatalf("IXFR SOA markers = %v records=%v, want current/old/new/current", markers, records)
	}
	serials := make([]uint32, 0, len(markers))
	for _, marker := range markers {
		serials = append(serials, records[marker].(*dns.SOA).Serial)
	}
	if !slices.Equal(serials, []uint32{2, 1, 2, 2}) {
		t.Fatalf("IXFR serials = %v", serials)
	}
	if !slices.ContainsFunc(records, func(record dns.RR) bool { return record.Header().Name == "old.example.test." }) ||
		!slices.ContainsFunc(records, func(record dns.RR) bool { return record.Header().Name == "new.example.test." }) {
		t.Fatalf("IXFR records = %v, want deleted old and added new records", records)
	}

	request.SetIxfr("example.test.", 0, "ns1.example.test.", "hostmaster.example.test.")
	fallback := &transferCapture{remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.44"), Port: 53000}}
	handler.ServeDNS(fallback, request)
	records = nil
	for _, message := range fallback.messages {
		records = append(records, message.Answer...)
	}
	if len(soaMarkerIndexes(records)) != 2 || !slices.ContainsFunc(records, func(record dns.RR) bool {
		return record.Header().Name == "new.example.test."
	}) {
		t.Fatalf("IXFR fallback records = %v, want complete AXFR snapshot", records)
	}

	request.SetIxfr("example.test.", 2, "ns1.example.test.", "hostmaster.example.test.")
	current := &transferCapture{remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.44"), Port: 53000}}
	handler.ServeDNS(current, request)
	if len(current.messages) != 1 || len(current.messages[0].Answer) != 1 || current.messages[0].Answer[0].(*dns.SOA).Serial != 2 {
		t.Fatalf("current IXFR response = %+v", current.messages)
	}
}

func TestHandlerDropsJournalWhenZoneIsDeletedAndRecreated(t *testing.T) {
	t.Parallel()

	zoneAt := func(serial int, host string) []AuthoritativeZone {
		return []AuthoritativeZone{{
			Name: "example.test", ZoneTransfer: "allow",
			Records: []ZoneRecord{
				{Name: "@", Type: "SOA", TTL: 300, Value: fmt.Sprintf("ns1.example.test. hostmaster.example.test. %d 10 3 30 300", serial)},
				{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."},
				{Name: host, Type: "A", TTL: 60, Value: "192.0.2.1"},
			},
		}}
	}
	configuration := testRuntimeConfig()
	configuration.Zones = zoneAt(1, "old-first")
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	activate := func(zones []AuthoritativeZone) {
		t.Helper()
		if err := handler.ActivateZones(zones, nil); err != nil {
			t.Fatalf("ActivateZones() error = %v", err)
		}
	}
	journalLength := func() int {
		handler.journalMu.RLock()
		defer handler.journalMu.RUnlock()
		return len(handler.zoneJournals["example.test"])
	}

	activate(zoneAt(2, "old-second"))
	if journalLength() != 1 {
		t.Fatalf("journal after change = %d deltas, want 1", journalLength())
	}
	activate(nil)
	handler.journalMu.RLock()
	leaked := len(handler.zoneJournals)
	handler.journalMu.RUnlock()
	if leaked != 0 {
		t.Fatalf("journals after deleting the zone = %d, want none", leaked)
	}

	// The new zone reuses the old zone's serials, so a stale 1 -> 2 delta
	// would chain cleanly and hand a secondary the deleted zone's records.
	activate(zoneAt(1, "new-first"))
	activate(zoneAt(2, "new-second"))
	if journalLength() != 1 {
		t.Fatalf("journal after re-creating the zone = %d deltas, want 1", journalLength())
	}

	request := new(dns.Msg)
	request.SetIxfr("example.test.", 1, "ns1.example.test.", "hostmaster.example.test.")
	capture := &transferCapture{remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.44"), Port: 53000}}
	handler.ServeDNS(capture, request)
	var records []dns.RR
	for _, message := range capture.messages {
		records = append(records, message.Answer...)
	}
	names := make([]string, 0, len(records))
	for _, record := range records {
		if record.Header().Rrtype == dns.TypeA {
			names = append(names, record.Header().Name)
		}
	}
	if !slices.Equal(names, []string{"new-first.example.test.", "new-second.example.test."}) {
		t.Fatalf("IXFR A records = %v, want only the re-created zone's delta", names)
	}
}

func TestHandlerNotifiesConfiguredSecondaryServers(t *testing.T) {
	t.Parallel()

	runtime, err := Compile(testRuntimeConfig())
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	var attempted []string
	handler.upstreamExchange = func(_ context.Context, request *dns.Msg, forwarder string, _ time.Duration) (*dns.Msg, error) {
		if request.Opcode != dns.OpcodeNotify || len(request.Question) != 1 || request.Question[0].Name != "example.test." {
			t.Fatalf("NOTIFY request = %+v", request)
		}
		attempted = append(attempted, forwarder)
		if strings.Contains(forwarder, "192.0.2.54") {
			return nil, errors.New("secondary unavailable")
		}
		response := new(dns.Msg)
		response.SetReply(request)
		return response, nil
	}
	errorsByTarget := handler.NotifyZone(context.Background(), "example.test", []string{"192.0.2.53:53", "192.0.2.54:53"})
	if !slices.Equal(attempted, []string{"udp://192.0.2.53:53", "udp://192.0.2.54:53"}) {
		t.Fatalf("NOTIFY targets = %v", attempted)
	}
	if len(errorsByTarget) != 1 || !strings.Contains(errorsByTarget[0].Error(), "192.0.2.54:53") {
		t.Fatalf("NotifyZone() errors = %v", errorsByTarget)
	}
}

func TestHandlerAcceptsNotifyOnlyFromConfiguredPrimary(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "secondary.test", Type: "secondary", PrimaryServers: []string{"192.0.2.44:53"}, PrimaryProtocol: "tcp",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.secondary.test. hostmaster.secondary.test. 1 10 3 20 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.secondary.test."},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	request := new(dns.Msg)
	request.SetNotify("secondary.test.")
	authorized := &transferCapture{remote: &net.UDPAddr{IP: net.ParseIP("192.0.2.44"), Port: 53000}}
	handler.ServeDNS(authorized, request)
	if len(authorized.messages) != 1 || authorized.messages[0].Rcode != dns.RcodeSuccess || authorized.messages[0].Opcode != dns.OpcodeNotify {
		t.Fatalf("authorized NOTIFY response = %+v", authorized.messages)
	}
	select {
	case notification := <-handler.Notifications():
		if notification.Zone != "secondary.test" || notification.Source != "192.0.2.44" {
			t.Fatalf("notification = %+v", notification)
		}
	default:
		t.Fatal("authorized NOTIFY did not enqueue a refresh")
	}

	unauthorized := &transferCapture{remote: &net.UDPAddr{IP: net.ParseIP("198.51.100.9"), Port: 53000}}
	handler.ServeDNS(unauthorized, request)
	if len(unauthorized.messages) != 1 || unauthorized.messages[0].Rcode != dns.RcodeRefused {
		t.Fatalf("unauthorized NOTIFY response = %+v", unauthorized.messages)
	}
	unknownRequest := new(dns.Msg)
	unknownRequest.SetNotify("unknown.test.")
	handler.ServeDNS(authorized, unknownRequest)
	if authorized.messages[len(authorized.messages)-1].Rcode != dns.RcodeNotAuth {
		t.Fatalf("unknown-zone NOTIFY response = %+v", authorized.messages[len(authorized.messages)-1])
	}
	malformed := new(dns.Msg)
	malformed.SetNotify("secondary.test.")
	malformed.Question[0].Qtype = dns.TypeA
	handler.ServeDNS(authorized, malformed)
	if authorized.messages[len(authorized.messages)-1].Rcode != dns.RcodeFormatError {
		t.Fatalf("malformed NOTIFY response = %+v", authorized.messages[len(authorized.messages)-1])
	}
}

func TestHandlerAuthenticatesSignedNotifyWithTSIG(t *testing.T) {
	secret := "c3VwZXItc2VjcmV0LXRoaXJ0eS10d28="
	configuration := testRuntimeConfig()
	configuration.TSIGKeys = []TSIGKey{{Name: "transfer-key.", Algorithm: dns.HmacSHA256, Secret: secret}}
	configuration.Zones = []AuthoritativeZone{{
		Name: "secondary.test", Type: "secondary", PrimaryServers: []string{"127.0.0.1:53"}, PrimaryProtocol: "tcp",
		TSIGKey: "transfer-key.",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.secondary.test. hostmaster.secondary.test. 1 10 3 20 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.secondary.test."},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket() error = %v", err)
	}
	started := make(chan struct{})
	server := &dns.Server{
		PacketConn: packet, Handler: handler, TsigProvider: handler,
		NotifyStartedFunc: func() { close(started) },
	}
	serveErrors := make(chan error, 1)
	go func() { serveErrors <- server.ActivateAndServe() }()
	<-started
	defer func() {
		_ = server.Shutdown()
		<-serveErrors
	}()

	request := new(dns.Msg)
	request.SetNotify("secondary.test.")
	request.SetTsig("transfer-key.", dns.HmacSHA256, 300, time.Now().Unix())
	client := &dns.Client{TsigSecret: map[string]string{"transfer-key.": secret}}
	response, _, err := client.Exchange(request, packet.LocalAddr().String())
	if err != nil || response.Rcode != dns.RcodeSuccess || response.IsTsig() == nil {
		t.Fatalf("signed NOTIFY response = %+v, %v", response, err)
	}
	select {
	case notification := <-handler.Notifications():
		if notification.Zone != "secondary.test" {
			t.Fatalf("notification = %+v", notification)
		}
	case <-time.After(time.Second):
		t.Fatal("signed NOTIFY did not enqueue a refresh")
	}

	unsigned := new(dns.Msg)
	unsigned.SetNotify("secondary.test.")
	response, _, err = new(dns.Client).Exchange(unsigned, packet.LocalAddr().String())
	if err != nil || response.Rcode != dns.RcodeRefused {
		t.Fatalf("unsigned NOTIFY response = %+v, %v", response, err)
	}
}

func TestHandlerAcceptsSignedDynamicUpdateAndRefusesUnsignedRequest(t *testing.T) {
	soa := ZoneRecord{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 1 3600 600 1209600 300"}
	t.Run("primary", func(t *testing.T) {
		testHandlerAcceptsSignedDynamicUpdate(t, "primary", ZoneRecord{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."}, soa)
	})
	t.Run("forwarder", func(t *testing.T) {
		testHandlerAcceptsSignedDynamicUpdate(t, "forwarder", ZoneRecord{Name: "@", Type: "FWD", TTL: 300, Value: "udp 0 192.0.2.53:53"}, soa)
	})
}

func testHandlerAcceptsSignedDynamicUpdate(t *testing.T, zoneType string, records ...ZoneRecord) {
	secret := "MDEyMzQ1Njc4OWFiY2RlZg=="
	configuration := testRuntimeConfig()
	configuration.TSIGKeys = []TSIGKey{{Name: "update-key.", Algorithm: dns.HmacSHA256, Secret: secret}}
	configuration.Zones = []AuthoritativeZone{{
		Name: "example.test", Type: zoneType, TSIGKey: "update-key.", DynamicUpdates: true, Records: records,
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(runtime)
	updates := make(chan ZoneUpdateRequest, 1)
	audits := make(chan ZoneUpdateResult, 2)
	collector := &eventCollector{events: make(chan querylog.Event, 2)}
	handler.SetQueryObserver(collector)
	handler.SetZoneUpdateAuditor(func(_ context.Context, _ ZoneUpdateRequest, result ZoneUpdateResult) {
		audits <- result
	})
	handler.SetZoneUpdater(func(_ context.Context, request ZoneUpdateRequest) ZoneUpdateResult {
		updates <- request
		return ZoneUpdateResult{Rcode: dns.RcodeSuccess, Changed: true}
	})

	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{
		PacketConn: packet, Handler: handler, TsigProvider: handler, MsgAcceptFunc: acceptRequestHeader,
	}
	started := make(chan struct{})
	server.NotifyStartedFunc = func() { close(started) }
	go func() { _ = server.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = server.Shutdown() })

	unsigned := new(dns.Msg)
	unsigned.SetUpdate("example.test.")
	unsigned.Insert([]dns.RR{mustRR(t, "api.example.test. 60 IN A 192.0.2.20")})
	response, _, err := new(dns.Client).Exchange(unsigned, packet.LocalAddr().String())
	if err != nil || response.Rcode != dns.RcodeRefused {
		t.Fatalf("unsigned update response = %v, error %v", response, err)
	}

	signed := new(dns.Msg)
	signed.SetUpdate("example.test.")
	signed.Insert([]dns.RR{mustRR(t, "api.example.test. 60 IN A 192.0.2.20")})
	signed.SetTsig("update-key.", dns.HmacSHA256, 300, time.Now().Unix())
	client := &dns.Client{TsigSecret: map[string]string{"update-key.": secret}}
	response, _, err = client.Exchange(signed, packet.LocalAddr().String())
	if err != nil || response.Rcode != dns.RcodeSuccess || response.IsTsig() == nil {
		t.Fatalf("signed update response = %v, error %v", response, err)
	}
	select {
	case request := <-updates:
		if request.Zone != "example.test" || request.KeyName != "update-key." || len(request.Updates) != 1 {
			t.Fatalf("update request = %+v", request)
		}
	case <-time.After(time.Second):
		t.Fatal("signed update was not delivered")
	}
	firstAudit, secondAudit := <-audits, <-audits
	if firstAudit.Rcode != dns.RcodeRefused || secondAudit.Rcode != dns.RcodeSuccess || !secondAudit.Changed {
		t.Fatalf("update audits = %+v, %+v", firstAudit, secondAudit)
	}
	// Query events are recorded after the UDP reply, so the second request
	// can finish logging before the first even though their replies are ordered.
	expectedQueryCodes := []int{dns.RcodeSuccess, dns.RcodeRefused}
	queryCodes := make([]int, 0, len(expectedQueryCodes))
	queryTimeout := time.NewTimer(time.Second)
	defer queryTimeout.Stop()
	for range expectedQueryCodes {
		select {
		case event := <-collector.events:
			if event.Source != querylog.SourceAuthoritative {
				t.Fatalf("update query event = %+v", event)
			}
			queryCodes = append(queryCodes, event.ResponseCode)
		case <-queryTimeout.C:
			t.Fatalf("timed out waiting for update query events; received codes %v", queryCodes)
		}
	}
	slices.Sort(queryCodes)
	if !slices.Equal(queryCodes, expectedQueryCodes) {
		t.Fatalf("update query codes = %v, want %v", queryCodes, expectedQueryCodes)
	}
}

func TestHandlerRequiresTSIGForZoneTransfer(t *testing.T) {
	secret := "c3VwZXItc2VjcmV0LXRoaXJ0eS10d28="
	configuration := testRuntimeConfig()
	configuration.TSIGKeys = []TSIGKey{{Name: "transfer-key.", Algorithm: dns.HmacSHA256, Secret: secret}}
	configuration.Zones = []AuthoritativeZone{{
		Name: "example.test", Type: "primary", ZoneTransfer: "allow", TSIGKey: "transfer-key.",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 1 10 3 20 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."},
			{Name: "www", Type: "A", TTL: 60, Value: "192.0.2.10"},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	started := make(chan struct{})
	server := &dns.Server{
		Listener: listener, Handler: handler, TsigProvider: handler,
		NotifyStartedFunc: func() { close(started) },
	}
	serveErrors := make(chan error, 1)
	go func() { serveErrors <- server.ActivateAndServe() }()
	<-started
	defer func() {
		_ = server.Shutdown()
		<-serveErrors
	}()

	request := new(dns.Msg)
	request.SetAxfr("example.test.")
	request.SetTsig("transfer-key.", dns.HmacSHA256, 300, time.Now().Unix())
	transfer := &dns.Transfer{TsigSecret: map[string]string{"transfer-key.": secret}}
	envelopes, err := transfer.In(request, listener.Addr().String())
	if err != nil {
		t.Fatalf("signed Transfer.In() error = %v", err)
	}
	var records []dns.RR
	for envelope := range envelopes {
		if envelope.Error != nil {
			t.Fatalf("signed transfer envelope error = %v", envelope.Error)
		}
		records = append(records, envelope.RR...)
	}
	if len(records) != 4 || records[0].Header().Rrtype != dns.TypeSOA || records[len(records)-1].Header().Rrtype != dns.TypeSOA {
		t.Fatalf("signed AXFR records = %v", records)
	}

	unsigned := new(dns.Msg)
	unsigned.SetAxfr("example.test.")
	unsignedTransfer := new(dns.Transfer)
	envelopes, err = unsignedTransfer.In(unsigned, listener.Addr().String())
	if err != nil {
		t.Fatalf("unsigned Transfer.In() start error = %v", err)
	}
	envelope := <-envelopes
	if envelope == nil || envelope.Error == nil {
		t.Fatalf("unsigned transfer envelope = %+v, want refusal", envelope)
	}
	for range envelopes {
	}
}

func TestForwarderAndStubZonesRouteTheirEntireNamespace(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{
		{
			Name: "forward.test", Type: "forwarder",
			Records: []ZoneRecord{
				{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.forward.test. hostmaster.forward.test. 1 3600 600 1209600 300"},
				{Name: "@", Type: "FWD", TTL: 300, Value: "tls 5 dns.forwarder.test"},
			},
		},
		{
			Name: "stub.test", Type: "stub", PrimaryServers: []string{"192.0.2.54:53"}, PrimaryProtocol: "udp",
			Records: []ZoneRecord{
				{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.stub.test. hostmaster.stub.test. 1 3600 600 1209600 300"},
				{Name: "@", Type: "NS", TTL: 300, Value: "ns1.stub.test."},
			},
		},
	}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	var endpoints []string
	handler.upstreamExchange = func(_ context.Context, request *dns.Msg, endpoint string, _ time.Duration) (*dns.Msg, error) {
		endpoints = append(endpoints, endpoint)
		return positiveResponse(request, 60), nil
	}
	for _, testCase := range []struct{ name, route string }{
		{name: "api.forward.test.", route: "forward.test"},
		{name: "deep.service.stub.test.", route: "stub.test"},
	} {
		request := new(dns.Msg)
		request.SetQuestion(testCase.name, dns.TypeA)
		result := handler.resolveForClient(request, runtime, "192.0.2.1")
		if result.source != querylog.SourceUpstream || result.response.Rcode != dns.RcodeSuccess {
			t.Fatalf("resolve %s = source %q response %+v", testCase.name, result.source, result.response)
		}
		if result.decision.Resolver != querylog.ResolverForwarded || result.decision.Route != testCase.route || result.decision.Cache != querylog.CacheMiss {
			t.Fatalf("route decision for %s = %+v", testCase.name, result.decision)
		}
	}
	if !slices.Equal(endpoints, []string{"tls://dns.forwarder.test:853", "udp://192.0.2.54:53"}) {
		t.Fatalf("zone routing endpoints = %v", endpoints)
	}
	if runtime.zoneCount != 2 {
		t.Fatalf("zoneCount = %d, want 2", runtime.zoneCount)
	}
}

func TestFetchSecondaryAndStubZonesProducesPersistableRecords(t *testing.T) {
	t.Parallel()

	runtime, err := Compile(testRuntimeConfig())
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	handler.zoneTransfer = func(_ context.Context, zone, primary, protocol string, _ transferAuth, _ time.Duration) ([]dns.RR, error) {
		if zone != "secondary.test" || primary != "192.0.2.53:53" || protocol != "tcp" {
			t.Fatalf("zone transfer = %q %q %q", zone, primary, protocol)
		}
		return []dns.RR{
			mustRR(t, "secondary.test. 300 IN SOA ns1.secondary.test. hostmaster.secondary.test. 2 3600 600 1209600 300"),
			mustRR(t, "secondary.test. 300 IN NS ns1.secondary.test."),
			mustRR(t, "www.secondary.test. 60 IN A 192.0.2.10"),
		}, nil
	}
	secondary, err := handler.FetchZone(context.Background(), "secondary.test", "secondary", []string{"192.0.2.53:53"}, "tcp", "")
	if err != nil || len(secondary) != 3 || secondary[2].Name != "www" || secondary[2].Value != "192.0.2.10" {
		t.Fatalf("secondary FetchZone() = %#v, %v", secondary, err)
	}

	handler.upstreamExchange = func(_ context.Context, request *dns.Msg, endpoint string, _ time.Duration) (*dns.Msg, error) {
		if endpoint != "udp://192.0.2.54:53" {
			t.Fatalf("stub endpoint = %q", endpoint)
		}
		response := new(dns.Msg)
		response.SetReply(request)
		switch request.Question[0].Qtype {
		case dns.TypeSOA:
			response.Answer = []dns.RR{mustRR(t, "stub.test. 300 IN SOA ns1.stub.test. hostmaster.stub.test. 2 3600 600 1209600 300")}
		case dns.TypeNS:
			response.Answer = []dns.RR{mustRR(t, "stub.test. 300 IN NS ns1.stub.test.")}
			response.Extra = []dns.RR{mustRR(t, "ns1.stub.test. 300 IN A 192.0.2.54")}
		}
		return response, nil
	}
	stub, err := handler.FetchZone(context.Background(), "stub.test", "stub", []string{"192.0.2.54:53"}, "udp", "")
	if err != nil || len(stub) != 3 || !slices.ContainsFunc(stub, func(record ZoneRecord) bool { return record.Type == "A" && record.Name == "ns1" }) {
		t.Fatalf("stub FetchZone() = %#v, %v", stub, err)
	}
}

func TestRefreshSecondaryAppliesIXFRDelta(t *testing.T) {
	t.Parallel()

	runtime, err := Compile(testRuntimeConfig())
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	current := []ZoneRecord{
		{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.secondary.test. hostmaster.secondary.test. 1 10 3 30 300"},
		{Name: "@", Type: "NS", TTL: 300, Value: "ns1.secondary.test."},
		{Name: "old", Type: "A", TTL: 60, Value: "192.0.2.1"},
	}
	handler.zoneRefresh = func(_ context.Context, zone, primary, protocol string, soa *dns.SOA, _ transferAuth, _ time.Duration) ([]dns.RR, error) {
		if zone != "secondary.test" || primary != "192.0.2.53:53" || protocol != "tcp" || soa.Serial != 1 {
			t.Fatalf("IXFR request = %q %q %q serial=%d", zone, primary, protocol, soa.Serial)
		}
		return []dns.RR{
			mustRR(t, "secondary.test. 300 IN SOA ns1.secondary.test. hostmaster.secondary.test. 2 10 3 30 300"),
			mustRR(t, "secondary.test. 300 IN SOA ns1.secondary.test. hostmaster.secondary.test. 1 10 3 30 300"),
			mustRR(t, "old.secondary.test. 60 IN A 192.0.2.1"),
			mustRR(t, "secondary.test. 300 IN SOA ns1.secondary.test. hostmaster.secondary.test. 2 10 3 30 300"),
			mustRR(t, "new.secondary.test. 60 IN AAAA 2001:db8::1"),
			mustRR(t, "secondary.test. 300 IN SOA ns1.secondary.test. hostmaster.secondary.test. 2 10 3 30 300"),
		}, nil
	}
	updated, changed, err := handler.RefreshZone(
		context.Background(), "secondary.test", "secondary", []string{"192.0.2.53:53"}, "tcp", "", current,
	)
	if err != nil || !changed {
		t.Fatalf("RefreshZone() changed=%v error=%v", changed, err)
	}
	if slices.ContainsFunc(updated, func(record ZoneRecord) bool { return record.Name == "old" }) ||
		!slices.ContainsFunc(updated, func(record ZoneRecord) bool { return record.Name == "new" && record.Type == "AAAA" }) {
		t.Fatalf("refreshed records = %#v", updated)
	}
}

func TestRefreshSecondarySelectsConfiguredTSIGKey(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.TSIGKeys = []TSIGKey{{
		Name: "transfer-key.", Algorithm: dns.HmacSHA512,
		Secret: "c3VwZXItc2VjcmV0LXRoaXJ0eS10d28=",
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	current := []ZoneRecord{
		{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.secondary.test. hostmaster.secondary.test. 1 10 3 30 300"},
		{Name: "@", Type: "NS", TTL: 300, Value: "ns1.secondary.test."},
	}
	handler.zoneRefresh = func(_ context.Context, _, _, _ string, soa *dns.SOA, auth transferAuth, _ time.Duration) ([]dns.RR, error) {
		if auth.keyName != "transfer-key." || auth.algorithm != dns.HmacSHA512 || auth.secret != configuration.TSIGKeys[0].Secret {
			t.Fatalf("transfer auth = %+v", auth)
		}
		return []dns.RR{dns.Copy(soa)}, nil
	}
	_, changed, err := handler.RefreshZone(
		context.Background(), "secondary.test", "secondary", []string{"192.0.2.53:53"}, "tcp", "transfer-key", current,
	)
	if err != nil || changed {
		t.Fatalf("RefreshZone() changed=%v error=%v", changed, err)
	}
}

func TestExpiredManagedZoneReturnsServerFailureUntilRecovered(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "secondary.test", Type: "secondary", PrimaryServers: []string{"192.0.2.53:53"}, PrimaryProtocol: "tcp",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.secondary.test. hostmaster.secondary.test. 1 10 3 20 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.secondary.test."},
			{Name: "www", Type: "A", TTL: 60, Value: "192.0.2.10"},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	request := new(dns.Msg)
	request.SetQuestion("www.secondary.test.", dns.TypeA)
	handler.SetZoneExpired("secondary.test", true)
	expired := new(responseCapture)
	handler.ServeDNS(expired, request)
	if expired.message == nil || expired.message.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expired response = %+v, want SERVFAIL", expired.message)
	}
	handler.SetZoneExpired("secondary.test", false)
	recovered := new(responseCapture)
	handler.ServeDNS(recovered, request)
	if recovered.message == nil || recovered.message.Rcode != dns.RcodeSuccess || len(recovered.message.Answer) != 1 {
		t.Fatalf("recovered response = %+v", recovered.message)
	}
}

func mustRR(t *testing.T, value string) dns.RR {
	t.Helper()
	record, err := dns.NewRR(value)
	if err != nil {
		t.Fatalf("dns.NewRR(%q): %v", value, err)
	}
	return record
}

func TestRuntimeMatchesBlockedDomainAndChildren(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Blocking = true
	configuration.BlockedDomains = []string{"ads.example"}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	for _, name := range []string{"ads.example.", "pixel.ads.example.", "ADS.EXAMPLE"} {
		if !runtime.matchesBlocked(name) {
			t.Errorf("matchesBlocked(%q) = false, want true", name)
		}
	}
	if runtime.matchesBlocked("notads.example.") {
		t.Error("matchesBlocked(notads.example.) = true, want false")
	}
}

func TestHandlerReportsBlockedQueryWithoutCallingUpstream(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Forwarders = []string{"127.0.0.1:1"}
	configuration.Blocking = true
	configuration.BlockedDomains = []string{"ads.example"}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	collector := &eventCollector{events: make(chan querylog.Event, 1)}
	handler.SetQueryObserver(collector)
	request := new(dns.Msg)
	request.SetQuestion("pixel.ads.example.", dns.TypeAAAA)
	capture := new(responseCapture)

	handler.ServeDNS(capture, request)
	event := <-collector.events
	if capture.message.Rcode != dns.RcodeNameError {
		t.Fatalf("response Rcode = %d, want NXDOMAIN", capture.message.Rcode)
	}
	if event.Source != querylog.SourceBlocked || event.ClientIP != "192.0.2.44" {
		t.Fatalf("event = %+v, want blocked source and client IP", event)
	}
	if event.Decision.Policy != querylog.PolicyBlocked || event.Decision.PolicyRule != "ads.example" || event.Decision.Resolver != querylog.ResolverBlocked {
		t.Fatalf("blocked decision = %+v", event.Decision)
	}
}

func TestHandlerRecordsWhichBlockListsSuppliedTheRule(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Forwarders = []string{"127.0.0.1:1"}
	configuration.Blocking = true
	configuration.BlockedDomains = []string{"ads.example", "tracker.example"}
	configuration.BlockedDomainOwners = []uint32{2, 1}
	configuration.BlockedDomainOwnerSets = [][]string{nil, {"OISD Big"}, {"OISD Big", "HaGeZi Pro"}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(runtime)
	for name, want := range map[string][]string{
		"pixel.ads.example.": {"OISD Big", "HaGeZi Pro"},
		"tracker.example.":   {"OISD Big"},
	} {
		request := new(dns.Msg)
		request.SetQuestion(name, dns.TypeA)
		got := handler.resolveForClient(request, runtime, "192.0.2.4")
		if got.decision.Policy != querylog.PolicyBlocked || !slices.Equal(got.decision.PolicySources, want) {
			t.Errorf("%s decision = %+v, want sources %v", name, got.decision, want)
		}
	}

	// A runtime compiled without attribution still blocks, just without names.
	configuration.BlockedDomainOwners, configuration.BlockedDomainOwnerSets = nil, nil
	plain, err := Compile(configuration)
	if err != nil {
		t.Fatal(err)
	}
	request := new(dns.Msg)
	request.SetQuestion("ads.example.", dns.TypeA)
	if got := NewHandler(plain).resolveForClient(request, plain, "192.0.2.4"); got.decision.Policy != querylog.PolicyBlocked || got.decision.PolicySources != nil {
		t.Fatalf("unattributed decision = %+v", got.decision)
	}
}

func TestHandlerRecordsTheRuleSetThatDecided(t *testing.T) {
	t.Parallel()
	configuration := ruleSetTestConfig()
	configuration.Forwarders = []string{"127.0.0.1:1"}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(runtime)
	for name, own := range map[string]bool{"www.games.example.": true, "unlisted.example.": false} {
		request := new(dns.Msg)
		request.SetQuestion(name, dns.TypeA)
		got := handler.resolveForClient(request, runtime, "192.0.2.4")
		if got.decision.RuleSet != "Kids" || got.decision.OwnRule != own || got.decision.Resolver == "" {
			t.Errorf("%s decision = %+v, want Kids, own rule %t", name, got.decision, own)
		}
	}
}

func TestHandlerCapturesClientAddressOncePerQuery(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Blocking = true
	configuration.BlockedDomains = []string{"ads.example"}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	collector := &eventCollector{events: make(chan querylog.Event, 1)}
	handler.SetQueryObserver(collector)
	request := new(dns.Msg)
	request.SetQuestion("pixel.ads.example.", dns.TypeA)
	writer := new(countingRemoteWriter)

	handler.ServeDNS(writer, request)
	event := <-collector.events
	if writer.remoteCalls != 1 {
		t.Fatalf("RemoteAddr() called %d times, want 1", writer.remoteCalls)
	}
	if event.ClientIP != "192.0.2.44" {
		t.Fatalf("event client IP = %q, want 192.0.2.44", event.ClientIP)
	}
}

func TestQueryAnswerMatchesExistingPresentation(t *testing.T) {
	t.Parallel()

	response := new(dns.Msg)
	for _, value := range []string{
		"example.test. 300 IN A 192.0.2.10",
		"example.test. 300 IN AAAA 2001:db8::10",
		"www.example.test. 300 IN CNAME example.test.",
		"example.test. 300 IN NS ns1.example.test.",
		"10.2.0.192.in-addr.arpa. 300 IN PTR example.test.",
		"example.test. 300 IN MX 10 mail.example.test.",
		`example.test. 300 IN TXT "hello  world" "quoted\"value"`,
		"_dns._udp.example.test. 300 IN SRV 10 20 53 ns1.example.test.",
		"example.test. 300 IN SOA ns1.example.test. hostmaster.example.test. 42 3600 600 1209600 300",
		`example.test. 300 IN CAA 0 issue "letsencrypt.org"`,
	} {
		response.Answer = append(response.Answer, mustRR(t, value))
	}

	if got, want := queryAnswer(response), legacyQueryAnswer(response); got != want {
		t.Fatalf("queryAnswer() = %q, want existing presentation %q", got, want)
	}
}

func legacyQueryAnswer(response *dns.Msg) string {
	if response == nil || len(response.Answer) == 0 {
		return ""
	}
	const maximumAnswerBytes = 16 << 10
	var result strings.Builder
	for index, record := range response.Answer {
		if index == 64 {
			break
		}
		fields := strings.Fields(record.String())
		if len(fields) < 4 {
			continue
		}
		value := strings.Join(fields[3:], " ")
		if result.Len()+len(value)+1 > maximumAnswerBytes {
			break
		}
		if result.Len() > 0 {
			result.WriteByte('\n')
		}
		result.WriteString(value)
	}
	return result.String()
}

func TestCoalesceKeySeparatesDNSSECIntent(t *testing.T) {
	t.Parallel()

	request := new(dns.Msg)
	request.SetQuestion("WWW.Example.TEST.", dns.TypeA)
	base := coalesceKey(request)
	request.Question[0].Name = "www.example.test."
	if got := coalesceKey(request); got != base {
		t.Fatalf("normalized key = %+v, want %+v", got, base)
	}

	request.SetEdns0(dns.DefaultMsgSize, true)
	if got := coalesceKey(request); got == base {
		t.Fatal("DNSSEC OK query reused the non-DNSSEC in-flight key")
	}
	request.CheckingDisabled = true
	withCD := coalesceKey(request)
	request.CheckingDisabled = false
	if got := coalesceKey(request); got == withCD {
		t.Fatal("checking-disabled query reused the validating in-flight key")
	}
}

func TestBlockingPolicySupportsOverridesPauseBypassAndResponses(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Blocking = true
	configuration.BlockedDomains = []string{"ads.example"}
	configuration.AllowedDomains = []string{"safe.ads.example", "*.trusted.ads.example"}
	configuration.BlockingType = "custom"
	configuration.BlockingTTL = 42
	configuration.BlockingAddrs = []string{"192.0.2.9", "2001:db8::9"}
	configuration.RuleSets = []RuleSetPolicy{{Name: "No Blocking", Off: true, Clients: []string{"198.51.100.0/24"}}}
	configuration.AllowTXTReport = true
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	handler.upstreamExchange = func(_ context.Context, request *dns.Msg, _ string, _ time.Duration) (*dns.Msg, error) {
		response := new(dns.Msg)
		response.SetReply(request)
		return response, nil
	}

	request := new(dns.Msg)
	request.SetQuestion("pixel.ads.example.", dns.TypeANY)
	result := handler.resolveForClient(request, runtime, "192.0.2.4")
	if result.source != querylog.SourceBlocked || result.response.Rcode != dns.RcodeSuccess || len(result.response.Answer) != 2 {
		t.Fatalf("custom blocked result = source %q response %+v", result.source, result.response)
	}
	for _, answer := range result.response.Answer {
		if answer.Header().Ttl != 42 {
			t.Fatalf("blocking answer TTL = %d, want 42", answer.Header().Ttl)
		}
	}

	request.SetQuestion("safe.ads.example.", dns.TypeA)
	if got := handler.resolveForClient(request, runtime, "192.0.2.4"); got.source != querylog.SourceUpstream || got.decision.Policy != querylog.PolicyAllowed || got.decision.PolicyRule != "safe.ads.example" {
		t.Fatalf("allowed override source = %q, want upstream", got.source)
	}
	request.SetQuestion("child.safe.ads.example.", dns.TypeA)
	if got := handler.resolveForClient(request, runtime, "192.0.2.4"); got.source != querylog.SourceBlocked {
		t.Fatalf("exact allowed subdomain source = %q, want blocked", got.source)
	}
	request.SetQuestion("trusted.ads.example.", dns.TypeA)
	if got := handler.resolveForClient(request, runtime, "192.0.2.4"); got.source != querylog.SourceBlocked {
		t.Fatalf("wildcard allowed apex source = %q, want blocked", got.source)
	}
	request.SetQuestion("cdn.trusted.ads.example.", dns.TypeA)
	if got := handler.resolveForClient(request, runtime, "192.0.2.4"); got.source != querylog.SourceUpstream || got.decision.Policy != querylog.PolicyAllowed || got.decision.PolicyRule != "*.trusted.ads.example" {
		t.Fatalf("wildcard allowed subdomain source = %q, want upstream", got.source)
	}
	request.SetQuestion("deep.cdn.trusted.ads.example.", dns.TypeA)
	if got := handler.resolveForClient(request, runtime, "192.0.2.4"); got.source != querylog.SourceUpstream {
		t.Fatalf("wildcard allowed nested subdomain source = %q, want upstream", got.source)
	}
	request.SetQuestion("pixel.ads.example.", dns.TypeA)
	if got := handler.resolveForClient(request, runtime, "198.51.100.8"); got.source != querylog.SourceUpstream || got.decision.Policy != querylog.PolicyClientBypass || got.decision.PolicyRule != "" {
		t.Fatalf("bypass source = %q, want upstream", got.source)
	}

	handler.PauseBlocking(time.Minute)
	if !handler.BlockingPaused() {
		t.Fatal("BlockingPaused() = false after pause")
	}
	if got := handler.resolveForClient(request, runtime, "192.0.2.4"); got.source != querylog.SourceUpstream || got.decision.Policy != querylog.PolicyPaused {
		t.Fatalf("paused source = %q, want upstream", got.source)
	}
	handler.ResumeBlocking()
	if handler.BlockingPaused() {
		t.Fatal("BlockingPaused() = true after resume")
	}

	request.SetQuestion("pixel.ads.example.", dns.TypeTXT)
	result = handler.resolveForClient(request, runtime, "192.0.2.4")
	if result.source != querylog.SourceBlocked || len(result.response.Answer) != 1 {
		t.Fatalf("TXT blocked result = source %q response %+v", result.source, result.response)
	}
	if txt, ok := result.response.Answer[0].(*dns.TXT); !ok || len(txt.Txt) != 1 || txt.Txt[0] != "blocked by Sable" {
		t.Fatalf("TXT blocking answer = %#v", result.response.Answer[0])
	}
}

func TestNXDomainBlockingCanReturnTXTReport(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Blocking = true
	configuration.BlockedDomains = []string{"ads.example"}
	configuration.BlockingType = "nxdomain"
	configuration.BlockingTTL = 30
	configuration.AllowTXTReport = true
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("ads.example.", dns.TypeTXT)
	response := runtime.blockedResponse(request)
	if response.Rcode != dns.RcodeSuccess || len(response.Answer) != 1 {
		t.Fatalf("TXT response = %+v, want one report answer", response)
	}
}

func TestHandlerServesAndReportsCacheHit(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Forwarders = []string{"127.0.0.1:1"}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	request := cacheRequest("cached.example.", 10)
	if !runtime.cache.Set(request, positiveResponse(request, 60), true) {
		t.Fatal("cache Set() = false")
	}
	handler := NewHandler(runtime)
	collector := &eventCollector{events: make(chan querylog.Event, 1)}
	handler.SetQueryObserver(collector)
	lookup := cacheRequest("cached.example.", 20)
	capture := new(responseCapture)

	handler.ServeDNS(capture, lookup)
	event := <-collector.events
	if capture.message.Id != lookup.Id || len(capture.message.Answer) != 1 {
		t.Fatalf("cached response = %+v, want answer with request ID", capture.message)
	}
	if event.Source != querylog.SourceCache || event.Protocol != "UDP" || !strings.Contains(event.Answer, "A ") {
		t.Fatalf("event = %+v, want cached UDP answer", event)
	}
	if event.Decision.Cache != querylog.CacheHit || event.Decision.Resolver != querylog.ResolverCache {
		t.Fatalf("cache decision = %+v", event.Decision)
	}
	if handler.Stats().CacheHits != 1 {
		t.Fatalf("CacheHits = %d, want 1", handler.Stats().CacheHits)
	}
}

func TestHandlerServesLocalHostOverridesBeforeBlocking(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Blocking = true
	configuration.BlockedDomains = []string{"router.home.arpa"}
	configuration.Hosts = []HostOverride{{
		Name: "router.home.arpa", Addresses: []string{"192.168.1.1", "fd00::1"}, TTL: 120,
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	handler.upstreamExchange = func(context.Context, *dns.Msg, string, time.Duration) (*dns.Msg, error) {
		t.Fatal("local query reached upstream")
		return nil, nil
	}
	collector := &eventCollector{events: make(chan querylog.Event, 1)}
	handler.SetQueryObserver(collector)
	request := new(dns.Msg)
	request.SetQuestion("Router.Home.Arpa.", dns.TypeANY)
	capture := new(responseCapture)

	handler.ServeDNS(capture, request)
	event := <-collector.events
	if capture.message.Rcode != dns.RcodeSuccess || len(capture.message.Answer) != 2 {
		t.Fatalf("local response = %+v, want A and AAAA answers", capture.message)
	}
	if capture.message.Answer[0].Header().Ttl != 120 || capture.message.Answer[1].Header().Ttl != 120 {
		t.Fatalf("local answer TTLs = %d, %d", capture.message.Answer[0].Header().Ttl, capture.message.Answer[1].Header().Ttl)
	}
	if event.Source != querylog.SourceLocal {
		t.Fatalf("event source = %q, want local", event.Source)
	}
	stats := handler.Stats()
	if stats.LocalAnswers != 1 || stats.LocalHosts != 1 || stats.Blocked != 0 || stats.NoError != 1 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestLocalHostOverrideReturnsNODATAForUnsupportedType(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Hosts = []HostOverride{{
		Name: "router.home.arpa", Addresses: []string{"192.168.1.1"}, TTL: 300,
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("router.home.arpa.", dns.TypeTXT)
	response, found := runtime.localResponse(request)
	if !found || response.Rcode != dns.RcodeSuccess || len(response.Answer) != 0 {
		t.Fatalf("localResponse() = %+v, %v; want NODATA", response, found)
	}
}

func TestHandlerServesAuthoritativeZoneBeforeLocalPolicyAndUpstream(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Blocking = true
	configuration.BlockedDomains = []string{"example.test"}
	configuration.Hosts = []HostOverride{{Name: "www.example.test", Addresses: []string{"192.0.2.99"}, TTL: 60}}
	configuration.Zones = []AuthoritativeZone{{
		Name: "example.test",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 2026080801 3600 600 1209600 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."},
			{Name: "www", Type: "A", TTL: 120, Value: "192.0.2.10"},
			{Name: "*", Type: "A", TTL: 60, Value: "192.0.2.20"},
			{Name: "_https._tcp", Type: "SRV", TTL: 300, Value: "1 2 443 service.example.test."},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	handler.upstreamExchange = func(context.Context, *dns.Msg, string, time.Duration) (*dns.Msg, error) {
		t.Fatal("authoritative query reached upstream")
		return nil, nil
	}
	collector := &eventCollector{events: make(chan querylog.Event, 1)}
	handler.SetQueryObserver(collector)
	request := new(dns.Msg)
	request.SetQuestion("www.example.test.", dns.TypeA)
	capture := new(responseCapture)

	handler.ServeDNS(capture, request)
	event := <-collector.events
	if !capture.message.Authoritative || capture.message.Rcode != dns.RcodeSuccess || len(capture.message.Answer) != 1 {
		t.Fatalf("authoritative response = %+v", capture.message)
	}
	if answer, ok := capture.message.Answer[0].(*dns.A); !ok || answer.A.String() != "192.0.2.10" || answer.Hdr.Ttl != 120 {
		t.Fatalf("answer = %#v", capture.message.Answer[0])
	}
	if event.Source != querylog.SourceAuthoritative {
		t.Fatalf("event source = %q, want authoritative", event.Source)
	}
	stats := handler.Stats()
	if stats.AuthoritativeAnswers != 1 || stats.Zones != 1 || stats.LocalAnswers != 0 || stats.Blocked != 0 {
		t.Fatalf("stats = %+v", stats)
	}

	request.SetQuestion("missing.example.test.", dns.TypeA)
	response, found := runtime.authoritativeResponse(request)
	if !found || !response.Authoritative || response.Rcode != dns.RcodeSuccess || len(response.Answer) != 1 {
		t.Fatalf("wildcard response = %+v, found=%v", response, found)
	}
	if response.Answer[0].Header().Name != "missing.example.test." {
		t.Fatalf("wildcard owner = %q", response.Answer[0].Header().Name)
	}

	request.SetQuestion("_https._tcp.example.test.", dns.TypeSRV)
	response, found = runtime.authoritativeResponse(request)
	if !found || len(response.Answer) != 1 {
		t.Fatalf("SRV response = %+v, found=%v", response, found)
	}
	if answer, ok := response.Answer[0].(*dns.SRV); !ok || answer.Port != 443 || answer.Target != "service.example.test." {
		t.Fatalf("SRV answer = %#v", response.Answer[0])
	}
}

func TestHandlerFlattensANAMEIntoAuthoritativeAddressAnswers(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "example.test",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 2026080801 3600 600 1209600 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."},
			{Name: "app", Type: "ANAME", TTL: 120, Value: "origin.example.net."},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	var upstreamCalls int
	handler.upstreamExchange = func(_ context.Context, request *dns.Msg, _ string, _ time.Duration) (*dns.Msg, error) {
		upstreamCalls++
		if request.Question[0].Name != "origin.example.net." {
			t.Fatalf("ANAME target query = %q", request.Question[0].Name)
		}
		response := new(dns.Msg)
		response.SetReply(request)
		response.Answer = append(response.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "origin.example.net.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 600},
			A:   net.ParseIP("192.0.2.80"),
		})
		return response, nil
	}
	request := new(dns.Msg)
	request.SetQuestion("app.example.test.", dns.TypeA)
	result := handler.resolve(request, runtime)
	if result.source != querylog.SourceAuthoritative || !result.response.Authoritative || len(result.response.Answer) != 1 {
		t.Fatalf("ANAME result = source %q response %+v", result.source, result.response)
	}
	answer, ok := result.response.Answer[0].(*dns.A)
	if !ok || answer.Hdr.Name != "app.example.test." || answer.Hdr.Ttl != 120 || answer.A.String() != "192.0.2.80" {
		t.Fatalf("flattened ANAME answer = %#v", result.response.Answer[0])
	}
	second := handler.resolve(request, runtime)
	if len(second.response.Answer) != 1 || upstreamCalls != 1 {
		t.Fatalf("cached ANAME response = %+v, upstream calls = %d", second.response, upstreamCalls)
	}

	request.SetQuestion("app.example.test.", dns.TypeTXT)
	noData, found := runtime.authoritativeResponse(request)
	if !found || noData.Rcode != dns.RcodeSuccess || len(noData.Answer) != 0 || len(noData.Ns) != 1 {
		t.Fatalf("ANAME NODATA response = %+v, found=%v", noData, found)
	}
}

func TestAuthoritativeFWDRecordRoutesSubtreeByPriority(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "example.test",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 2026080801 3600 600 1209600 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."},
			{Name: "corp", Type: "FWD", TTL: 300, Value: "tcp 20 192.0.2.53:53"},
			{Name: "corp", Type: "FWD", TTL: 300, Value: "udp 10 192.0.2.54:53"},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("host.corp.example.test.", dns.TypeA)
	if response, found := runtime.authoritativeResponse(request); found || response != nil {
		t.Fatalf("forwarded subtree returned authoritative response %+v, found=%v", response, found)
	}
	forwarders, routed := runtime.forwardersFor(request.Question[0].Name)
	want := []string{"udp://192.0.2.54:53", "tcp://192.0.2.53:53"}
	if !routed || !slices.Equal(forwarders.endpoints, want) {
		t.Fatalf("forwardersFor() = %v, %v; want %v", forwarders, routed, want)
	}
	handler := NewHandler(runtime)
	handler.upstreamExchange = func(_ context.Context, query *dns.Msg, forwarder string, _ time.Duration) (*dns.Msg, error) {
		if forwarder != want[0] {
			t.Fatalf("first FWD endpoint = %q", forwarder)
		}
		response := new(dns.Msg)
		response.SetReply(query)
		response.Answer = append(response.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.90"),
		})
		return response, nil
	}
	result := handler.resolve(request, runtime)
	if result.source != querylog.SourceUpstream || len(result.response.Answer) != 1 || result.response.Authoritative {
		t.Fatalf("FWD result = source %q response %+v", result.source, result.response)
	}
}

// FWD priority follows Technitium: a lower value is always tried first, and
// only forwarders of the same priority share the load. Every query rotating
// over the whole list sent a priority-20 backup every other query.
func TestFWDRecordPriorityKeepsBackupsInReserve(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "example.test",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 2026080801 3600 600 1209600 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."},
			{Name: "corp", Type: "FWD", TTL: 300, Value: "udp 20 192.0.2.60:53"},
			{Name: "corp", Type: "FWD", TTL: 300, Value: "udp 10 192.0.2.10:53"},
			{Name: "corp", Type: "FWD", TTL: 300, Value: "udp 10 192.0.2.11:53"},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	var mu sync.Mutex
	var down bool
	asked := make(map[string]int)
	handler.upstreamExchange = func(_ context.Context, query *dns.Msg, forwarder string, _ time.Duration) (*dns.Msg, error) {
		mu.Lock()
		defer mu.Unlock()
		asked[forwarder]++
		if down && forwarder != "udp://192.0.2.60:53" {
			return nil, errors.New("unreachable")
		}
		response := new(dns.Msg)
		response.SetReply(query)
		return response, nil
	}
	ask := func(name string) {
		request := new(dns.Msg)
		request.SetQuestion(name, dns.TypeA)
		if result := handler.resolve(request, runtime); result.response == nil || result.response.Rcode != dns.RcodeSuccess {
			t.Fatalf("resolve %s = %+v", name, result.response)
		}
	}
	for index := range 8 {
		ask(fmt.Sprintf("host%d.corp.example.test.", index))
	}
	if asked["udp://192.0.2.60:53"] != 0 || asked["udp://192.0.2.10:53"] != 4 || asked["udp://192.0.2.11:53"] != 4 {
		t.Fatalf("with every forwarder up, asked = %v; want the two priority-10 forwarders sharing every query", asked)
	}

	mu.Lock()
	down, asked = true, make(map[string]int)
	mu.Unlock()
	ask("down.corp.example.test.")
	if asked["udp://192.0.2.60:53"] != 1 {
		t.Fatalf("with priority 10 down, asked = %v; want the priority-20 forwarder to answer", asked)
	}
}

func TestCompileSkipsDisabledAuthoritativeZones(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "disabled.test", Disabled: true,
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.disabled.test. hostmaster.disabled.test. 1 3600 600 1209600 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.disabled.test."},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("disabled.test.", dns.TypeSOA)
	if response, found := runtime.authoritativeResponse(request); found || response != nil {
		t.Fatalf("disabled zone response = %+v, found=%v", response, found)
	}
	if len(runtime.zones) != 0 {
		t.Fatalf("disabled zone count = %d", len(runtime.zones))
	}
}

func TestAuthoritativeZoneReturnsSOAForNXDomainAndNODATA(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "example.test",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 2026080801 3600 600 1209600 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."},
			{Name: "www", Type: "A", TTL: 120, Value: "192.0.2.10"},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("absent.example.test.", dns.TypeA)
	nxDomain, found := runtime.authoritativeResponse(request)
	if !found || nxDomain.Rcode != dns.RcodeNameError || len(nxDomain.Ns) != 1 {
		t.Fatalf("NXDOMAIN response = %+v, found=%v", nxDomain, found)
	}
	request.SetQuestion("www.example.test.", dns.TypeAAAA)
	noData, found := runtime.authoritativeResponse(request)
	if !found || noData.Rcode != dns.RcodeSuccess || len(noData.Answer) != 0 || len(noData.Ns) != 1 {
		t.Fatalf("NODATA response = %+v, found=%v", noData, found)
	}
}

func TestAuthoritativeZoneOmitsDisabledAndExpiredRecords(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "example.test",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 2026080801 3600 600 1209600 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."},
			{Name: "disabled", Type: "A", TTL: 60, Value: "192.0.2.10", Disabled: true},
			{Name: "expired", Type: "A", TTL: 60, Value: "192.0.2.11", ExpiresAt: time.Now().Add(-time.Minute)},
			{Name: "active", Type: "A", TTL: 60, Value: "192.0.2.12", ExpiresAt: time.Now().Add(time.Hour)},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	for _, name := range []string{"disabled.example.test.", "expired.example.test."} {
		request := new(dns.Msg)
		request.SetQuestion(name, dns.TypeA)
		response, found := runtime.authoritativeResponse(request)
		if !found || response.Rcode != dns.RcodeNameError || len(response.Answer) != 0 {
			t.Fatalf("response for %s = %+v, found=%v; want NXDOMAIN", name, response, found)
		}
	}
	request := new(dns.Msg)
	request.SetQuestion("active.example.test.", dns.TypeA)
	response, found := runtime.authoritativeResponse(request)
	if !found || response.Rcode != dns.RcodeSuccess || len(response.Answer) != 1 {
		t.Fatalf("active response = %+v, found=%v", response, found)
	}
}

func TestHandlerActivationReplacesLocalOverridesAndKeepsCompatibleCache(t *testing.T) {
	t.Parallel()

	firstConfiguration := testRuntimeConfig()
	firstConfiguration.Hosts = []HostOverride{{
		Name: "old.home.arpa", Addresses: []string{"192.168.1.2"}, TTL: 300,
	}}
	first, err := Compile(firstConfiguration)
	if err != nil {
		t.Fatalf("Compile(first) error = %v", err)
	}
	secondConfiguration := testRuntimeConfig()
	secondConfiguration.Hosts = []HostOverride{{
		Name: "new.home.arpa", Addresses: []string{"192.168.1.3"}, TTL: 300,
	}}
	second, err := Compile(secondConfiguration)
	if err != nil {
		t.Fatalf("Compile(second) error = %v", err)
	}
	handler := NewHandler(first)
	handler.Activate(second)
	active := handler.runtime.Load()
	if _, found := active.localHostFor("old.home.arpa."); found {
		t.Fatal("old local override remained active")
	}
	if _, found := active.localHostFor("new.home.arpa."); !found {
		t.Fatal("new local override was not activated")
	}
	if active.cache != first.cache {
		t.Fatal("compatible local override reload discarded the warm cache")
	}
}

func TestRuntimeUsesLongestConditionalForwardingSuffix(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Routes = []ForwardingRoute{
		{Domain: "example", Forwarders: []string{"192.0.2.1:53"}},
		{Domain: "corp.example", Forwarders: []string{"192.0.2.2:53"}},
	}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	forwarders, routed := runtime.forwardersFor("service.dev.corp.example.")
	if !routed || len(forwarders.endpoints) != 1 || forwarders.endpoints[0] != "192.0.2.2:53" {
		t.Fatalf("forwardersFor() = %v, %v; want longest matching route", forwarders, routed)
	}
	forwarders, routed = runtime.forwardersFor("unrelated.test.")
	if routed || forwarders.endpoints[0] != configuration.Forwarders[0] {
		t.Fatalf("forwardersFor(default) = %v, %v", forwarders, routed)
	}
}

func TestResolveCoalescesConcurrentCacheMisses(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Forwarders = []string{"192.0.2.1:53"}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)

	var calls atomic.Int32
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	handler.upstreamExchange = func(_ context.Context, request *dns.Msg, _ string, _ time.Duration) (*dns.Msg, error) {
		calls.Add(1)
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return positiveResponse(request, 60), nil
	}

	// SetQuestion assigns a random id, so set the id afterwards to give each
	// caller a distinct, known id.
	makeRequest := func(id uint16) *dns.Msg {
		request := new(dns.Msg)
		request.SetQuestion("coalesce.example.", dns.TypeA)
		request.SetEdns0(dns.DefaultMsgSize, true)
		request.Id = id
		return request
	}

	const callers = 6
	responses := make([]resolution, callers)
	var wg sync.WaitGroup

	// The leader enters the upstream exchange first; the followers then coalesce
	// onto the in-flight resolution instead of each hitting the upstream.
	wg.Add(1)
	go func() {
		defer wg.Done()
		responses[0] = handler.resolveForClient(makeRequest(1), runtime, "192.0.2.1")
	}()
	<-entered
	for index := 1; index < callers; index++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			responses[index] = handler.resolveForClient(makeRequest(uint16(index+1)), runtime, "192.0.2.1")
		}(index)
	}
	time.Sleep(30 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("upstream called %d times for %d concurrent identical misses, want 1", got, callers)
	}
	for index, result := range responses {
		if result.response == nil || len(result.response.Answer) != 1 {
			t.Fatalf("caller %d response = %+v, want one answer", index, result.response)
		}
		if want := uint16(index + 1); result.response.Id != want {
			t.Fatalf("caller %d response id = %d, want %d (its own request id)", index, result.response.Id, want)
		}
	}
}

func TestUpstreamHealthTrackerDeprioritizesFailedForwarder(t *testing.T) {
	t.Parallel()
	tracker := newUpstreamHealthTracker()
	now := time.Now()
	tracker.now = func() time.Time { return now }
	forwarders := forwardersOf([]string{"a", "b", "c"})

	if got := tracker.order(forwarders, 1); !slices.Equal(got, []string{"b", "c", "a"}) {
		t.Fatalf("all-healthy order from start=1 = %v, want round-robin", got)
	}

	tracker.markUnhealthy("b")
	if got := tracker.order(forwarders, 0); !slices.Equal(got, []string{"a", "c", "b"}) {
		t.Fatalf("cooling order = %v, want the failed forwarder last", got)
	}

	now = now.Add(upstreamUnhealthyCooldown + time.Second)
	if got := tracker.order(forwarders, 0); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Fatalf("post-cooldown order = %v, want the recovered forwarder back in rotation", got)
	}

	tracker.markUnhealthy("a")
	tracker.markHealthy("a")
	if got := tracker.order(forwarders, 0); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Fatalf("after markHealthy = %v, want the cleared forwarder in rotation", got)
	}
}

func TestUpstreamHealthTrackerOrdersByPriorityRank(t *testing.T) {
	t.Parallel()
	tracker := newUpstreamHealthTracker()
	now := time.Now()
	tracker.now = func() time.Time { return now }
	forwarders := forwarderList{endpoints: []string{"a", "b", "c", "d", "e"}, ranks: []int{0, 0, 5, 5, 9}}

	for start, want := range [][]string{{"a", "b", "c", "d", "e"}, {"b", "a", "d", "c", "e"}, {"a", "b", "c", "d", "e"}} {
		if got := tracker.order(forwarders, uint64(start)); !slices.Equal(got, want) {
			t.Fatalf("order from start=%d = %v, want %v: each rank rotates on its own", start, got, want)
		}
	}
	// Health still comes first: a failed first-rank forwarder waits behind
	// every healthy one, whatever its priority.
	tracker.markUnhealthy("a")
	tracker.markUnhealthy("b")
	if got := tracker.order(forwarders, 0); !slices.Equal(got, []string{"c", "d", "e", "a", "b"}) {
		t.Fatalf("cooling order = %v, want the next rank first and the failed ones last", got)
	}
}

func TestCompileNormalizesBlockedDomainsRegardlessOfCase(t *testing.T) {
	t.Parallel()
	configuration := testRuntimeConfig()
	configuration.Blocking = true
	// A canonical name takes the fast path; a mixed-case name still normalizes.
	configuration.BlockedDomains = []string{"blocked.example", "MixedCase.Example"}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	if !runtime.matchesBlocked("blocked.example") {
		t.Fatal("canonical blocked domain did not match")
	}
	if !runtime.matchesBlocked("mixedcase.example") {
		t.Fatal("mixed-case blocked domain was not normalized to match")
	}
}

func TestHandlerFailsOverToNextForwarder(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Forwarders = []string{"192.0.2.1:53", "192.0.2.2:53"}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	var attempted []string
	handler.upstreamExchange = func(
		_ context.Context,
		request *dns.Msg,
		forwarder string,
		_ time.Duration,
	) (*dns.Msg, error) {
		attempted = append(attempted, forwarder)
		if forwarder == "192.0.2.1:53" {
			return nil, errors.New("unavailable")
		}
		return positiveResponse(request, 60), nil
	}
	request := cacheRequest("failover.example.", 1)
	result := handler.resolve(request, runtime)
	if result.response.Rcode != dns.RcodeSuccess || len(result.response.Answer) != 1 {
		t.Fatalf("resolve() response = %+v, want successful failover", result.response)
	}
	// The unreachable forwarder is retried once (a dropped packet is common on a
	// lossy path) before failover moves on to the next one.
	want := []string{"192.0.2.1:53", "192.0.2.1:53", "192.0.2.2:53"}
	if !slices.Equal(attempted, want) {
		t.Fatalf("attempted = %v, want %v", attempted, want)
	}
}

func TestHandlerFailsOverWhenTheFirstForwarderStalls(t *testing.T) {
	t.Parallel()

	// The failure this pins down only appears when the first forwarder fails by
	// going silent rather than by answering with an error: the pool used to share
	// one deadline, so a stalled upstream spent the whole query budget and every
	// later forwarder was dialed with no time left.
	configuration := testRuntimeConfig()
	configuration.Forwarders = []string{"192.0.2.1:53", "192.0.2.2:53"}
	configuration.Timeout = 300 * time.Millisecond
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	var mu sync.Mutex
	budgets := make(map[string]time.Duration)
	handler.upstreamExchange = func(
		ctx context.Context,
		request *dns.Msg,
		forwarder string,
		_ time.Duration,
	) (*dns.Msg, error) {
		deadline, bounded := ctx.Deadline()
		if !bounded {
			return nil, errors.New("attempt ran without a deadline")
		}
		mu.Lock()
		budgets[forwarder] = time.Until(deadline)
		mu.Unlock()
		if forwarder == "192.0.2.1:53" {
			<-ctx.Done()
			return nil, errors.New("read udp 192.0.2.1:53: i/o timeout")
		}
		return positiveResponse(request, 60), nil
	}
	request := cacheRequest("stalled.example.", 1)
	result := handler.resolve(request, runtime)
	if result.response.Rcode != dns.RcodeSuccess || len(result.response.Answer) != 1 {
		t.Fatalf("resolve() response = %+v, want the second forwarder to answer", result.response)
	}
	mu.Lock()
	defer mu.Unlock()
	if budgets["192.0.2.2:53"] < configuration.Timeout/4 {
		t.Fatalf("second forwarder had %v of the %v budget, want a usable share", budgets["192.0.2.2:53"], configuration.Timeout)
	}
}

func TestExchangeContextLeavesUntriedForwardersHealthy(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Forwarders = []string{"192.0.2.1:53", "192.0.2.2:53"}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	handler.upstreamExchange = func(
		context.Context,
		*dns.Msg,
		string,
		time.Duration,
	) (*dns.Msg, error) {
		t.Error("a spent budget still sent a query upstream")
		return nil, errors.New("unexpected exchange")
	}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	_, err = handler.exchangeContext(ctx, cacheRequest("spent.example.", 1), runtime, forwardersOf(configuration.Forwarders))
	if !errors.Is(err, errForwarderNotTried) {
		t.Fatalf("exchangeContext() error = %v, want it to report %v", err, errForwarderNotTried)
	}
	// Cooling down an endpoint that was never contacted would push a healthy
	// upstream to the back of the pool for the next ten seconds.
	if len(handler.upstreamHealth.retryAfter) != 0 {
		t.Fatalf("upstream cooldowns = %v, want none for forwarders that were never queried", handler.upstreamHealth.retryAfter)
	}
}

func BenchmarkBlockedLookup(b *testing.B) {
	configuration := testRuntimeConfig()
	configuration.Blocking = true
	configuration.BlockedDomains = []string{"ads.example"}
	runtime, err := Compile(configuration)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = runtime.matchesBlocked("pixel.telemetry.ads.example.")
	}
}

func BenchmarkConditionalForwardingLookup(b *testing.B) {
	configuration := testRuntimeConfig()
	configuration.Routes = []ForwardingRoute{
		{Domain: "example", Forwarders: []string{"192.0.2.1:53"}},
		{Domain: "corp.example", Forwarders: []string{"192.0.2.2:53"}},
	}
	runtime, err := Compile(configuration)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		_, _ = runtime.forwardersFor("service.dev.corp.example.")
	}
}

func BenchmarkLocalHostLookup(b *testing.B) {
	configuration := testRuntimeConfig()
	configuration.Hosts = []HostOverride{{
		Name: "router.home.arpa", Addresses: []string{"192.168.1.1", "fd00::1"}, TTL: 300,
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		_, _ = runtime.localHostFor("router.home.arpa.")
	}
}

func BenchmarkAuthoritativeLookup(b *testing.B) {
	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "example.test",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 2026080801 3600 600 1209600 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."},
			{Name: "api", Type: "A", TTL: 60, Value: "192.0.2.10"},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		b.Fatal(err)
	}
	request := new(dns.Msg)
	request.SetQuestion("api.example.test.", dns.TypeA)
	b.ReportAllocs()
	for b.Loop() {
		_, _ = runtime.authoritativeResponse(request)
	}
}

func BenchmarkLocalHostResponse(b *testing.B) {
	configuration := testRuntimeConfig()
	configuration.Hosts = []HostOverride{{
		Name: "router.home.arpa", Addresses: []string{"192.168.1.1", "fd00::1"}, TTL: 300,
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		b.Fatal(err)
	}
	request := new(dns.Msg)
	request.SetQuestion("router.home.arpa.", dns.TypeA)
	b.ReportAllocs()
	for b.Loop() {
		_, _ = runtime.localResponse(request)
	}
}

func BenchmarkBlockedLookupWithLargePolicy(b *testing.B) {
	const policySize = 100_000
	b.StopTimer()
	configuration := testRuntimeConfig()
	configuration.Blocking = true
	configuration.BlockedDomains = make([]string, 0, policySize)
	for index := range policySize {
		configuration.BlockedDomains = append(configuration.BlockedDomains, fmt.Sprintf("host-%d.example", index))
	}
	runtime, err := Compile(configuration)
	if err != nil {
		b.Fatal(err)
	}
	b.StartTimer()
	b.ReportAllocs()
	for b.Loop() {
		_ = runtime.matchesBlocked("pixel.host-99999.example.")
	}
}

func testRuntimeConfig() RuntimeConfig {
	return RuntimeConfig{
		Recursion:  "allow",
		Forwarders: []string{"127.0.0.1:53"},
		Timeout:    time.Second,
		CacheSize:  1_024,
	}
}

func TestCompileSelectsRFC5011OnlyForBundledAnchors(t *testing.T) {
	t.Parallel()
	configuration := testRuntimeConfig()
	configuration.DNSSECValidation = true
	configuration.DNSSECTrustAnchorUpdates = true
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatal(err)
	}
	if !runtime.managedTrustAnchors {
		t.Fatal("bundled anchors did not enable RFC 5011 management")
	}
	configuration.DNSSECTrustAnchors = []string{trustanchor.DefaultRootKSK2017}
	runtime, err = Compile(configuration)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.managedTrustAnchors {
		t.Fatal("operator-provided anchor unexpectedly enabled RFC 5011 management")
	}
}

func TestApplyManagedTrustAnchorsKeepsCacheWhenAnchorsUnchanged(t *testing.T) {
	t.Parallel()
	configuration := testRuntimeConfig()
	configuration.DNSSECValidation = true
	configuration.DNSSECTrustAnchorUpdates = true
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(runtime)
	request := cacheRequest("example.com.", 1)
	if !runtime.cache.Set(request, positiveResponse(request, 300), true) {
		t.Fatal("failed to seed the response cache")
	}

	anchors := []string{trustanchor.DefaultRootKSK2017, trustanchor.DefaultRootKSK2024}
	handler.ApplyManagedTrustAnchors(anchors, false)
	if entries := handler.Stats().CacheEntries; entries != 1 {
		t.Fatalf("CacheEntries = %d after an unchanged refresh, want 1", entries)
	}

	handler.ApplyManagedTrustAnchors([]string{trustanchor.DefaultRootKSK2024}, false)
	if entries := handler.Stats().CacheEntries; entries != 0 {
		t.Fatalf("CacheEntries = %d after a changed anchor set, want 0", entries)
	}
}

func benchmarkCacheHitHandler(b testing.TB) (*Handler, *dns.Msg) {
	b.Helper()
	configuration := testRuntimeConfig()
	configuration.CacheSize = 10_000
	runtime, err := Compile(configuration)
	if err != nil {
		b.Fatal(err)
	}
	handler := NewHandler(runtime)
	request := cacheRequest("example.com.", 1)
	if !runtime.cache.Set(request, positiveResponse(request, 300), true) {
		b.Fatal("failed to seed the response cache")
	}
	return handler, request
}

var benchmarkQueryEvent querylog.Event

type benchmarkQueryObserver struct{}

func (benchmarkQueryObserver) Enabled() bool { return true }

func (benchmarkQueryObserver) Record(event querylog.Event) {
	benchmarkQueryEvent = event
}

// BenchmarkServeDNSCacheHit measures the whole per-query handler cost for a
// cache hit, which is the steady state the dnsperf comparison exercises.
func BenchmarkServeDNSCacheHit(b *testing.B) {
	handler, request := benchmarkCacheHitHandler(b)
	b.ReportAllocs()
	for b.Loop() {
		handler.ServeDNS(discardWriter{}, request)
	}
}

// BenchmarkServeDNSCacheHitWithLogging keeps the default query-observer path in
// the regression suite. Formatting the persisted answer and decision is part of
// Sable's normal production cost even though persistence itself is asynchronous.
func BenchmarkServeDNSCacheHitWithLogging(b *testing.B) {
	handler, request := benchmarkCacheHitHandler(b)
	handler.SetQueryObserver(benchmarkQueryObserver{})
	b.ReportAllocs()
	for b.Loop() {
		handler.ServeDNS(discardWriter{}, request)
	}
}

// BenchmarkServeDNSCacheHitMixedCase is the logged cache hit for a query that
// uses 0x20 mixed case, as many recursive resolvers send.
func BenchmarkServeDNSCacheHitMixedCase(b *testing.B) {
	handler, _ := benchmarkCacheHitHandler(b)
	handler.SetQueryObserver(benchmarkQueryObserver{})
	request := cacheRequest("ExAmPlE.CoM.", 1)
	b.ReportAllocs()
	for b.Loop() {
		handler.ServeDNS(discardWriter{}, request)
	}
}

// BenchmarkServeDoHCacheHit is the logged cache hit over DoH, through to the
// packed reply and its HTTP cache lifetime.
func BenchmarkServeDoHCacheHit(b *testing.B) {
	handler, request := benchmarkCacheHitHandler(b)
	handler.SetQueryObserver(benchmarkQueryObserver{})
	ctx := context.WithValue(context.Background(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443})
	httpRequest := httptest.NewRequest(http.MethodPost, "/dns-query", nil).WithContext(ctx)
	httpRequest.RemoteAddr = "192.0.2.44:53000"
	b.ReportAllocs()
	for b.Loop() {
		writer := newDoHResponseWriter(httpRequest)
		handler.ServeDNS(writer, request)
		if _, err := writer.pack(); err != nil {
			b.Fatal(err)
		}
		_ = writer.httpCacheControl()
	}
}

// BenchmarkServeDNSCacheHitParallel shows how the same path holds up once more
// than one reader is feeding it.
func BenchmarkServeDNSCacheHitParallel(b *testing.B) {
	handler, request := benchmarkCacheHitHandler(b)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		local := request.Copy()
		for pb.Next() {
			handler.ServeDNS(discardWriter{}, local)
		}
	})
}

var benchmarkInflightKeyValue inflightKey
var benchmarkAnswerValue string

func BenchmarkCoalesceKey(b *testing.B) {
	request := new(dns.Msg)
	request.SetQuestion("www.Example.COM.", dns.TypeAAAA)
	request.SetEdns0(dns.DefaultMsgSize, true)
	request.CheckingDisabled = true
	b.ReportAllocs()
	for b.Loop() {
		benchmarkInflightKeyValue = coalesceKey(request)
	}
}

func BenchmarkQueryAnswer(b *testing.B) {
	response := new(dns.Msg)
	for _, value := range []string{
		"example.com. 300 IN A 192.0.2.10",
		"example.com. 300 IN AAAA 2001:db8::10",
		`example.com. 300 IN TXT "v=spf1 include:example.net -all"`,
	} {
		record, err := dns.NewRR(value)
		if err != nil {
			b.Fatal(err)
		}
		response.Answer = append(response.Answer, record)
	}
	b.ReportAllocs()
	for b.Loop() {
		benchmarkAnswerValue = queryAnswer(response)
	}
}

// BenchmarkWireRoundTrip measures what miekg/dns spends per query outside the
// handler: unpacking the request off the socket and packing the reply back.
// Read it against BenchmarkServeDNSCacheHit to see how much of a query never
// reaches Sable's own code.
func BenchmarkWireRoundTrip(b *testing.B) {
	request := cacheRequest("example.com.", 1)
	response := positiveResponse(request, 300)
	wire, err := request.Pack()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		decoded := new(dns.Msg)
		if err := decoded.Unpack(wire); err != nil {
			b.Fatal(err)
		}
		if _, err := response.Pack(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSetReply(b *testing.B) {
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	b.ReportAllocs()
	for b.Loop() {
		response := new(dns.Msg)
		response.SetReply(request)
	}
}

func TestCompileAppliesZoneDNSSECValidationOptOut(t *testing.T) {
	t.Parallel()
	configuration := testRuntimeConfig()
	configuration.DNSSECValidation = true
	configuration.Zones = []AuthoritativeZone{
		{
			Name: "private.test", Type: "forwarder", DNSSECValidationDisabled: true,
			Records: []ZoneRecord{
				{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.private.test. hostmaster.private.test. 1 3600 600 1209600 300"},
				{Name: "@", Type: "FWD", TTL: 300, Value: "udp 0 10.2.0.245"},
			},
		},
		{
			Name: "validated.test", Type: "forwarder",
			Records: []ZoneRecord{
				{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.validated.test. hostmaster.validated.test. 1 3600 600 1209600 300"},
				{Name: "@", Type: "FWD", TTL: 300, Value: "udp 0 192.0.2.53"},
			},
		},
	}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatal(err)
	}
	if !runtime.dnssec.hasNegativeTrustAnchor("host.private.test.") {
		t.Fatal("forwarder zone opt-out did not reach the validator")
	}
	if runtime.dnssec.hasNegativeTrustAnchor("host.validated.test.") {
		t.Fatal("validation was disabled for a zone that did not ask for it")
	}
}

func TestCompileRejectsDNSSECValidationOptOutOnPrimaryZone(t *testing.T) {
	t.Parallel()
	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{
		{
			Name: "example.test", Type: "primary", DNSSECValidationDisabled: true,
			Records: []ZoneRecord{
				{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 1 3600 600 1209600 300"},
				{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."},
			},
		},
	}
	if _, err := Compile(configuration); err == nil {
		t.Fatal("Compile() accepted a DNSSEC validation opt-out on a primary zone")
	}
}

func TestActivateZonesUpdatesDNSSECValidationOptOut(t *testing.T) {
	t.Parallel()
	configuration := testRuntimeConfig()
	configuration.DNSSECValidation = true
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(runtime)
	zones := []AuthoritativeZone{{
		Name: "private.test", Type: "forwarder", DNSSECValidationDisabled: true,
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.private.test. hostmaster.private.test. 1 3600 600 1209600 300"},
			{Name: "@", Type: "FWD", TTL: 300, Value: "udp 0 10.2.0.245"},
		},
	}}
	if err := handler.ActivateZones(zones, nil); err != nil {
		t.Fatal(err)
	}
	active := handler.runtime.Load()
	if !active.dnssec.hasNegativeTrustAnchor("host.private.test.") {
		t.Fatal("zone activation did not apply the DNSSEC validation opt-out")
	}
	zones[0].DNSSECValidationDisabled = false
	if err := handler.ActivateZones(zones, nil); err != nil {
		t.Fatal(err)
	}
	active = handler.runtime.Load()
	if active.dnssec.hasNegativeTrustAnchor("host.private.test.") {
		t.Fatal("re-enabling validation left the zone marked insecure")
	}
}

func TestHandlerTransfersCatalogZonesButRefusesQueries(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "catalog.invalid", Type: "catalog",
		ZoneTransfer: "acl", TransferACL: []string{"192.0.2.0/24"},
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 0, Value: "invalid. invalid. 2026081701 3600 600 1209600 0"},
			{Name: "@", Type: "NS", TTL: 0, Value: "invalid."},
			{Name: "version", Type: "TXT", TTL: 0, Value: `"2"`},
			{Name: "nj2xg5b.zones", Type: "PTR", TTL: 0, Value: "example.test."},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)

	transfer := new(dns.Msg)
	transfer.SetAxfr("catalog.invalid.")
	authorized := &transferCapture{remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.44"), Port: 53000}}
	handler.ServeDNS(authorized, transfer)

	var transferred []dns.RR
	for _, message := range authorized.messages {
		transferred = append(transferred, message.Answer...)
	}
	if !slices.ContainsFunc(transferred, func(record dns.RR) bool {
		return record.Header().Rrtype == dns.TypePTR && record.Header().Name == "nj2xg5b.zones.catalog.invalid."
	}) {
		t.Fatalf("catalog AXFR records = %v, want the member PTR record", transferred)
	}

	// RFC 9432 catalogs are transferred, never resolved. Answering would hand
	// any client the list of every zone the fleet serves.
	for _, name := range []string{"catalog.invalid.", "version.catalog.invalid.", "nj2xg5b.zones.catalog.invalid."} {
		query := new(dns.Msg)
		query.SetQuestion(name, dns.TypeTXT)
		capture := new(responseCapture)
		handler.ServeDNS(capture, query)
		if capture.message == nil || capture.message.Rcode != dns.RcodeRefused {
			t.Fatalf("query for %s = %+v, want REFUSED", name, capture.message)
		}
	}
}

func TestHandlerSkipsCatalogMembersAwaitingTransfer(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "member.test", Type: "secondary", AwaitingTransfer: true,
		PrimaryServers: []string{"192.0.2.53"}, PrimaryProtocol: "tcp",
	}}
	if _, err := Compile(configuration); err != nil {
		t.Fatalf("a member awaiting its first transfer must compile, got %v", err)
	}
}

func TestAuthoritativeZoneChasesCNAMEChainIntoAnswer(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "example.test",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 2026080801 3600 600 1209600 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."},
			{Name: "host", Type: "A", TTL: 120, Value: "192.0.2.10"},
			{Name: "host", Type: "AAAA", TTL: 120, Value: "2001:db8::10"},
			{Name: "id", Type: "CNAME", TTL: 900, Value: "host.example.test."},
			{Name: "hop", Type: "CNAME", TTL: 900, Value: "id.example.test."},
			{Name: "dangling", Type: "CNAME", TTL: 900, Value: "absent.example.test."},
			{Name: "elsewhere", Type: "CNAME", TTL: 900, Value: "target.offsite.invalid."},
			{Name: "loop-a", Type: "CNAME", TTL: 900, Value: "loop-b.example.test."},
			{Name: "loop-b", Type: "CNAME", TTL: 900, Value: "loop-a.example.test."},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}

	ask := func(name string, recordType uint16) *dns.Msg {
		t.Helper()
		request := new(dns.Msg)
		request.SetQuestion(name, recordType)
		response, found := runtime.authoritativeResponse(request)
		if !found {
			t.Fatalf("authoritativeResponse(%s) not answered locally", name)
		}
		return response
	}

	// The reported bug: a lone CNAME answer makes glibc and Go report "no such
	// host", so the address has to arrive in the same reply.
	single := ask("id.example.test.", dns.TypeA)
	if single.Rcode != dns.RcodeSuccess || len(single.Answer) != 2 {
		t.Fatalf("id answer = %+v; want CNAME plus A", single.Answer)
	}
	if _, ok := single.Answer[0].(*dns.CNAME); !ok {
		t.Fatalf("id answer[0] = %T; want *dns.CNAME", single.Answer[0])
	}
	address, ok := single.Answer[1].(*dns.A)
	if !ok || address.A.String() != "192.0.2.10" {
		t.Fatalf("id answer[1] = %v; want A 192.0.2.10", single.Answer[1])
	}

	// Chasing must follow the requested type, not stop at the first address.
	sixSingle := ask("id.example.test.", dns.TypeAAAA)
	if len(sixSingle.Answer) != 2 {
		t.Fatalf("id AAAA answer = %+v; want CNAME plus AAAA", sixSingle.Answer)
	}
	if _, ok := sixSingle.Answer[1].(*dns.AAAA); !ok {
		t.Fatalf("id AAAA answer[1] = %T; want *dns.AAAA", sixSingle.Answer[1])
	}

	multi := ask("hop.example.test.", dns.TypeA)
	if multi.Rcode != dns.RcodeSuccess || len(multi.Answer) != 3 {
		t.Fatalf("hop answer = %+v; want two CNAMEs plus A", multi.Answer)
	}

	// A CNAME query still answers with just the alias, chain untouched.
	alias := ask("hop.example.test.", dns.TypeCNAME)
	if len(alias.Answer) != 1 {
		t.Fatalf("hop CNAME answer = %+v; want the alias alone", alias.Answer)
	}

	// RFC 6604: the rcode belongs to the last name in the chain.
	dangling := ask("dangling.example.test.", dns.TypeA)
	if dangling.Rcode != dns.RcodeNameError || len(dangling.Answer) != 1 || len(dangling.Ns) != 1 {
		t.Fatalf("dangling answer = %+v ns = %+v rcode = %d; want NXDOMAIN with the alias kept", dangling.Answer, dangling.Ns, dangling.Rcode)
	}

	// Off-zone targets stay the querying resolver's problem.
	offsite := ask("elsewhere.example.test.", dns.TypeA)
	if offsite.Rcode != dns.RcodeSuccess || len(offsite.Answer) != 1 {
		t.Fatalf("offsite answer = %+v; want the alias alone", offsite.Answer)
	}

	// A loop must terminate without repeating hops forever.
	loop := ask("loop-a.example.test.", dns.TypeA)
	if loop.Rcode != dns.RcodeSuccess || len(loop.Answer) != 2 {
		t.Fatalf("loop answer = %+v; want the two aliases and nothing more", loop.Answer)
	}
}

func TestAuthoritativeZoneChasesCNAMEIntoNoDataAndWildcards(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "example.test",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 2026080801 3600 600 1209600 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."},
			{Name: "sixonly", Type: "AAAA", TTL: 120, Value: "2001:db8::20"},
			{Name: "nodata", Type: "CNAME", TTL: 900, Value: "sixonly.example.test."},
			{Name: "*.wild", Type: "A", TTL: 120, Value: "192.0.2.30"},
			{Name: "star", Type: "CNAME", TTL: 900, Value: "anything.wild.example.test."},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}

	request := new(dns.Msg)
	request.SetQuestion("nodata.example.test.", dns.TypeA)
	noData, found := runtime.authoritativeResponse(request)
	if !found || noData.Rcode != dns.RcodeSuccess || len(noData.Answer) != 1 {
		t.Fatalf("nodata answer = %+v found = %v; want NOERROR with the alias alone", noData, found)
	}

	request.SetQuestion("star.example.test.", dns.TypeA)
	wild, found := runtime.authoritativeResponse(request)
	if !found || wild.Rcode != dns.RcodeSuccess || len(wild.Answer) != 2 {
		t.Fatalf("wildcard answer = %+v found = %v; want CNAME plus the expanded A", wild, found)
	}
	expanded, ok := wild.Answer[1].(*dns.A)
	if !ok || expanded.Hdr.Name != "anything.wild.example.test." || expanded.A.String() != "192.0.2.30" {
		t.Fatalf("wildcard answer[1] = %v; want A 192.0.2.30 owned by the chased name", wild.Answer[1])
	}
}

func TestExchangeWithRetriesReportsExpiredContextInsteadOfEmptyResult(t *testing.T) {
	t.Parallel()
	runtime, err := Compile(testRuntimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(runtime)
	attempts := 0
	handler.upstreamExchange = func(context.Context, *dns.Msg, string, time.Duration) (*dns.Msg, error) {
		attempts++
		return nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	response, err := handler.exchangeWithRetries(ctx, request, "udp://127.0.0.1:53", time.Second, 2, nil)
	if response != nil {
		t.Fatalf("expired context returned a response: %+v", response)
	}
	if err == nil {
		t.Fatal("expired context returned no error, which hands callers a nil response and a nil error")
	}
	if attempts != 0 {
		t.Fatalf("expired context still queried the upstream %d times", attempts)
	}
}

func TestExchangeWithRetriesRejectsEmptyUpstreamResult(t *testing.T) {
	t.Parallel()
	runtime, err := Compile(testRuntimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(runtime)
	handler.upstreamExchange = func(context.Context, *dns.Msg, string, time.Duration) (*dns.Msg, error) {
		return nil, nil
	}

	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	response, err := handler.exchangeWithRetries(context.Background(), request, "udp://127.0.0.1:53", time.Second, 1, nil)
	if response != nil || err == nil {
		t.Fatalf("empty upstream result = (%+v, %v), want (nil, error)", response, err)
	}
}

func TestResolveUpstreamWithValidationSurvivesEmptyUpstreamResult(t *testing.T) {
	t.Parallel()
	configuration := testRuntimeConfig()
	configuration.DNSSECValidation = true
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.dnssec == nil {
		t.Fatal("DNSSEC validation did not compile a validator")
	}
	handler := NewHandler(runtime)
	handler.upstreamExchange = func(context.Context, *dns.Msg, string, time.Duration) (*dns.Msg, error) {
		return nil, nil
	}

	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	response, state, err := handler.resolveUpstreamWithinTimeout(request, runtime, []string{"udp://127.0.0.1:53"})
	if response != nil {
		t.Fatalf("empty upstream result returned a response: %+v", response)
	}
	if err == nil {
		t.Fatal("empty upstream result returned no error")
	}
	if state != validationIndeterminate {
		t.Fatalf("validation state = %v, want indeterminate", state)
	}
}

func TestConvertedPrimaryIgnoresLateSecondaryExpiry(t *testing.T) {
	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "secondary.test", Type: "secondary", PrimaryServers: []string{"192.0.2.53:53"}, PrimaryProtocol: "tcp",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.secondary.test. hostmaster.secondary.test. 1 10 3 20 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.secondary.test."},
			{Name: "www", Type: "A", TTL: 60, Value: "192.0.2.10"},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(runtime)
	handler.SetZoneExpired("secondary.test", true)
	configuration.Zones[0].Type = "primary"
	configuration.Zones[0].PrimaryServers = nil
	configuration.Zones[0].PrimaryProtocol = ""
	if err := handler.ActivateZones(configuration.Zones, nil); err != nil {
		t.Fatal(err)
	}
	// Reproduce the refresher writing expiry after conversion committed.
	handler.SetZoneExpired("secondary.test", true)
	request := new(dns.Msg)
	request.SetQuestion("www.secondary.test.", dns.TypeA)
	response := new(responseCapture)
	handler.ServeDNS(response, request)
	if response.message == nil || response.message.Rcode != dns.RcodeSuccess || !response.message.Authoritative || len(response.message.Answer) != 1 {
		t.Fatalf("converted primary unavailable: %+v", response.message)
	}
}

type rawEventObserver struct{ event querylog.Event }

func (*rawEventObserver) Enabled() bool { return true }

func (observer *rawEventObserver) Record(event querylog.Event) { observer.event = event }

func TestServeDNSLeavesAnswerFormattingToTheQueryLog(t *testing.T) {
	t.Parallel()
	handler, _ := benchmarkCacheHitHandler(t)
	observer := &rawEventObserver{}
	handler.SetQueryObserver(observer)
	handler.ServeDNS(discardWriter{}, cacheRequest("ExAmPlE.CoM.", 7))

	event := observer.event
	if event.Name != "example.com" {
		t.Fatalf("event name = %q, want example.com", event.Name)
	}
	if event.Answer != "" || event.AnswerSource == nil {
		t.Fatalf("event answer = %q, source = %v; want it left to the log writer", event.Answer, event.AnswerSource)
	}
	event.ResolveAnswer()
	if event.Answer != "A 192.0.2.1" || event.AnswerSource != nil {
		t.Fatalf("resolved answer = %q, source = %v; want A 192.0.2.1 and no source", event.Answer, event.AnswerSource)
	}
}

func TestBlockedNegativeAnswersCarrySOA(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name      string
		blockType string
		qtype     uint16
		rcode     int
	}{
		{name: "nxdomain", blockType: "nxdomain", qtype: dns.TypeA, rcode: dns.RcodeNameError},
		{name: "empty answer", blockType: "zero", qtype: dns.TypeMX, rcode: dns.RcodeSuccess},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			configuration := testRuntimeConfig()
			configuration.Blocking = true
			configuration.BlockedDomains = []string{"logs.example"}
			configuration.BlockingType = test.blockType
			configuration.BlockingTTL = 45
			runtime, err := Compile(configuration)
			if err != nil {
				t.Fatalf("Compile() error = %v", err)
			}
			request := new(dns.Msg)
			request.SetQuestion("scribe.logs.example.", test.qtype)
			response := runtime.blockedResponse(request)
			if response.Rcode != test.rcode || len(response.Answer) != 0 || len(response.Ns) != 1 {
				t.Fatalf("response = %+v, want rcode %d, no answers, one SOA", response, test.rcode)
			}
			soa, ok := response.Ns[0].(*dns.SOA)
			if !ok || soa.Hdr.Name != "scribe.logs.example." || soa.Hdr.Ttl != 45 || soa.Minttl != 45 {
				t.Fatalf("authority = %#v, want SOA for the blocked name with TTL and minimum 45", response.Ns[0])
			}
		})
	}
}

func TestBlockedAddressAnswerHasNoSOA(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.Blocking = true
	configuration.BlockedDomains = []string{"logs.example"}
	configuration.BlockingType = "zero"
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("scribe.logs.example.", dns.TypeA)
	response := runtime.blockedResponse(request)
	if len(response.Answer) != 1 || len(response.Ns) != 0 {
		t.Fatalf("response = %+v, want one address and no authority", response)
	}
}

// A wildcard only answers for names whose closest encloser is its own parent
// (RFC 4592 section 2.2.1). Under a name that exists, an empty non-terminal
// included, the wildcard further up stays out of it and the answer is
// NXDOMAIN. The 2026-11-28 audit and Gemini's third review both found the
// wildcard expanding across them.
func TestAuthoritativeWildcardStopsAtTheClosestEncloser(t *testing.T) {
	t.Parallel()
	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "example.test",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 2026080801 3600 600 1209600 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."},
			{Name: "*", Type: "A", TTL: 120, Value: "192.0.2.30"},
			{Name: "leaf.ent", Type: "A", TTL: 120, Value: "192.0.2.31"},
			{Name: "host", Type: "A", TTL: 120, Value: "192.0.2.32"},
			{Name: "*.sub", Type: "A", TTL: 120, Value: "192.0.2.33"},
			{Name: "deep.sub", Type: "A", TTL: 120, Value: "192.0.2.34"},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	for name, want := range map[string]string{
		"anything.example.test.":        "192.0.2.30",
		"x.ent.example.test.":           "",
		"x.host.example.test.":          "",
		"y.x.host.example.test.":        "",
		"x.sub.example.test.":           "192.0.2.33",
		"x.deep.sub.example.test.":      "",
		"two.labels.down.example.test.": "192.0.2.30",
	} {
		request := new(dns.Msg)
		request.SetQuestion(name, dns.TypeA)
		response, found := runtime.authoritativeResponse(request)
		if !found {
			t.Fatalf("%s: not answered", name)
		}
		if want == "" {
			if response.Rcode != dns.RcodeNameError || len(response.Answer) != 0 {
				t.Errorf("%s = %s %v; want NXDOMAIN", name, dns.RcodeToString[response.Rcode], response.Answer)
			}
			continue
		}
		if len(response.Answer) != 1 || response.Answer[0].(*dns.A).A.String() != want {
			t.Errorf("%s = %v; want %s from the wildcard", name, response.Answer, want)
		}
	}
}

// RFC 6891 section 7: an EDNS query gets an OPT record back, with the DO bit
// it asked with (RFC 3225), and a plain query gets none. Authoritative answers
// used to leave it off, so validating resolvers marked the server EDNS-lame.
func TestAnswersEchoTheQuerysEDNS(t *testing.T) {
	t.Parallel()
	configuration := testRuntimeConfig()
	configuration.Zones = []AuthoritativeZone{{
		Name: "example.test",
		Records: []ZoneRecord{
			{Name: "@", Type: "SOA", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 2026080801 3600 600 1209600 300"},
			{Name: "@", Type: "NS", TTL: 300, Value: "ns1.example.test."},
			{Name: "www", Type: "A", TTL: 120, Value: "192.0.2.30"},
		},
	}}
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	handler := NewHandler(runtime)
	for _, name := range []string{"www.example.test.", "missing.example.test."} {
		plain := new(dns.Msg)
		plain.SetQuestion(name, dns.TypeA)
		answered := new(responseCapture)
		handler.ServeDNS(answered, plain)
		if answered.message == nil || answered.message.IsEdns0() != nil {
			t.Fatalf("%s without EDNS = %v, want no OPT", name, answered.message)
		}
		for _, do := range []bool{false, true} {
			request := new(dns.Msg)
			request.SetQuestion(name, dns.TypeA)
			request.SetEdns0(4096, do)
			answered := new(responseCapture)
			handler.ServeDNS(answered, request)
			option := answered.message.IsEdns0()
			if option == nil || option.Do() != do {
				t.Fatalf("%s with EDNS (DO=%v): OPT = %v", name, do, option)
			}
		}
	}
}

// RFC 2845 section 3.2 requires TSIG to stay the last record in Extra. Adding
// an echoed OPT after SetTsig moved TSIG out of the final slot, which made
// miekg/dns IsTsig return nil and send UPDATE responses unsigned.
func TestEchoEDNSKeepsTSIGLast(t *testing.T) {
	t.Parallel()
	request := new(dns.Msg)
	request.SetUpdate("example.test.")
	request.SetEdns0(1232, false)
	response := new(dns.Msg)
	response.SetReply(request)
	response.SetTsig("update.example.test.", dns.HmacSHA256, 300, time.Now().Unix())

	echoEDNS(request, response)
	if response.IsEdns0() == nil {
		t.Fatalf("Extra = %v; want echoed OPT", response.Extra)
	}
	if response.IsTsig() == nil {
		t.Fatalf("Extra = %v; TSIG must remain last so miekg/dns signs it", response.Extra)
	}
}
