package store

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/drudge/sable/internal/querylog"
)

func TestClientActivityTracksSightingsNewDomainsAndBaseline(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC().Truncate(time.Second)
	day := 24 * time.Hour
	events := []querylog.Event{
		// The laptop has been around for days and picks up one new name today.
		blockingEvent(now.Add(-6*day), "10.0.0.5", "mail.example.com.", querylog.SourceUpstream),
		blockingEvent(now.Add(-5*day), "10.0.0.5", "mail.example.com.", querylog.SourceUpstream),
		blockingEvent(now.Add(-3*time.Hour), "10.0.0.5", "mail.example.com.", querylog.SourceCache),
		blockingEvent(now.Add(-2*time.Hour), "10.0.0.5", "new.example.net.", querylog.SourceUpstream),
		blockingEvent(now.Add(-1*time.Hour), "10.0.0.5", "ads.example.", querylog.SourceBlocked),
		// The plug appears for the first time today.
		blockingEvent(now.Add(-30*time.Minute), "10.0.0.77", "iot.example.", querylog.SourceUpstream),
		// The camera was busy last week and has gone silent.
		blockingEvent(now.Add(-4*day), "10.0.0.9", "cam.example.", querylog.SourceUpstream),
		blockingEvent(now.Add(-3*day), "10.0.0.9", "cam.example.", querylog.SourceUpstream),
	}
	opened := openQueryLogStore(t, events)

	report, err := opened.ClientActivity(context.Background(), now.Add(-day), now)
	if err != nil {
		t.Fatal(err)
	}
	byClient := make(map[string]querylog.ClientActivity, len(report.Clients))
	for _, client := range report.Clients {
		byClient[client.Client] = client
	}
	laptop := byClient["10.0.0.5"]
	if laptop.Queries != 3 || laptop.Blocked != 1 || laptop.NewDomains != 2 || laptop.Recent != 3 || laptop.Baseline != 2 {
		t.Fatalf("laptop = %+v", laptop)
	}
	if !laptop.FirstSeen.Equal(now.Add(-6*day)) || !laptop.LastSeen.Equal(now.Add(-time.Hour)) {
		t.Fatalf("laptop seen %s to %s", laptop.FirstSeen, laptop.LastSeen)
	}
	if plug := byClient["10.0.0.77"]; !plug.FirstSeen.Equal(now.Add(-30*time.Minute)) || plug.NewDomains != 1 {
		t.Fatalf("plug = %+v", plug)
	}
	camera, found := byClient["10.0.0.9"]
	if !found || camera.Queries != 0 || camera.Recent != 0 || camera.Baseline != 2 {
		t.Fatalf("camera = %+v (found %t), want its quiet day reported against last week", camera, found)
	}
	if report.SeenSince.IsZero() {
		t.Fatal("report does not say when first-seen tracking began")
	}
}

func TestClientDomainsMatchTheQueryLog(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC().Truncate(time.Second)
	opened := openQueryLogStore(t, []querylog.Event{
		blockingEvent(now.Add(-50*time.Minute), "10.0.0.5", "mail.example.com.", querylog.SourceUpstream),
		blockingEvent(now.Add(-40*time.Minute), "10.0.0.5", "Mail.Example.com", querylog.SourceCache),
		blockingEvent(now.Add(-30*time.Minute), "fd00::5", "mail.example.com.", querylog.SourceCache),
		blockingEvent(now.Add(-20*time.Minute), "10.0.0.5", "ads.example.", querylog.SourceBlocked),
		blockingEvent(now.Add(-10*time.Minute), "10.0.0.55", "mail.example.com.", querylog.SourceUpstream),
	})
	domains, err := opened.ClientTopDomains(context.Background(), []string{"10.0.0.5", "FD00::5"}, now.Add(-time.Hour), now, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 2 || domains[0].Name != "mail.example.com" || domains[0].Queries != 3 || domains[1].Blocked != 1 {
		t.Fatalf("domains = %+v", domains)
	}
	page, err := opened.QueryEvents(context.Background(), querylog.Filter{
		ClientIP: "10.0.0.5", Name: "mail.example.com", Exact: true, Since: now.Add(-time.Hour), Until: now, PageSize: 50,
	})
	if err != nil {
		t.Fatal(err)
	}
	if page.TotalEntries != 2 {
		t.Fatalf("query log reports %d for one address, want 2", page.TotalEntries)
	}

	// fd00::5 met mail.example.com only after 10.0.0.5 had, so across the
	// device's two addresses there are two first-time names, not three.
	count, err := opened.ClientNewDomainCount(context.Background(), []string{"10.0.0.5", "fd00::5"}, now.Add(-time.Hour), now)
	if err != nil || count != 2 {
		t.Fatalf("device new domain count = %d, %v, want 2", count, err)
	}
	early, err := opened.ClientNewDomainCount(context.Background(), []string{"10.0.0.5", "fd00::5"}, now.Add(-35*time.Minute), now)
	if err != nil || early != 1 {
		t.Fatalf("new domains after the first sighting = %d, %v, want only ads.example", early, err)
	}

	fresh, err := opened.ClientNewDomains(context.Background(), []string{"10.0.0.5"}, now.Add(-time.Hour), now, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(fresh) != 2 || fresh[0].Name != "ads.example" || !fresh[0].FirstSeen.Equal(now.Add(-20*time.Minute)) {
		t.Fatalf("new domains = %+v, want newest first", fresh)
	}
}

func TestClientIdentitiesWidenTheirSpanAndPrune(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC().Truncate(time.Second)
	opened := openQueryLogStore(t, nil)
	ctx := context.Background()
	record := func(at time.Time, hostname string) {
		t.Helper()
		if err := opened.RecordClientIdentities(ctx, []querylog.ClientIdentity{
			{Address: "10.0.0.5", MAC: "AA:BB:CC:00:11:22", Source: "neighbor", SeenAt: at},
			{Address: "10.0.0.5", MAC: "aa:bb:cc:00:11:22", Source: "unifi", Hostname: hostname, SeenAt: at},
			{Address: "", MAC: "ignored", Source: "neighbor", SeenAt: at},
		}); err != nil {
			t.Fatal(err)
		}
	}
	record(now.Add(-2*time.Hour), "old-name")
	record(now.Add(-time.Hour), "george-laptop")
	record(now.Add(-3*time.Hour), "older-name")

	identities, err := opened.ClientIdentities(ctx, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(identities) != 2 {
		t.Fatalf("identities = %+v", identities)
	}
	for _, identity := range identities {
		if identity.Source == "unifi" && identity.Hostname != "george-laptop" {
			t.Fatalf("hostname = %q, want the newest sighting's name", identity.Hostname)
		}
		if identity.MAC != "aa:bb:cc:00:11:22" || !identity.FirstSeen.Equal(now.Add(-3*time.Hour)) || !identity.LastSeen.Equal(now.Add(-time.Hour)) {
			t.Fatalf("identity = %+v", identity)
		}
	}

	if err := opened.PruneQueryEvents(ctx, now.Add(-30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if identities, err := opened.ClientIdentities(ctx, time.Time{}); err != nil || len(identities) != 0 {
		t.Fatalf("identities after prune = %+v, %v", identities, err)
	}
}

func TestClientDomainHistoryListsEveryNameAcrossAddresses(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC().Truncate(time.Second)
	day := 24 * time.Hour
	opened := openQueryLogStore(t, []querylog.Event{
		blockingEvent(now.Add(-9*day), "10.0.0.5", "mail.example.com.", querylog.SourceUpstream),
		blockingEvent(now.Add(-2*day), "fd00::5", "mail.example.com.", querylog.SourceUpstream),
		blockingEvent(now.Add(-time.Hour), "fd00::5", "discord.com.", querylog.SourceUpstream),
		blockingEvent(now.Add(-time.Hour), "10.0.0.9", "other.example.", querylog.SourceUpstream),
	})
	history, err := opened.ClientDomainHistory(context.Background(), []string{"10.0.0.5", "FD00::5"}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 2 || history[0].Name != "discord.com" || history[1].Name != "mail.example.com" || !history[1].FirstSeen.Equal(now.Add(-9*day)) {
		t.Fatalf("history = %+v", history)
	}
}

func TestClientNamesMatchingFindsSuffixesPerClient(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC().Truncate(time.Second)
	opened := openQueryLogStore(t, []querylog.Event{
		blockingEvent(now.Add(-time.Hour), "10.0.0.46", "ws.ring.com.", querylog.SourceUpstream),
		blockingEvent(now.Add(-time.Hour), "10.0.0.46", "ring.com.", querylog.SourceUpstream),
		blockingEvent(now.Add(-time.Hour), "10.0.0.46", "notring.com.", querylog.SourceUpstream),
		blockingEvent(now.Add(-time.Hour), "10.0.0.5", "example.net.", querylog.SourceUpstream),
		blockingEvent(now.Add(-48*time.Hour), "10.0.0.9", "ring.com.", querylog.SourceUpstream),
	})
	matches, err := opened.ClientNamesMatching(context.Background(), now.Add(-24*time.Hour), []string{"ring.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 || len(matches["10.0.0.46"]) != 2 {
		t.Fatalf("matches = %+v", matches)
	}
}

func TestClientNamesMatchingFindsLabelsPerClient(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC().Truncate(time.Second)
	opened := openQueryLogStore(t, []querylog.Event{
		blockingEvent(now.Add(-time.Hour), "10.0.7.182", "mqtt.evrythng.com.", querylog.SourceUpstream),
		blockingEvent(now.Add(-time.Hour), "10.0.7.78", "mqtt2.tidbyt.com.", querylog.SourceUpstream),
		blockingEvent(now.Add(-time.Hour), "10.0.7.20", "us.mqtt.bambulab.com.", querylog.SourceUpstream),
		blockingEvent(now.Add(-time.Hour), "10.0.0.5", "example.net.", querylog.SourceUpstream),
	})
	matches, err := opened.ClientNamesMatching(context.Background(), now.Add(-24*time.Hour), nil, []string{"mqtt"})
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 3 || len(matches["10.0.0.5"]) != 0 {
		t.Fatalf("matches = %+v", matches)
	}
}

func TestClientHourlyActivityCountsEachHour(t *testing.T) {
	t.Parallel()

	hour := time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour)
	opened := openQueryLogStore(t, []querylog.Event{
		blockingEvent(hour.Add(5*time.Minute), "10.0.0.5", "a.example.", querylog.SourceUpstream),
		blockingEvent(hour.Add(50*time.Minute), "10.0.0.5", "b.example.", querylog.SourceUpstream),
		blockingEvent(hour.Add(70*time.Minute), "10.0.0.5", "c.example.", querylog.SourceUpstream),
		blockingEvent(hour.Add(10*time.Minute), "10.0.0.9", "d.example.", querylog.SourceUpstream),
	})
	activity, err := opened.ClientHourlyActivity(context.Background(), hour, hour.Add(3*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if activity["10.0.0.5"][hour] != 2 || activity["10.0.0.5"][hour.Add(time.Hour)] != 1 || activity["10.0.0.9"][hour] != 1 {
		t.Fatalf("activity = %+v", activity)
	}
}

// A busy device's whole history is longer than a day of everyone's traffic and
// a quiet device's is shorter, so each is read the shorter way, and either way
// the counts are the query log's.
func TestClientTopDomainsReadsTheShorterWay(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	events := make([]querylog.Event, 0, 260)
	for index := range 200 {
		events = append(events, blockingEvent(now.Add(-time.Duration(index)*time.Hour), "10.0.0.1", "busy.example.", querylog.SourceUpstream))
	}
	for index := range 20 {
		events = append(events, blockingEvent(now.Add(-time.Duration(index)*time.Minute), "10.0.0.3", "other.example.", querylog.SourceUpstream))
	}
	events = append(events,
		blockingEvent(now.Add(-2*time.Hour), "10.0.0.2", "quiet.example.", querylog.SourceUpstream),
		blockingEvent(now.Add(-90*time.Minute), "10.0.0.2", "quiet.example.", querylog.SourceUpstream),
		blockingEvent(now.Add(-3*time.Hour), "10.0.0.2", "ads.example.", querylog.SourceBlocked),
	)
	opened := openQueryLogStore(t, events)
	since := now.Add(-24 * time.Hour)

	for _, test := range []struct {
		client, index, name string
		queries             uint64
	}{
		{"10.0.0.1", opened.queryLogTimeIndex(), "busy.example", 25},
		{"10.0.0.2", " INDEXED BY sable_query_log_client_key_idx", "quiet.example", 2},
	} {
		index, err := opened.clientWindowIndex(ctx, []string{test.client}, since, now)
		if err != nil || index != test.index {
			t.Fatalf("%s index = %q, %v; want %q", test.client, index, err, test.index)
		}
		domains, err := opened.ClientTopDomains(ctx, []string{test.client}, since, now, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(domains) == 0 || domains[0].Name != test.name || domains[0].Queries != test.queries {
			t.Fatalf("%s domains = %+v", test.client, domains)
		}
	}
}

// A sighting keeps the device type its source suggested, and a later
// suggestion replaces an earlier one, like the hostname.
func TestClientIdentitiesKeepTheirSuggestedKind(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC().Truncate(time.Second)
	opened := openQueryLogStore(t, nil)
	ctx := context.Background()
	for _, identity := range []querylog.ClientIdentity{
		{Address: "10.0.7.183", MAC: "ba:3e:52:fe:54:79", Source: "unifi", Hostname: "Cait's iPhone", Kind: "tablet", KindConfidence: 40, SeenAt: now.Add(-2 * time.Hour)},
		{Address: "10.0.7.183", MAC: "ba:3e:52:fe:54:79", Source: "unifi", Hostname: "Cait's iPhone", Kind: "phone", KindConfidence: 90, KindSet: true, SeenAt: now.Add(-time.Hour)},
	} {
		if err := opened.RecordClientIdentities(ctx, []querylog.ClientIdentity{identity}); err != nil {
			t.Fatal(err)
		}
	}
	identities, err := opened.ClientIdentities(ctx, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(identities) != 1 || identities[0].Kind != "phone" || identities[0].KindConfidence != 90 || !identities[0].KindSet {
		t.Fatalf("identities = %+v", identities)
	}
}

// Each client address's last lookup is read from its sighting, and one that
// last asked before the cutoff is left out.
func TestClientLastLookups(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	opened := openQueryLogStore(t, []querylog.Event{
		blockingEvent(now.Add(-50*time.Minute), "10.0.0.5", "mail.example.com.", querylog.SourceUpstream),
		blockingEvent(now.Add(-10*time.Minute), "10.0.0.5", "ads.example.", querylog.SourceBlocked),
		blockingEvent(now.Add(-30*time.Minute), "FD00::5", "mail.example.com.", querylog.SourceCache),
		blockingEvent(now.Add(-3*time.Hour), "10.0.0.9", "mail.example.com.", querylog.SourceCache),
	})
	last, err := opened.ClientLastLookups(context.Background(), now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(last) != 2 || !last["10.0.0.5"].Equal(now.Add(-10*time.Minute)) || !last["fd00::5"].Equal(now.Add(-30*time.Minute)) {
		t.Fatalf("last lookups = %v, want both recent addresses at their latest query", last)
	}
}

// Names that never leave the network, like the mDNS service names every
// Apple device asks for, aren't new places. Insights counted them, so a
// laptop that met one AirPlay speaker showed up as talking to new places.
func TestClientNewDomainsLeaveOutLocalOnlyNames(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	day := 24 * time.Hour
	events := []querylog.Event{
		blockingEvent(now.Add(-3*day), "10.0.0.5", "mail.example.com.", querylog.SourceUpstream),
		blockingEvent(now.Add(-2*time.Hour), "10.0.0.5", "_airplay._tcp.local.", querylog.SourceLocal),
		blockingEvent(now.Add(-2*time.Hour), "10.0.0.5", "LOCAL.", querylog.SourceLocal),
		blockingEvent(now.Add(-2*time.Hour), "10.0.0.5", "wpad.invalid.", querylog.SourceLocal),
		blockingEvent(now.Add(-2*time.Hour), "10.0.0.5", "printer.home.arpa.", querylog.SourceLocal),
		blockingEvent(now.Add(-2*time.Hour), "10.0.0.5", "router.internal.", querylog.SourceLocal),
		// Only the special-use names themselves: a domain that merely ends in
		// the same letters is a real place.
		blockingEvent(now.Add(-time.Hour), "10.0.0.5", "glocal.", querylog.SourceUpstream),
		blockingEvent(now.Add(-time.Hour), "10.0.0.5", "news.local.example.com.", querylog.SourceUpstream),
	}
	opened := openQueryLogStore(t, events)
	ctx := context.Background()
	count, err := opened.ClientNewDomainCount(ctx, []string{"10.0.0.5"}, now.Add(-day), now)
	if err != nil {
		t.Fatal(err)
	}
	domains, err := opened.ClientNewDomains(ctx, []string{"10.0.0.5"}, now.Add(-day), now, 10)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(domains))
	for _, domain := range domains {
		names = append(names, domain.Name)
	}
	slices.Sort(names)
	if count != 2 || !slices.Equal(names, []string{"glocal", "news.local.example.com"}) {
		t.Fatalf("new domains = %d %v, want only glocal and news.local.example.com", count, names)
	}
}
