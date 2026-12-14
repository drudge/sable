package dhcp

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/drudge/sable/internal/config"
)

func clientArchOption(arches ...uint16) Option {
	data := make([]byte, 0, 2*len(arches))
	for _, arch := range arches {
		data = binary.BigEndian.AppendUint16(data, arch)
	}
	return Option{Code: optionClientArch, Data: data}
}

func fullBootConfig(scope *config.DHCPScope) {
	scope.Boot = &config.DHCPBoot{
		NextServer:    "10.0.7.5",
		ServerName:    "tftp",
		File:          "undionly.kpxe",
		UEFIFile:      "ipxe.efi",
		UEFIARM64File: "ipxe-arm64.efi",
		IPXEFile:      "http://10.0.7.5/boot.ipxe",
	}
}

// A scope with PXE overrides picks the boot file for the client's user class
// (option 77) first, then client architecture (option 93), then the default
// file, writing the choice to both the BOOTP file header and option 67.
func TestBootFileSelectionByArchAndIPXE(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		options []Option
		want    string
	}{
		{name: "no arch or user class", want: "undionly.kpxe"},
		{name: "arch 0 legacy BIOS", options: []Option{clientArchOption(0)}, want: "undionly.kpxe"},
		{name: "arch 6 UEFI IA32", options: []Option{clientArchOption(6)}, want: "ipxe.efi"},
		{name: "arch 7 UEFI BC", options: []Option{clientArchOption(7)}, want: "ipxe.efi"},
		{name: "arch 9 UEFI x64", options: []Option{clientArchOption(9)}, want: "ipxe.efi"},
		{name: "arch 11 UEFI arm64", options: []Option{clientArchOption(11)}, want: "ipxe-arm64.efi"},
		{name: "unknown arch falls back", options: []Option{clientArchOption(16)}, want: "undionly.kpxe"},
		{name: "malformed odd arch falls back", options: []Option{{Code: optionClientArch, Data: []byte{7}}}, want: "undionly.kpxe"},
		{name: "multi-arch picks matching UEFI", options: []Option{clientArchOption(0, 7)}, want: "ipxe.efi"},
		{name: "iPXE raw without arch", options: []Option{{Code: optionUserClass, Data: []byte("iPXE")}}, want: "http://10.0.7.5/boot.ipxe"},
		{name: "iPXE raw wins over UEFI x64", options: []Option{{Code: optionUserClass, Data: []byte("iPXE")}, clientArchOption(7)}, want: "http://10.0.7.5/boot.ipxe"},
		{name: "iPXE raw wins over UEFI arm64", options: []Option{{Code: optionUserClass, Data: []byte("iPXE")}, clientArchOption(11)}, want: "http://10.0.7.5/boot.ipxe"},
		{name: "iPXE RFC 3004 single entry", options: []Option{{Code: optionUserClass, Data: []byte{4, 'i', 'P', 'X', 'E'}}}, want: "http://10.0.7.5/boot.ipxe"},
		{name: "iPXE RFC 3004 second entry", options: []Option{{Code: optionUserClass, Data: []byte{3, 'p', 'x', 'e', 4, 'i', 'P', 'X', 'E'}}, clientArchOption(7)}, want: "http://10.0.7.5/boot.ipxe"},
		{name: "other user class falls through to arch", options: []Option{{Code: optionUserClass, Data: []byte("gPXE")}, clientArchOption(7)}, want: "ipxe.efi"},
		{name: "malformed zero-len RFC 3004 falls through", options: []Option{{Code: optionUserClass, Data: []byte{0, 4, 'i', 'P', 'X', 'E'}}, clientArchOption(11)}, want: "ipxe-arm64.efi"},
		{name: "truncated RFC 3004 falls through", options: []Option{{Code: optionUserClass, Data: []byte{5, 'i', 'P', 'X', 'E'}}}, want: "undionly.kpxe"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			engine := newTestEngine(t, fullBootConfig)
			prl := Option{Code: optionParameters, Data: []byte{optionSubnetMask, optionRouter, optionTFTPServer, optionBootFile}}
			discoverOpts := append([]Option{prl}, testCase.options...)
			offer := engine.Handle(testNow, clientPacket(Discover, testMAC, discoverOpts...), testLink)
			if offer.Reply == nil || offer.Reply.MessageType() != Offer {
				t.Fatalf("DISCOVER reply = %+v, want OFFER", offer)
			}
			checkBootReply(t, "OFFER", offer.Reply, testCase.want)

			reqOpts := append([]Option{prl, ourServerID(), addrOption(optionRequestedIP, offer.Reply.YIAddr.String())}, testCase.options...)
			ack := engine.Handle(testNow, clientPacket(Request, testMAC, reqOpts...), testLink)
			if ack.Reply == nil || ack.Reply.MessageType() != Ack {
				t.Fatalf("REQUEST reply = %+v, want ACK", ack)
			}
			checkBootReply(t, "ACK", ack.Reply, testCase.want)
		})
	}
}

func checkBootReply(t *testing.T, phase string, reply *Packet, wantFile string) {
	t.Helper()
	if reply.SIAddr != netip.MustParseAddr("10.0.7.5") || reply.SName != "tftp" {
		t.Errorf("%s boot server = (%s, %q), want (10.0.7.5, tftp)", phase, reply.SIAddr, reply.SName)
	}
	if reply.File != wantFile {
		t.Errorf("%s header file = %q, want %q", phase, reply.File, wantFile)
	}
	data, found := reply.Option(optionBootFile)
	if wantFile == "" {
		if found {
			t.Errorf("%s option 67 = %q, want omitted", phase, string(data))
		}
	} else if !found || string(data) != wantFile {
		t.Errorf("%s option 67 = (%q, %v), want (%q, true)", phase, string(data), found, wantFile)
	}
	parsed, err := ParseReply(reply.Marshal())
	if err != nil {
		t.Fatalf("%s ParseReply: %v", phase, err)
	}
	if parsed.File != wantFile {
		t.Errorf("%s marshaled file = %q, want %q", phase, parsed.File, wantFile)
	}
	wireOpt, wireFound := parsed.Option(optionBootFile)
	if wantFile != "" && (!wireFound || string(wireOpt) != wantFile) {
		t.Errorf("%s marshaled option 67 = (%q, %v), want (%q, true)", phase, string(wireOpt), wireFound, wantFile)
	}
}

// Unset overrides fall through to the next matching rule, and a scope with only
// UEFI overrides leaves legacy BIOS replies without a boot file or option 67.
func TestBootFileFallbackAndPRL(t *testing.T) {
	t.Parallel()
	t.Run("unset ipxe falls through to uefi", func(t *testing.T) {
		t.Parallel()
		engine := newTestEngine(t, func(scope *config.DHCPScope) {
			scope.Boot = &config.DHCPBoot{NextServer: "10.0.7.5", ServerName: "tftp", File: "undionly.kpxe", UEFIFile: "ipxe.efi"}
		})
		offer := engine.Handle(testNow, clientPacket(Discover, testMAC,
			Option{Code: optionUserClass, Data: []byte("iPXE")}, clientArchOption(7)), testLink)
		checkBootReply(t, "OFFER", offer.Reply, "ipxe.efi")
	})

	t.Run("uefi-only omits boot file for legacy BIOS", func(t *testing.T) {
		t.Parallel()
		engine := newTestEngine(t, func(scope *config.DHCPScope) {
			scope.Boot = &config.DHCPBoot{NextServer: "10.0.7.5", ServerName: "tftp", UEFIFile: "ipxe.efi"}
		})
		bios := engine.Handle(testNow, clientPacket(Discover, testMAC, clientArchOption(0)), testLink)
		checkBootReply(t, "BIOS", bios.Reply, "")
		uefi := engine.Handle(testNow, clientPacket(Discover, testMAC, clientArchOption(7)), testLink)
		checkBootReply(t, "UEFI", uefi.Reply, "ipxe.efi")
	})

	t.Run("PRL without option 67 keeps header file only", func(t *testing.T) {
		t.Parallel()
		engine := newTestEngine(t, fullBootConfig)
		prl := Option{Code: optionParameters, Data: []byte{optionSubnetMask, optionRouter}}
		offer := engine.Handle(testNow, clientPacket(Discover, testMAC, prl, clientArchOption(11)), testLink)
		if offer.Reply == nil {
			t.Fatal("missing OFFER")
		}
		if offer.Reply.File != "ipxe-arm64.efi" {
			t.Errorf("header file = %q, want ipxe-arm64.efi", offer.Reply.File)
		}
		if data, found := offer.Reply.Option(optionBootFile); found {
			t.Errorf("option 67 = %q when not requested in PRL, want omitted", string(data))
		}
	})
}
