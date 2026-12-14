package dhcp

import "encoding/binary"

// Client system architecture types (RFC 4578 §2.1, IANA).
const (
	archEFIx86   uint16 = 6
	archEFIBC    uint16 = 7
	archEFIx8664 uint16 = 9
	archEFIARM64 uint16 = 11
)

// bootFileFor chooses the PXE boot file for a request: an iPXE user class
// (option 77) wins first, then the client's architecture (option 93), and
// finally the scope's default boot file.
func (compiled *scope) bootFileFor(request Packet) string {
	if compiled.ipxeBootFile != "" {
		if data, found := request.Option(optionUserClass); found && hasUserClass(data, "iPXE") {
			return compiled.ipxeBootFile
		}
	}
	if compiled.uefiBootFile != "" || compiled.uefiARM64BootFile != "" {
		if data, found := request.Option(optionClientArch); found {
			if file := compiled.bootFileForArch(data); file != "" {
				return file
			}
		}
	}
	return compiled.bootFile
}

func (compiled *scope) bootFileForArch(data []byte) string {
	if len(data) < 2 || len(data)%2 != 0 {
		return ""
	}
	for offset := 0; offset < len(data); offset += 2 {
		switch binary.BigEndian.Uint16(data[offset : offset+2]) {
		case archEFIx86, archEFIBC, archEFIx8664:
			if compiled.uefiBootFile != "" {
				return compiled.uefiBootFile
			}
		case archEFIARM64:
			if compiled.uefiARM64BootFile != "" {
				return compiled.uefiARM64BootFile
			}
		}
	}
	return ""
}

// hasUserClass reports whether option 77 carries want, either as a plain string
// (which iPXE sends) or as an RFC 3004 length-prefixed user-class entry.
func hasUserClass(data []byte, want string) bool {
	if len(data) == 0 {
		return false
	}
	if string(data) == want {
		return true
	}
	for offset := 0; offset < len(data); {
		length := int(data[offset])
		if length == 0 || offset+1+length > len(data) {
			return false
		}
		if string(data[offset+1:offset+1+length]) == want {
			return true
		}
		offset += 1 + length
	}
	return false
}
