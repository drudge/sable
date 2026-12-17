package web

import (
	"net/http"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// Each boot field sits in a labelled group whose name says it's a boot
// setting, so a screen reader announces "Boot Files, UEFI x64" rather than a
// bare "UEFI x64" (WAI-ARIA 1.2 group role, WCAG 2.2 SC 1.3.1).
func TestDHCPConsoleScopeDialogNamesBootFieldGroups(t *testing.T) {
	t.Parallel()
	server, _, _ := newDHCPConsoleServer(t)
	body := dhcpConsoleRequest(t, server, http.MethodGet, "/dhcp?tab=scopes", nil).Body.String()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]*html.Node{}
	var inputs []*html.Node
	walkHTML(doc, func(n *html.Node) {
		if id := htmlAttr(n, "id"); id != "" {
			ids[id] = n
		}
		if n.Data == "input" && strings.HasPrefix(htmlAttr(n, "name"), "boot_") {
			inputs = append(inputs, n)
		}
	})
	if len(inputs) < 12 {
		t.Fatalf("found %d boot fields, want the six in each of the Add and Edit dialogs", len(inputs))
	}
	for _, input := range inputs {
		if name := bootGroupName(input, ids); !strings.Contains(name, "Boot") {
			t.Errorf("%s (%s) has no boot context in its group name %q", htmlAttr(input, "name"), htmlAttr(input, "id"), name)
		}
	}
}

// bootGroupName is the text of the element naming the nearest group around n.
func bootGroupName(n *html.Node, ids map[string]*html.Node) string {
	for p := n.Parent; p != nil; p = p.Parent {
		if htmlAttr(p, "role") != "group" {
			continue
		}
		label := ids[htmlAttr(p, "aria-labelledby")]
		if label == nil {
			return ""
		}
		var text strings.Builder
		walkHTML(label, func(c *html.Node) {
			if c.Type == html.TextNode {
				text.WriteString(c.Data)
			}
		})
		return text.String()
	}
	return ""
}

func walkHTML(n *html.Node, visit func(*html.Node)) {
	visit(n)
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		walkHTML(c, visit)
	}
}

func htmlAttr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}
