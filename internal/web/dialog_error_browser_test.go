//go:build browser

package web

import (
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
)

// A refused save in a dialog shows its error inline at the top of the form. On a
// phone the operator is down by Save, so the error has to scroll into view.
func TestBrowserDialogErrorScrollsIntoView(t *testing.T) {
	app, _, _ := newDHCPConsoleServer(t)
	server := httptest.NewServer(app.httpServer.Handler)
	defer server.Close()

	command := exec.Command("node", "../../scripts/browser/dialog-errors.cjs", server.URL)
	command.Env = os.Environ()
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("browser dialog errors: %v\n%s", err, output)
	} else {
		t.Log(string(output))
	}
}
