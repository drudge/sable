package assets

import (
	"bytes"
	"compress/gzip"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
)

func TestAppleTouchIconHasOpaqueBlackSafeArea(t *testing.T) {
	t.Parallel()

	icon, err := png.Decode(strings.NewReader(manifest["sable-icon-180.png"].content))
	if err != nil {
		t.Fatal(err)
	}
	if bounds := icon.Bounds(); bounds.Dx() != 180 || bounds.Dy() != 180 {
		t.Fatalf("touch icon size = %dx%d, want 180x180", bounds.Dx(), bounds.Dy())
	}
	for y := 0; y < 180; y++ {
		for x := 0; x < 180; x++ {
			if x >= 20 && x < 160 && y >= 20 && y < 160 {
				continue
			}
			pixel := color.RGBAModel.Convert(icon.At(x, y)).(color.RGBA)
			if pixel != (color.RGBA{A: 255}) {
				t.Fatalf("touch icon safe area pixel (%d,%d) = %#v, want opaque black", x, y, pixel)
			}
		}
	}
}

func TestFingerprintURLServesImmutableCompressedAsset(t *testing.T) {
	t.Parallel()

	path := URL("app.js")
	if !strings.HasPrefix(path, "/assets/") || !strings.HasSuffix(path, "/app.js") || path == "/assets/app.js" {
		t.Fatalf("URL(app.js) = %q, want a fingerprinted path", path)
	}
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Accept-Encoding", "br, gzip")
	response := httptest.NewRecorder()
	Handler().ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("asset status = %d", response.Code)
	}
	if got := response.Header().Get("Cache-Control"); got != immutableCachePolicy {
		t.Fatalf("Cache-Control = %q", got)
	}
	if got := response.Header().Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", got)
	}
	if got := response.Header().Get("Vary"); got != "Accept-Encoding" {
		t.Fatalf("Vary = %q", got)
	}
	if response.Header().Get("ETag") == "" {
		t.Fatal("ETag is empty")
	}
	reader, err := gzip.NewReader(bytes.NewReader(response.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	decompressed, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if string(decompressed) != manifest["app.js"].content {
		t.Fatal("compressed response does not expand to app.js")
	}
}

func TestAssetETagReturnsNotModified(t *testing.T) {
	t.Parallel()

	path := URL("app.css")
	firstRequest := httptest.NewRequest(http.MethodGet, path, nil)
	firstRequest.Header.Set("Accept-Encoding", "gzip")
	first := httptest.NewRecorder()
	Handler().ServeHTTP(first, firstRequest)

	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Accept-Encoding", "gzip")
	request.Header.Set("If-None-Match", first.Header().Get("ETag"))
	response := httptest.NewRecorder()
	Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNotModified || response.Body.Len() != 0 {
		t.Fatalf("conditional asset response = %d, %d bytes", response.Code, response.Body.Len())
	}
	if response.Header().Get("Cache-Control") != immutableCachePolicy {
		t.Fatal("304 response lost immutable caching")
	}
}

func TestLegacyAssetPathRevalidatesAndWrongFingerprintFails(t *testing.T) {
	t.Parallel()

	legacy := httptest.NewRecorder()
	Handler().ServeHTTP(legacy, httptest.NewRequest(http.MethodGet, "/assets/sable-mark.svg", nil))
	if legacy.Code != http.StatusOK || legacy.Header().Get("Cache-Control") != legacyCachePolicy {
		t.Fatalf("legacy response = %d, Cache-Control %q", legacy.Code, legacy.Header().Get("Cache-Control"))
	}

	missing := httptest.NewRecorder()
	Handler().ServeHTTP(missing, httptest.NewRequest(http.MethodGet, "/assets/not-the-hash/sable-mark.svg", nil))
	if missing.Code != http.StatusNotFound {
		t.Fatalf("wrong fingerprint status = %d, want 404", missing.Code)
	}
}

func TestGzipQualityZeroKeepsIdentityRepresentation(t *testing.T) {
	t.Parallel()

	request := httptest.NewRequest(http.MethodGet, URL("app.css"), nil)
	request.Header.Set("Accept-Encoding", "gzip;q=0.0, br")
	response := httptest.NewRecorder()
	Handler().ServeHTTP(response, request)
	if response.Header().Get("Content-Encoding") != "" {
		t.Fatalf("Content-Encoding = %q, want identity", response.Header().Get("Content-Encoding"))
	}
	if response.Body.String() != manifest["app.css"].content {
		t.Fatal("identity response does not match app.css")
	}
}

func TestStylesheetLoadsFingerprintedFonts(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	for _, name := range []string{"inter-latin.woff2", "inter-extra.woff2"} {
		path := URL(name)
		if !strings.Contains(stylesheet, `url("`+path+`")`) || strings.Contains(stylesheet, `url("`+name+`")`) {
			t.Errorf("stylesheet does not load %s from its fingerprinted path %s", name, path)
		}
		response := httptest.NewRecorder()
		Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("%s status = %d", name, response.Code)
		}
		if got := response.Header().Get("Content-Type"); got != "font/woff2" {
			t.Errorf("%s Content-Type = %q, want font/woff2", name, got)
		}
		if got := response.Header().Get("Cache-Control"); got != immutableCachePolicy {
			t.Errorf("%s Cache-Control = %q", name, got)
		}
		if !bytes.HasPrefix(response.Body.Bytes(), []byte("wOF2")) {
			t.Errorf("%s is not a WOFF2 font", name)
		}
	}
}

func TestVendoredHTMXVersion(t *testing.T) {
	t.Parallel()

	if content := manifest["htmx.min.js"].content; !strings.Contains(content, `version="4.0.0"`) {
		t.Fatal("vendored htmx asset is not version 4.0.0")
	}
}

func TestAccessibilityInteractionAssets(t *testing.T) {
	t.Parallel()

	script := manifest["app.js"].content
	for _, expected := range []string{
		"const tabFromKey", "setupDialogAccessibility", "setupScrollableRegion",
		"Live log updates paused", "data-chart-keyboard-status", "sidebar-mobile-open",
		`!control.closest("[hidden]")`, `mobileOpen ? "Close navigation" : "Open navigation"`,
		"setupCommandPalette", "sable-command", "sable-search", "commandRank", "commandAcronym", "beginSearch", "selectSearchMode", "commandSearchModesConfig", "commandSearchModeExtraParam", "commandSearchModeValueTarget", "searchModeFooterItems", `["ArrowLeft", "ArrowRight"].includes(event.key)`, "requestSubmit", "runSearch", "runPostCommand", "visibleDialogTrigger", `target.closest("dialog")`, "htmx.ajax", "command-feedback", "commandPending", "finally:request", "commandValues", `event.key.toLowerCase() !== "k"`, "data-record-dialog-row", "recordInteractive",
	} {
		if !strings.Contains(script, expected) {
			t.Errorf("application script does not contain accessibility behavior %q", expected)
		}
	}

	stylesheet := manifest["app.css"].content
	for _, expected := range []string{".skip-links", ".command-palette", ":focus-visible", "prefers-reduced-motion", "forced-colors"} {
		if !strings.Contains(stylesheet, expected) {
			t.Errorf("application stylesheet does not contain accessibility rule %q", expected)
		}
	}
}

func TestSharedFileDropzoneAssets(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	for _, expected := range []string{
		"border: 1px solid var(--dropzone-border)",
		".file-dropzone.is-dragging",
		".file-dropzone-selection",
		"[data-file-dropzone-status]:empty",
	} {
		if !strings.Contains(stylesheet, expected) {
			t.Errorf("shared file dropzone styles are missing %q", expected)
		}
	}

	script := manifest["app.js"].content
	for _, expected := range []string{
		`event.target.closest("[data-file-dropzone]")`,
		`dropzone.querySelector("[data-file-dropzone-input]")`,
		"const setFileDropzoneState = async (input, hasFile, animate = true) =>",
		`window.matchMedia("(prefers-reduced-motion: reduce)").matches`,
		"root.animate([{height: `${startHeight}px`}, {height: `${endHeight}px`}],",
		"const updateBackupFileSelection = (input, animate = true) =>",
		`event.target.closest("[data-backup-file-remove]")`,
	} {
		if !strings.Contains(script, expected) {
			t.Errorf("shared file dropzone behavior is missing %q", expected)
		}
	}
}

func TestSidebarTracksTheVisibleMobileViewport(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	if !strings.Contains(stylesheet, "height: 100vh;\n  height: 100dvh;") {
		t.Fatal("sidebar does not provide a legacy viewport fallback followed by a dynamic viewport height")
	}
	if !strings.Contains(stylesheet, ".mobile-header [data-sidebar-toggle] .nav-icon { width: 1.25rem; height: 1.25rem; }") {
		t.Fatal("mobile menu icon does not use its larger header size")
	}
}

func TestSidebarNavigationScrollsWithACueAtEverySize(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	if strings.Contains(stylesheet, ".sidebar .nav { overflow-y: hidden; }") {
		t.Error("desktop sidebar navigation cannot scroll, so a short window cuts off its last items")
	}
	sharedStyles, _, _ := strings.Cut(stylesheet, "@media (max-width: 767px)")
	for _, expected := range []string{
		// The sidebar shares its fades with every box marked data-scroll-fade.
		"\n[data-scroll-fade-bottom=\"true\"] {",
		"\n[data-scroll-fade-top=\"true\"] {",
		`.sidebar-nav-hint[data-visible="true"] { opacity: 1; }`,
	} {
		if !strings.Contains(sharedStyles, expected) {
			t.Errorf("sidebar navigation cue %q applies only on phones", expected)
		}
	}
}

func TestSidebarNavigationItemsHaveSeparation(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	if !strings.Contains(stylesheet, ".nav-item + .nav-item { margin-top: var(--space-1); }") {
		t.Fatal("adjacent sidebar navigation items do not have visual separation")
	}
}

func TestSidebarListFitsALaptopHeightWindow(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	for _, expected := range []string{
		".sidebar-header { padding: var(--space-2) 0.375rem var(--space-1); }",
		".nav-group { padding: var(--space-1) 0; }",
		".nav-label { height: 2rem; padding: var(--space-3) var(--space-2) var(--space-1);",
	} {
		if !strings.Contains(stylesheet, expected) {
			t.Errorf("sidebar sections are spaced out again, which scrolls About out of a laptop-height window: missing %q", expected)
		}
	}
	if !strings.Contains(stylesheet, ".sidebar-collapsed .nav-group { padding: var(--space-2) 0; }") {
		t.Error("the collapsed sidebar rail runs its groups together once their labels are hidden")
	}
}

func TestPhoneMenuScrimBlursLikeDialogBackdrops(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	for _, expected := range []string{
		"dialog[open]::backdrop {\n  -webkit-backdrop-filter: blur(4px);\n  backdrop-filter: blur(4px);\n}",
		".sidebar-scrim { position: fixed; inset: 0; z-index: 20; background: rgb(0 0 0 / 0.55); -webkit-backdrop-filter: blur(4px); backdrop-filter: blur(4px); }",
		".sidebar-mobile-open .sidebar-scrim { display: block; animation: backdrop-in 150ms ease-out; }",
	} {
		if !strings.Contains(stylesheet, expected) {
			t.Errorf("the phone menu's scrim no longer blurs and fades in like a dialog backdrop: missing %q", expected)
		}
	}
}

func TestFrontmostNotificationKeepsItsFullCardHeight(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	if !strings.Contains(stylesheet, ".notification-stack > .toast-region:last-child {\n    height: var(--notification-expanded-card-height, var(--notification-collapsed-card-height));\n  }") {
		t.Error("frontmost notification should keep its natural height")
	}

	script := manifest["app.js"].content
	if !strings.Contains(script, "const frontCardHeight = expandedHeights.at(-1) || collapsedCardHeight;") {
		t.Error("notification stack should size itself around the frontmost card")
	}
	if !strings.Contains(script, "const frontCardLift = Math.max(0, frontCardHeight - collapsedCardHeight);") || !strings.Contains(script, "const collapsedOffset = depth === 0 ? 0 : -(frontCardLift + visibleDepth * 10);") {
		t.Error("collapsed notifications should clear the frontmost card when it is taller")
	}
}

func TestNotificationMessagesKeepTheirLineBreaks(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	if !strings.Contains(stylesheet, ".notification-copy > p { margin: .4rem 0 0; color: var(--muted-foreground); font-size: .75rem; line-height: 1.5; white-space: pre-line; overflow-wrap: anywhere; }") {
		t.Error("a notification that lists several problems runs them together on one line")
	}
}

func TestSidebarHoverAndActiveBorders(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	for _, expected := range []string{
		"border: 1px solid transparent",
		".nav-item:hover { border-color: var(--border); }",
		".nav-item.active { border-color: var(--sidebar-border); }",
	} {
		if !strings.Contains(stylesheet, expected) {
			t.Errorf("sidebar navigation does not contain border treatment %q", expected)
		}
	}
}

func TestOutlineButtonsShareIconButtonHoverTreatment(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	if !strings.Contains(stylesheet, ".button.outline:hover { background: var(--accent); color: var(--accent-foreground); opacity: 1; }") {
		t.Fatal("outline buttons do not use the accent hover treatment")
	}
}

func TestOperationalMetricCardsUseCompactResponsiveLayout(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	for _, expected := range []string{
		".operational-metric { display: flex; min-width: 0; min-height: 4.5rem; align-items: center;",
		".operational-metric-row { display: flex; width: 100%;",
		".operational-metric-value > b { display: block; overflow: hidden; font-size: 1.3rem;",
		".blocking-status-stats .operational-metric-value { width: 100%; justify-content: flex-end; }",
	} {
		if !strings.Contains(stylesheet, expected) {
			t.Errorf("operational metrics do not contain compact responsive treatment %q", expected)
		}
	}
}

func TestNativeSelectOptionsRemainReadableOnLightPopups(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	if !strings.Contains(stylesheet, "select option, select optgroup { background-color: #fff; color: #171717; }") {
		t.Fatal("native select options do not override inherited dark-theme text")
	}
}

func TestStyledSelectOwnsItsThemeAndKeyboardBehavior(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	for _, expected := range []string{".styled-select-trigger", ".styled-select-popover", `.styled-select[data-side="top"]`, ".styled-select-option.placeholder", "background: var(--popover)", "position: fixed", "inset: auto", "margin: 0"} {
		if !strings.Contains(stylesheet, expected) {
			t.Errorf("application stylesheet does not contain styled select rule %q", expected)
		}
	}

	script := manifest["app.js"].content
	for _, expected := range []string{"setupStyledSelect", "positionFloatingPopover", `popover.setAttribute("popover", "manual")`, "popover.showPopover()", `document.addEventListener("scroll", repositionPopover, true)`, `option.hasAttribute("data-placeholder")`, "MutationObserver", `role", "combobox`, `role", "listbox`, `event.key === "ArrowDown"`, `event.key === "Escape"`} {
		if !strings.Contains(script, expected) {
			t.Errorf("application script does not contain styled select behavior %q", expected)
		}
	}
}

func TestCustomControlTriggersMatchTextFields(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	for _, selector := range []string{"\n.styled-select-trigger {", "\n.range-trigger {", "\n.resolver-trigger {"} {
		_, afterSelector, found := strings.Cut(stylesheet, selector)
		if !found {
			t.Fatalf("application stylesheet does not define %s", strings.TrimSpace(selector))
		}
		rule, _, found := strings.Cut(afterSelector, "}")
		if !found {
			t.Fatalf("application stylesheet has an incomplete %s rule", strings.TrimSpace(selector))
		}
		for _, expected := range []string{"height: 2.25rem", "border-radius: calc(var(--radius) - 2px)", "background: transparent", "padding: 0 var(--space-3)", "font-size: .875rem"} {
			if !strings.Contains(rule, expected) {
				t.Errorf("%s does not match text fields: missing %q", strings.TrimSpace(selector), expected)
			}
		}
		if strings.Contains(rule, "box-shadow:") {
			t.Errorf("%s adds a resting shadow that text fields do not have", strings.TrimSpace(selector))
		}
	}
	for _, hoverRule := range []string{".styled-select-trigger:hover", ".range-trigger:hover"} {
		if strings.Contains(stylesheet, hoverRule) {
			t.Errorf("%s has a hover border state that text fields do not", hoverRule)
		}
	}
	if !strings.Contains(stylesheet, `.range-trigger[aria-expanded="true"] .styled-select-chevron`) {
		t.Error("range trigger does not animate the shared chevron when opened")
	}
	if !strings.Contains(stylesheet, `.resolver-trigger[aria-expanded="true"] .styled-select-chevron`) {
		t.Error("resolver trigger does not animate the shared chevron when opened")
	}
}

func TestRangeCalendarUsesStyledMonthAndYearSelects(t *testing.T) {
	t.Parallel()

	script := manifest["app.js"].content
	for _, expected := range []string{"sableSyncStyledSelect", "monthSelect.sableSyncStyledSelect?.()", "yearSelect.sableSyncStyledSelect?.()", `event.key !== "Escape" || event.defaultPrevented`} {
		if !strings.Contains(script, expected) {
			t.Errorf("range calendar does not synchronize styled select behavior %q", expected)
		}
	}
	stylesheet := manifest["app.css"].content
	if !strings.Contains(stylesheet, ".calendar-dropdowns .styled-select-trigger") {
		t.Error("range calendar does not size its styled select triggers")
	}
	if !strings.Contains(stylesheet, `.chart-card:has(.range-popover:not([hidden])) { overflow: visible; }`) {
		t.Error("open dashboard range picker remains clipped by its card")
	}
}

func TestStyledTimePickerOwnsItsThemeAndKeyboardBehavior(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	for _, expected := range []string{".styled-time-trigger", ".styled-time-entry", ".styled-time-toggle", ".styled-time-popover", ".styled-time-columns", `.styled-time[data-side="top"]`} {
		if !strings.Contains(stylesheet, expected) {
			t.Errorf("application stylesheet does not contain styled time rule %q", expected)
		}
	}
	if !strings.Contains(stylesheet, `.settings-source-card:has(.styled-time[data-open="true"]) {`) {
		t.Error("open settings time picker remains clipped by its card")
	}

	script := manifest["app.js"].content
	for _, expected := range []string{"setupStyledTime", "uses24HourTime", "parseTimeEntry", "selectTimeSegment", "moveTimeSegment", "typeTimeDigit", "positionAnchoredPopover", `event.key === "ArrowDown"`, `event.key === "Escape"`} {
		if !strings.Contains(script, expected) {
			t.Errorf("application script does not contain styled time behavior %q", expected)
		}
	}
}

func TestStyledTimePickerMatchesTextFieldGeometryAndSurface(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	_, afterSelector, found := strings.Cut(stylesheet, ".styled-time-trigger {")
	if !found {
		t.Fatal("application stylesheet does not define the styled time trigger")
	}
	rule, _, found := strings.Cut(afterSelector, "}")
	if !found {
		t.Fatal("styled time trigger rule is incomplete")
	}
	for _, expected := range []string{"box-sizing: border-box", "height: 2.25rem", "background: transparent"} {
		if !strings.Contains(rule, expected) {
			t.Errorf("styled time trigger does not match text fields: missing %q", expected)
		}
	}
	if strings.Contains(stylesheet, ".styled-time-trigger:hover") {
		t.Error("styled time trigger has a hover border state that text fields do not")
	}
	_, mobileStyles, found := strings.Cut(stylesheet, "@container page (max-width: 767px)")
	if !found || !strings.Contains(mobileStyles, ".styled-time-popover { width: 100%; }") {
		t.Error("styled time picker does not span its field on mobile")
	}
	if !strings.Contains(mobileStyles, ".range-times .styled-time-popover { width: calc(200% + .5rem); }") {
		t.Error("range time picker does not span both narrow time fields on mobile")
	}
}

func TestCertificateChoiceInputsCannotCreateHorizontalOverflow(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	selector := ".certificate-mode-control input, .cluster-certificate-choices > label > input {"
	_, afterSelector, found := strings.Cut(stylesheet, selector)
	if !found {
		t.Fatal("application stylesheet does not constrain hidden certificate choice inputs")
	}
	rule, _, found := strings.Cut(afterSelector, "}")
	if !found {
		t.Fatal("hidden certificate choice input rule is incomplete")
	}
	for _, expected := range []string{"position: absolute", "width: 1px", "height: 1px", "overflow: hidden", "clip-path: inset(50%)"} {
		if !strings.Contains(rule, expected) {
			t.Errorf("hidden certificate choice inputs can expand the page: missing %q", expected)
		}
	}
}

func TestIntegrationActionsStackAcrossNarrowCards(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	for _, expected := range []string{
		"@container page (max-width: 960px)",
		".integration-card-actions { align-items: stretch; flex-direction: column-reverse; }",
		".integration-card-actions-primary { width: 100%; align-items: stretch; flex-direction: column; }",
		".integration-card-actions .button, .integration-card-actions form { width: 100%; justify-content: center; }",
	} {
		if !strings.Contains(stylesheet, expected) {
			t.Errorf("narrow integration actions do not fill and stack within the card: missing %q", expected)
		}
	}
}

func TestOpenZoneActionMenuStacksAboveSiblingButtons(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	if !strings.Contains(stylesheet, ".zone-action-menu[open] { z-index: 30; }") {
		t.Error("open zone action menu does not stack above closed sibling menus")
	}
}

func TestDialogFooterButtonsCenterFullWidthMobileLabels(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	if !strings.Contains(stylesheet, ".dialog-footer .button { display: inline-flex; align-items: center; justify-content: center;") {
		t.Error("dialog footer buttons do not center their contents when expanded on mobile")
	}
}

func TestSettingsTabsFormTwoRowsOfFiveOnPhones(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	for _, expected := range []string{
		"@container page (max-width: 960px) { .settings-tab-list > .settings-tab { flex-basis: calc((100% - 4 * .25rem) / 5); } }",
		"@container page (max-width: 374px) { .settings-tab-list > .settings-tab { flex-basis: calc((100% - 3 * .25rem) / 4); } }",
	} {
		if !strings.Contains(stylesheet, expected) {
			t.Errorf("settings tabs do not keep two rows of five down to 375px phones: missing %q", expected)
		}
	}
}

func TestPhoneDialogFootersKeepTheCloseButtonAtTheBottom(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	_, phone, found := strings.Cut(stylesheet, "@container page (max-width: 639px)")
	for _, expected := range []string{
		".dialog-footer { flex-direction: column-reverse; }",
		".dialog-footer > [data-dialog-close] { order: -1; }",
	} {
		if !found || !strings.Contains(phone, expected) {
			t.Errorf("phone dialog footers do not put the main button on top and the close button at the bottom: missing %q", expected)
		}
	}
	// The update dialog follows the shared rule instead of stacking in order.
	if strings.Contains(stylesheet, ".update-release-dialog .dialog-footer { flex-direction: column; }") {
		t.Error("the update dialog stacks its buttons its own way on phones")
	}
}

func TestMobileBackupActionsCenterButtonContents(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	if !strings.Contains(stylesheet, ".backup-local-actions .button { justify-content: center;") {
		t.Error("mobile backup action buttons do not center their icon and label")
	}
}

func TestQueryLogToolbarUsesAvailableCompactWidth(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	for _, expected := range []string{
		"@container page (min-width: 561px) and (max-width: 960px)",
		".sidebar-collapsed .logs-toolbar, .sidebar-collapsed .logs-toolbar > div:first-child { align-items: center; flex-direction: row; }",
		".sidebar-collapsed .logs-toolbar .logs-toolbar-actions { display: flex; flex: none; }",
	} {
		if !strings.Contains(stylesheet, expected) {
			t.Errorf("compact query-log toolbar does not use available horizontal space: missing %q", expected)
		}
	}
}

// Both log cards share one header layout, so "Runtime Log" holds one line on a
// phone just like "DNS Query Log" does.
func TestLogTitlesShareOneHeaderLayout(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	for _, expected := range []string{
		".logs-toolbar h2, .logs-toolbar .log-total { white-space: nowrap; }",
		".logs-toolbar, .logs-toolbar > div:first-child { align-items: stretch; flex-direction: column; }",
	} {
		if !strings.Contains(stylesheet, expected) {
			t.Errorf("log card headers do not share a layout: missing %q", expected)
		}
	}
	if strings.Contains(stylesheet, ".query-logs-toolbar h2") || strings.Contains(stylesheet, ".query-logs-toolbar > div:first-child") {
		t.Error("the query-log header keeps a layout rule the runtime header does not get")
	}
}

func TestQueryLogFilterCaretUsesSplitButtonAlignment(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	for _, expected := range []string{
		".filters-toggle { gap: .4rem; overflow: hidden; padding-right: 0; }",
		".filters-toggle .button-caret { display: grid; width: 2.15rem; align-self: stretch; flex: 0 0 2.15rem; place-items: center;",
		".filters-toggle .button-caret .nav-icon { width: .75rem; height: .75rem;",
	} {
		if !strings.Contains(stylesheet, expected) {
			t.Errorf("query-log Filters button does not align its caret segment: missing %q", expected)
		}
	}
}

func TestQueryLogFiltersAnimateFromToolbar(t *testing.T) {
	t.Parallel()

	script := manifest["app.js"].content
	for _, expected := range []string{
		"const animateFiltersPanel = (open) =>",
		"const fullHeight = filtersPanel.scrollHeight",
		`filtersPanel.style.transformOrigin = "top right"`,
		"filtersPanel.animate(open ? [",
		`window.matchMedia("(prefers-reduced-motion: reduce)").matches`,
		"if (!open) filtersPanel.setAttribute(\"hidden\", \"\")",
	} {
		if !strings.Contains(script, expected) {
			t.Errorf("query-log filter panel does not animate from its toolbar control: missing %q", expected)
		}
	}
}

func TestMobileLogTabsSpanAvailableWidth(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	_, mobileStyles, found := strings.Cut(stylesheet, "@container page (max-width: 700px)")
	if !found || !strings.Contains(mobileStyles, ".logs-tab-list { width: 100%; grid-template-columns: repeat(2, minmax(0, 1fr)); }") {
		t.Error("mobile log tabs do not span the available content width")
	}
}

func TestAdministrationMobileRowsKeepChevronAtRightEdge(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	if !strings.Contains(stylesheet, ".admin-mobile-row { display: flex; width: 100%;") {
		t.Error("administration mobile rows do not use the flex layout required to align their chevron")
	}
}

func TestAdministrationMobileRowsUseTrailingStatusAndGroupTags(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	for _, expected := range []string{
		".admin-mobile-user-row > div.admin-mobile-user-copy { grid-template-columns: minmax(0, 1fr); gap: .35rem; }",
		".admin-mobile-user-meta { display: flex; min-width: 0; flex-wrap: wrap; align-items: center;",
		".admin-mobile-user-trailing, .admin-mobile-group-trailing { display: flex; flex: 0 0 auto; align-items: center;",
		".admin-mobile-user-statuses { display: flex; align-items: center; gap: .3rem; }",
		".admin-mobile-user-statuses .sso-badge { margin-left: 0; }",
		".mobile-role-list { display: flex; min-width: 0; flex-wrap: wrap;",
		".table-badges > span, .mobile-role-list > span, .count-badge, .token-type-badge",
	} {
		if !strings.Contains(stylesheet, expected) {
			t.Errorf("administration mobile rows do not align status and group tags: missing %q", expected)
		}
	}
}

func TestAdministrationMobileTabsUseBalancedRows(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	_, mobileStyles, found := strings.Cut(stylesheet, "@container page (max-width: 700px)")
	for _, expected := range []string{
		".admin-tab-list { display: grid; width: 100%; grid-template-columns: repeat(6, minmax(0, 1fr));",
		".admin-tab-list .isotope-tab { width: 100%; grid-column: span 2; }",
		".admin-tab-list .isotope-tab:nth-child(n + 4) { grid-column: span 3; }",
	} {
		if !found || !strings.Contains(mobileStyles, expected) {
			t.Errorf("mobile administration tabs do not form balanced three-then-two rows: missing %q", expected)
		}
	}
}

func TestAdministrationMobileGroupAlignsMemberBadgeWithChevron(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	for _, expected := range []string{
		".admin-mobile-group-row > div.admin-mobile-group-copy { grid-template-columns: minmax(0, 1fr); gap: .35rem; }",
		".admin-mobile-user-trailing, .admin-mobile-group-trailing { display: flex; flex: 0 0 auto; align-items: center;",
		".admin-mobile-user-trailing .nav-icon, .admin-mobile-group-trailing .nav-icon",
	} {
		if !strings.Contains(stylesheet, expected) {
			t.Errorf("mobile group rows do not align the member badge with the chevron: missing %q", expected)
		}
	}
}

// loadManifest runs at package init in every process, CLI subcommands
// included, so it must stay cheap. Compression waits for the first request.
func TestLoadingTheManifestAllocatesLittle(t *testing.T) {
	const budget = 1 << 20
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	loadManifest()
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > budget {
		t.Fatalf("loadManifest allocated %d bytes, want at most %d", allocated, budget)
	}
}

func TestAlreadyCompressedAssetsAreServedAsIs(t *testing.T) {
	for _, name := range []string{"inter-latin.woff2", "sable-headshot.png"} {
		request := httptest.NewRequest(http.MethodGet, URL(name), nil)
		request.Header.Set("Accept-Encoding", "gzip")
		response := httptest.NewRecorder()
		Handler().ServeHTTP(response, request)
		if got := response.Header().Get("Content-Encoding"); got != "" {
			t.Errorf("%s Content-Encoding = %q, want none", name, got)
		}
		if got := response.Header().Get("Vary"); got != "" {
			t.Errorf("%s Vary = %q, want none", name, got)
		}
		if response.Body.String() != manifest[name].content {
			t.Errorf("%s body differs from the embedded file", name)
		}
	}
}

// Folded, the iPhone Duo draws its status rail over the top right of a Home
// Screen app without reporting an inset, so the controls up there step left.
func TestFoldedDuoControlsClearTheStatusRail(t *testing.T) {
	t.Parallel()

	stylesheet := manifest["app.css"].content
	for _, expected := range []string{
		":root { --status-rail: 0px; }",
		"@media (display-mode: standalone) and (min-width: 460px) and (max-width: 472px) and (min-height: 660px) and (max-height: 690px) {\n  :root { --status-rail: 84px; }",
		".dialog-close { position: absolute; top: 1rem; right: calc(1rem + var(--status-rail));",
		".mobile-header .mobile-command-palette-trigger { right: calc(1rem + var(--status-rail)); left: auto; }",
		"gap: var(--space-4); padding-right: var(--status-rail); }",
	} {
		if !strings.Contains(stylesheet, expected) {
			t.Errorf("a control stays under the folded Duo's status rail: missing %q", expected)
		}
	}
}
