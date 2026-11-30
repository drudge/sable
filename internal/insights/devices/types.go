package devices

import (
	"cmp"
	"slices"
	"strings"

	"github.com/drudge/sable/internal/insights"
	"github.com/drudge/sable/internal/insights/services"
)

// Confidence is how sure a type guess is.
type Confidence string

const (
	// ConfidenceSet marks a type the operator chose.
	ConfidenceSet Confidence = "set"
	// ConfidenceHigh needs strong clues of more than one kind that agree.
	ConfidenceHigh Confidence = "high"
	// ConfidenceMedium rests on one strong clue or several weak ones.
	ConfidenceMedium Confidence = "medium"
	// ConfidenceLow is a lean, shown as a possibility rather than a fact.
	ConfidenceLow Confidence = "low"
)

// Guess is what kind of device Sable thinks a device is, and why.
type Guess struct {
	// Type is one of config.ClientTypes, or empty when Sable has no guess.
	Type       string
	Confidence Confidence
	Reasons    []insights.Reason
	// Detected is the type Sable would guess on its own, which differs from
	// Type when the operator set one.
	Detected string
}

// typeLabels names each device type for people.
var typeLabels = map[string]string{
	"phone": "Phone", "tablet": "Tablet", "computer": "Computer", "server": "Server", "tv": "TV",
	"streaming-player": "Streaming player", "smart-speaker": "Smart speaker", "speaker": "Speaker",
	"camera": "Camera", "doorbell": "Doorbell", "game-console": "Game console", "printer": "Printer",
	"storage": "Network storage", "network": "Network equipment", "thermostat": "Thermostat",
	"lighting": "Smart lighting", "smart-plug": "Smart plug", "smart-home": "Smart home device", "watch": "Watch",
	"ups": "UPS",
}

// TypeLabel names a device type for people.
func TypeLabel(kind string) string { return typeLabels[kind] }

// TypeLabels lists every type with its label, in the order a picker offers them.
func TypeLabels() [][2]string {
	labels := make([][2]string, 0, len(typeLabels))
	for kind, label := range typeLabels {
		labels = append(labels, [2]string{kind, label})
	}
	slices.SortFunc(labels, func(left, right [2]string) int { return cmp.Compare(left[1], right[1]) })
	return labels
}

// clue is one piece of evidence for a type, with how much it counts.
type clue struct {
	kind   string
	weight int
}

// makerClues are what each hardware maker mostly builds. A maker that builds
// many kinds of things gets small weights, so its clue only tips a guess
// that other evidence already supports.
var makerClues = map[string][]clue{
	"Ring": {{"doorbell", 3}, {"camera", 2}}, "Arlo": {{"camera", 4}}, "Wyze": {{"camera", 3}}, "Amcrest": {{"camera", 4}},
	"Sonos": {{"speaker", 4}}, "Roku": {{"streaming-player", 4}}, "Google Nest": {{"smart-home", 3}},
	"ecobee": {{"thermostat", 4}}, "Philips Hue": {{"lighting", 4}}, "Sony PlayStation": {{"game-console", 4}},
	"Nintendo": {{"game-console", 4}}, "Raspberry Pi": {{"server", 2}, {"computer", 1}},
	"Espressif": {{"smart-home", 3}, {"smart-plug", 1}}, "Tuya": {{"smart-plug", 2}, {"smart-home", 2}},
	"Brother": {{"printer", 3}}, "Epson": {{"printer", 3}}, "Canon": {{"printer", 2}}, "HP": {{"printer", 1}, {"computer", 1}},
	"Synology": {{"storage", 4}}, "QNAP": {{"storage", 4}}, "Ubiquiti": {{"network", 3}}, "Cisco": {{"network", 2}},
	"Netgear": {{"network", 2}}, "eero": {{"network", 3}}, "TP-Link": {{"network", 1}, {"smart-plug", 1}},
	"Apple": {{"phone", 1}, {"computer", 1}}, "Samsung": {{"phone", 1}, {"tv", 1}}, "LG": {{"tv", 2}},
	"Vizio": {{"tv", 4}}, "Amazon": {{"smart-speaker", 1}, {"streaming-player", 1}}, "Intel": {{"computer", 2}},
	"Dell": {{"computer", 3}}, "Lenovo": {{"computer", 2}}, "ASUS": {{"computer", 1}, {"network", 1}},
	"Microsoft": {{"computer", 2}}, "Realtek": {{"computer", 1}}, "AzureWave": {{"computer", 1}},
	"Foxconn": {{"computer", 1}}, "Lite-On": {{"computer", 1}}, "Garmin": {{"watch", 3}},
	"iRobot": {{"smart-home", 4}}, "Chamberlain": {{"smart-home", 4}}, "Belkin": {{"smart-plug", 2}},
	"APC": {{"ups", 4}}, "CyberPower": {{"ups", 4}},
}

// moduleMakers build the radio modules inside single-purpose hardware. Their
// name alone says little about the device, but a device built on one runs no
// browser or desktop app, so the services it talks to are its own: a Quectel
// module reaching Bambu Lab is the printer, not a laptop running its slicer.
var moduleMakers = map[string]bool{"Espressif": true, "Quectel": true, "Telit": true, "AMPAK": true, "Tuya": true}

// moduleServiceWeight is what a module maker adds to each type the device's
// services point to.
const moduleServiceWeight = 2

// nameClues are words in a device's name that say what it is. They are
// matched against the words of the name, so "dock-camera-02" matches
// "camera" and "scanner" does not match "can".
var nameClues = map[string][]clue{
	"iphone": {{"phone", 5}}, "android": {{"phone", 3}}, "galaxy": {{"phone", 3}}, "pixel": {{"phone", 3}},
	"phone": {{"phone", 4}}, "ipad": {{"tablet", 5}}, "tablet": {{"tablet", 4}}, "kindle": {{"tablet", 3}}, "remarkable": {{"tablet", 5}},
	"macbook": {{"computer", 5}}, "laptop": {{"computer", 5}}, "thinkpad": {{"computer", 5}}, "notebook": {{"computer", 4}},
	"imac": {{"computer", 5}}, "desktop": {{"computer", 5}}, "workstation": {{"computer", 5}}, "pc": {{"computer", 3}},
	"surface": {{"computer", 3}}, "mbp": {{"computer", 4}}, "server": {{"server", 5}}, "nas": {{"storage", 5}},
	"diskstation": {{"storage", 5}}, "unas": {{"storage", 5}}, "backup": {{"storage", 2}, {"server", 1}}, "printer": {{"printer", 5}},
	"laserjet": {{"printer", 5}}, "officejet": {{"printer", 5}}, "deskjet": {{"printer", 5}}, "press": {{"printer", 2}},
	"camera": {{"camera", 5}}, "cam": {{"camera", 4}}, "ipcam": {{"camera", 5}}, "doorbell": {{"doorbell", 6}},
	"thermostat": {{"thermostat", 6}}, "tv": {{"tv", 5}}, "television": {{"tv", 5}}, "bravia": {{"tv", 5}},
	"display": {{"tv", 3}}, "signage": {{"tv", 3}}, "roku": {{"streaming-player", 5}}, "firetv": {{"streaming-player", 5}},
	"appletv": {{"streaming-player", 5}}, "chromecast": {{"streaming-player", 5}}, "shield": {{"streaming-player", 3}},
	"echo": {{"smart-speaker", 4}}, "alexa": {{"smart-speaker", 4}}, "homepod": {{"smart-speaker", 5}},
	"sonos": {{"speaker", 5}}, "speaker": {{"speaker", 4}}, "xbox": {{"game-console", 5}}, "playstation": {{"game-console", 5}},
	"ps4": {{"game-console", 5}}, "ps5": {{"game-console", 5}}, "nintendo": {{"game-console", 5}}, "watch": {{"watch", 4}},
	"plug": {{"smart-plug", 4}}, "outlet": {{"smart-plug", 4}}, "bulb": {{"lighting", 4}}, "lamp": {{"lighting", 3}},
	"hue": {{"lighting", 3}}, "router": {{"network", 5}}, "gateway": {{"network", 4}}, "ap": {{"network", 2}},
	"switch": {{"network", 2}}, "scanner": {{"smart-home", 1}}, "ups": {{"ups", 5}},
}

// serviceClues are the apps whose use says what a device is. Apps anyone
// might open on a phone or laptop are left out; these are the services a
// device talks to because of what it is.
var serviceClues = map[string][]clue{
	"ring": {{"doorbell", 2}, {"camera", 2}}, "wyze": {{"camera", 3}}, "arlo": {{"camera", 3}}, "blink": {{"camera", 3}},
	"eufy": {{"camera", 3}}, "simplisafe": {{"camera", 2}}, "philips-hue": {{"lighting", 3}}, "sonos": {{"speaker", 3}},
	"roku": {{"streaming-player", 3}}, "fire-tv": {{"streaming-player", 3}}, "chromecast": {{"streaming-player", 3}},
	"lg-webos": {{"tv", 4}}, "vizio": {{"tv", 4}}, "xbox": {{"game-console", 2}}, "playstation": {{"game-console", 2}},
	"nintendo": {{"game-console", 2}}, "hp-printing": {{"printer", 3}}, "epson": {{"printer", 3}}, "brother": {{"printer", 3}}, "bambu-lab": {{"printer", 3}}, "remarkable": {{"tablet", 3}},
	"synology": {{"storage", 3}}, "qnap": {{"storage", 3}}, "windows-update": {{"computer", 3}}, "android": {{"phone", 2}},
	"alexa": {{"smart-speaker", 2}}, "ecobee": {{"thermostat", 3}}, "tuya": {{"smart-home", 2}},
	"tp-link-kasa": {{"smart-plug", 2}}, "smartthings": {{"smart-home", 2}}, "myq": {{"smart-home", 3}},
	"roomba": {{"smart-home", 3}}, "trmnl": {{"smart-home", 3}}, "tidbyt": {{"smart-home", 3}}, "generac": {{"smart-home", 3}}, "raspberry-pi": {{"server", 1}, {"computer", 1}},
	"homebrew": {{"computer", 3}}, "vscode": {{"computer", 3}}, "steam": {{"computer", 2}},
	"macos-updates": {{"computer", 3}},
	// Work apps lean toward a computer, but phones run them too, so each counts
	// for little alone.
	"teams": {{"computer", 1}}, "slack": {{"computer", 1}}, "zoom": {{"computer", 1}}, "webex": {{"computer", 1}},
	"microsoft-365": {{"computer", 1}}, "notion": {{"computer", 1}}, "1password": {{"computer", 1}},
	"mqtt": {{"smart-home", 3}}, "cloudflare-tunnel": {{"server", 2}},
}

// clueWebsites are the company websites among the names of the services in
// serviceClues. A laptop that visits roku.com is no Roku, so a website, bare
// or with www., never counts as a clue. The names the hardware itself talks
// to, such as logs.roku.com or rokutime.com, still do. Services whose clue is
// a computer are left alone, since a computer is what visits a website.
var clueWebsites = map[string]bool{
	"ring.com": true, "wyze.com": true, "wyzecam.com": true, "arlo.com": true, "blinkforhome.com": true,
	"eufy.com": true, "eufylife.com": true, "simplisafe.com": true, "meethue.com": true, "philips-hue.com": true,
	"sonos.com": true, "roku.com": true, "chromecast.com": true, "lge.com": true, "vizio.com": true,
	"xbox.com": true, "playstation.com": true, "nintendo.com": true, "hpsmart.com": true, "epson.com": true,
	"brother.com": true, "brother-usa.com": true, "synology.com": true, "qnap.com": true, "android.com": true,
	"alexa.amazon.com": true, "ecobee.com": true, "tuya.com": true, "kasasmart.com": true, "tapo.com": true,
	"smartthings.com": true, "chamberlain.com": true, "irobot.com": true,
}

// clueWebsite reports a name that is one of clueWebsites.
func clueWebsite(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	return clueWebsites[strings.TrimPrefix(name, "www.")]
}

// ClueLabels are the starts of host labels that are evidence of a device type
// whoever runs the host. Smart home hardware hears from its maker's cloud
// through an MQTT broker, such as mqtt.example.com or mqtt2.example.com, which
// people and their apps rarely talk to directly.
var ClueLabels = []string{"mqtt"}

// mqttService stands for any MQTT broker. It is not in the service catalog,
// because a broker says nothing about which company runs it.
var mqttService = services.Service{ID: "mqtt", Name: "an MQTT server"}

// mqttName reports a name with a host label that starts with "mqtt". The
// registered domain itself does not count, so a site about MQTT, such as
// mqtt.org, is not a broker.
func mqttName(name string) bool {
	labels := strings.Split(strings.TrimSuffix(strings.ToLower(name), "."), ".")
	for _, label := range labels[:max(len(labels)-2, 0)] {
		if strings.HasPrefix(label, "mqtt") {
			return true
		}
	}
	return false
}

// unifiGuessWeight is what UniFi's fingerprint counts for at a confidence
// from 0 to 100. Below 30 it is noise.
func unifiGuessWeight(confidence int) int {
	switch {
	case confidence >= 90:
		return 4
	case confidence >= 60:
		return 3
	case confidence >= 30:
		return 2
	}
	return 0
}

// ServiceClueIDs lists the services whose use is evidence of a device type,
// so a caller reads only the names that could matter.
func ServiceClueIDs() []string {
	ids := make([]string, 0, len(serviceClues))
	for id := range serviceClues {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// Classify guesses what kind of device a device is from its maker, its name,
// and the services it uses. A type the operator set always wins. The guess
// keeps only the reasons that support it, so the console can show exactly
// why Sable thinks so.
func Classify(device Device, used []services.Service) Guess {
	if guess, stated := statedType(device, used); stated {
		return guess
	}
	return gatherTypeEvidence(device, used).guess()
}

// statedType returns the type someone has already said a device is: the
// operator in Sable, the UniFi controller for its own hardware, or the
// operator in UniFi, in that order of precedence.
func statedType(device Device, used []services.Service) (Guess, bool) {
	if kind := cmp.Or(device.Type, device.NetworkType); kind != "" {
		reason := insights.Reason{Text: "You set this type"}
		if device.Type == "" {
			reason = insights.Reason{Text: "You set this type for", Code: device.TypeNetwork}
		}
		detected := device
		detected.Type, detected.NetworkType = "", ""
		return Guess{
			Type: kind, Confidence: ConfidenceSet, Reasons: []insights.Reason{reason},
			Detected: Classify(detected, used).Type,
		}, true
	}
	// What the UniFi controller says its own hardware is, such as a switch or
	// a UNAS, is a fact, not a guess.
	if label := TypeLabel(device.UniFiType); label != "" {
		return Guess{
			Type: device.UniFiType, Confidence: ConfidenceHigh, Detected: device.UniFiType,
			Reasons: []insights.Reason{{Text: "UniFi says it is " + withArticle(label)}},
		}, true
	}
	// A type the operator chose in UniFi is theirs, though Sable's own
	// setting still outranks it.
	if label := TypeLabel(device.UniFiGuess); label != "" && device.UniFiSet {
		return Guess{
			Type: device.UniFiGuess, Confidence: ConfidenceHigh, Detected: device.UniFiGuess,
			Reasons: []insights.Reason{{Text: "You set it as " + withArticle(label) + " in UniFi"}},
		}, true
	}
	return Guess{}, false
}

// typeEvidence is the case for each device type: its total clue weight, the
// kinds of source that pointed to it, and the reasons to show for it.
type typeEvidence map[string]*typeCase

type typeCase struct {
	score   int
	sources map[string]bool
	reasons []insights.Reason
}

func (evidence typeEvidence) add(source string, clues []clue, reason insights.Reason) {
	for _, clue := range clues {
		entry := evidence[clue.kind]
		if entry == nil {
			entry = &typeCase{sources: map[string]bool{}}
			evidence[clue.kind] = entry
		}
		entry.score += clue.weight
		entry.sources[source] = true
		if !slices.Contains(entry.reasons, reason) {
			entry.reasons = append(entry.reasons, reason)
		}
	}
}

// gatherTypeEvidence weighs every clue to a device's type: UniFi's
// fingerprint, running Sable, its maker, its name, and the services it uses.
func gatherTypeEvidence(device Device, used []services.Service) typeEvidence {
	evidence := make(typeEvidence)
	// UniFi's fingerprinting counts for as much as it is sure of.
	if weight := unifiGuessWeight(device.UniFiConfidence); TypeLabel(device.UniFiGuess) != "" && weight > 0 {
		evidence.add("unifi", []clue{{device.UniFiGuess, weight}}, insights.Reason{Text: "UniFi thinks it is " + withArticle(TypeLabel(device.UniFiGuess))})
	}
	// Sable knows the machines it runs on, though one may be a laptop as well.
	if device.Server != "" {
		evidence.add("sable", []clue{{"server", 5}}, insights.Reason{Text: "Runs Sable"})
	}
	if device.Vendor != "" {
		evidence.add("maker", makerClues[device.Vendor], insights.Reason{Text: "Made by " + device.Vendor})
	}
	// A name the operator gave is theirs, but it still describes the device.
	if device.Name != "" {
		seen := map[string]bool{}
		for _, word := range nameWords(device.Name) {
			if clues, found := nameClues[word]; found && !seen[word] {
				seen[word] = true
				evidence.add("name", clues, insights.Reason{Text: "Named", Code: device.Name})
			}
		}
	}
	moduleBacked := map[string]bool{}
	for _, service := range used {
		clues, found := serviceClues[service.ID]
		if !found {
			continue
		}
		evidence.add("services", clues, insights.Reason{Text: "Talks to " + service.Name})
		if !moduleMakers[device.Vendor] {
			continue
		}
		for _, pointer := range clues {
			if !moduleBacked[pointer.kind] {
				moduleBacked[pointer.kind] = true
				evidence.add("maker", []clue{{pointer.kind, moduleServiceWeight}}, insights.Reason{Text: "Made by " + device.Vendor})
			}
		}
	}
	return evidence
}

// guess picks the best-supported type, and how sure the evidence lets Sable
// be of it. A weak or contested lead is no guess at all.
func (evidence typeEvidence) guess() Guess {
	ranked := make([]string, 0, len(evidence))
	for kind := range evidence {
		ranked = append(ranked, kind)
	}
	slices.SortFunc(ranked, func(left, right string) int {
		if order := cmp.Compare(evidence[right].score, evidence[left].score); order != 0 {
			return order
		}
		return cmp.Compare(left, right)
	})
	if len(ranked) == 0 {
		return Guess{}
	}
	best := evidence[ranked[0]]
	runnerUp := 0
	if len(ranked) > 1 {
		runnerUp = evidence[ranked[1]].score
	}
	confidence := ConfidenceLow
	switch {
	case best.score >= 5 && len(best.sources) >= 2:
		confidence = ConfidenceHigh
	case best.score >= 4:
		confidence = ConfidenceMedium
	case best.score < 2:
		return Guess{}
	}
	// A close second means the evidence does not really choose.
	if best.score-runnerUp <= 1 {
		switch confidence {
		case ConfidenceHigh:
			confidence = ConfidenceMedium
		case ConfidenceMedium:
			confidence = ConfidenceLow
		default:
			return Guess{}
		}
	}
	return Guess{Type: ranked[0], Confidence: confidence, Reasons: best.reasons, Detected: ranked[0]}
}

// nameWords splits a device name into lower-case words at every character
// that is not a letter or digit, and also at digits, so "ps5" stays whole but
// "camera02" gives "camera".
func nameWords(name string) []string {
	fields := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
	words := make([]string, 0, len(fields)*2)
	for _, field := range fields {
		words = append(words, field)
		if trimmed := strings.TrimRight(field, "0123456789"); trimmed != field && trimmed != "" {
			words = append(words, trimmed)
		}
	}
	return words
}

// Identify guesses every device's type. names holds, per client address, the
// names it queried that belong to services in ServiceClueIDs. A company's
// website among them is not evidence (clueWebsites).
func Identify(list []Device, names map[string][]string) {
	for index := range list {
		seen := make(map[string]bool)
		used := make([]services.Service, 0)
		for _, address := range list[index].Addresses {
			for _, name := range names[address.Address] {
				if service, found := services.Lookup(name); found && !seen[service.ID] && !clueWebsite(name) {
					seen[service.ID] = true
					used = append(used, service)
				}
				if mqttName(name) && !seen[mqttService.ID] {
					seen[mqttService.ID] = true
					used = append(used, mqttService)
				}
			}
		}
		slices.SortFunc(used, func(left, right services.Service) int { return cmp.Compare(left.ID, right.ID) })
		list[index].Guess = Classify(list[index], used)
	}
}

// GuessText states a guess with as much certainty as it has: "Doorbell",
// "Probably a doorbell", or "Maybe a doorbell".
func GuessText(guess Guess) string {
	label := TypeLabel(guess.Type)
	switch guess.Confidence {
	case ConfidenceSet, ConfidenceHigh:
		return label
	case ConfidenceMedium:
		return "Probably " + withArticle(label)
	default:
		return "Maybe " + withArticle(label)
	}
}

// describeDevice opens a sentence about a device with what it is and who made
// it, when Sable knows: "Probably a doorbell made by Ring. "
func describeDevice(device Device) string {
	switch {
	case device.Guess.Type != "" && device.Guess.Confidence != ConfidenceLow:
		text := GuessText(device.Guess)
		if device.Guess.Confidence == ConfidenceSet || device.Guess.Confidence == ConfidenceHigh {
			text = withArticle(text)
			text = strings.ToUpper(text[:1]) + text[1:]
		}
		if device.Vendor != "" {
			text += " made by " + device.Vendor
		}
		return text + ". "
	case device.Vendor != "":
		return "Made by " + device.Vendor + ". "
	default:
		return ""
	}
}

// inSentence sets a type for the middle of a sentence: "a doorbell", but "a
// TV", since an acronym keeps its capitals.
func inSentence(label string) string {
	if label == strings.ToUpper(label) {
		return label
	}
	return strings.ToLower(label)
}

// massLabels are the types that read as a mass noun, which takes no article:
// "probably network equipment", not "a network equipment".
var massLabels = map[string]bool{"Network equipment": true, "Network storage": true, "Smart lighting": true}

// withArticle sets a type for the middle of a sentence with its article: "a
// doorbell", "an iPad", or "network storage".
func withArticle(label string) string {
	if massLabels[label] {
		return inSentence(label)
	}
	return article(label) + " " + inSentence(label)
}

func article(word string) string {
	// An acronym is read letter by letter, and U reads "you".
	if word == strings.ToUpper(word) && strings.HasPrefix(word, "U") {
		return "a"
	}
	if word != "" && strings.ContainsRune("AEIOUaeiou", rune(word[0])) {
		return "an"
	}
	return "a"
}
