package policy

import (
	"encoding/base64"
	"strings"
	"unicode/utf8"

	"github.com/KamorionLabs/dns-gate/internal/uiapi"
)

// MaxTeamLogo bounds a team logo once decoded: a small square image, not a photo.
const MaxTeamLogo = 48 << 10

// logoPrefixes are the logo formats the console shows. SVG is left out: an
// image document that may carry script is not worth the risk for a logo.
var logoPrefixes = []string{"data:image/png;base64,", "data:image/jpeg;base64,", "data:image/webp;base64,"}

// validateTeamLooks checks the team_looks block: declared teams only,
// short texts and small raster logos.
func validateTeamLooks(v *verrs, base, d uiapi.PolicyDocument) {
	for _, name := range sortedKeys(d.TeamLooks) {
		l := d.TeamLooks[name]
		at := "team_looks." + name
		_, inBase := base.Teams[name]
		_, inDoc := d.Teams[name]
		if !inBase && !inDoc {
			v.add(at, "team %q is not declared", name)
		}
		if n := utf8.RuneCountInString(l.Label); n > 60 || strings.TrimSpace(l.Label) != l.Label {
			v.add(at+".label", "at most 60 characters, without leading or trailing spaces")
		}
		if len(l.Description) > 500 {
			v.add(at+".description", "at most 500 characters")
		}
		if l.Logo != "" && !validLogo(l.Logo) {
			v.add(at+".logo", "must be a PNG, JPEG or WebP data URL of at most %d KiB", MaxTeamLogo>>10)
		}
	}
}

func validLogo(s string) bool {
	for _, p := range logoPrefixes {
		if rest, ok := strings.CutPrefix(s, p); ok {
			b, err := base64.StdEncoding.DecodeString(rest)
			return err == nil && len(b) > 0 && len(b) <= MaxTeamLogo
		}
	}
	return false
}
