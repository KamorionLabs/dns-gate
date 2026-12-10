package policy

import (
	"strings"
	"testing"

	"github.com/KamorionLabs/dns-gate/internal/uiapi"
)

func TestValidateTeamLooks(t *testing.T) {
	base := uiapi.PolicyDocument{Teams: map[string]uiapi.Team{"ops": {}}}
	png := "data:image/png;base64,iVBORw0KGgo="
	cases := []struct {
		name string
		look map[string]uiapi.TeamLook
		bad  string
	}{
		{"base team", map[string]uiapi.TeamLook{"ops": {Label: "Ops", Logo: png, Description: "d"}}, ""},
		{"managed team", map[string]uiapi.TeamLook{"web": {Label: "Web"}}, ""},
		{"unknown team", map[string]uiapi.TeamLook{"nope": {Label: "x"}}, "team_looks.nope"},
		{"long label", map[string]uiapi.TeamLook{"ops": {Label: strings.Repeat("a", 61)}}, "team_looks.ops.label"},
		{"svg logo", map[string]uiapi.TeamLook{"ops": {Logo: "data:image/svg+xml;base64,PHN2Zz4="}}, "team_looks.ops.logo"},
		{"bad base64", map[string]uiapi.TeamLook{"ops": {Logo: "data:image/png;base64,***"}}, "team_looks.ops.logo"},
		{"too big", map[string]uiapi.TeamLook{"ops": {Logo: "data:image/png;base64," + strings.Repeat("AAAA", MaxTeamLogo/3+1)}}, "team_looks.ops.logo"},
	}
	for _, c := range cases {
		var v verrs
		validateTeamLooks(&v, base, uiapi.PolicyDocument{Teams: map[string]uiapi.Team{"web": {}}, TeamLooks: c.look})
		if c.bad == "" && len(v) > 0 {
			t.Errorf("%s: unexpected %v", c.name, v)
		}
		if c.bad != "" && (len(v) != 1 || v[0].Path != c.bad) {
			t.Errorf("%s: want one error at %s, got %v", c.name, c.bad, v)
		}
	}
}

func TestTeamLooksShown(t *testing.T) {
	c := teamsConfig(true)
	managed := &uiapi.PolicyDocument{TeamLooks: map[string]uiapi.TeamLook{"web": {Label: "Web team", Logo: "data:image/png;base64,iVBORw0KGgo=", Description: "Shop"}}}
	snap := compile(c, BaseDocument(c), managed, "r1", nil)
	ti, ok := snap.TeamInfo("web", nil, false)
	if !ok || ti.Label != "Web team" || ti.Logo == "" || ti.Description != "Shop" {
		t.Fatalf("web: %+v", ti)
	}
	if ti, _ := snap.TeamInfo("dns", nil, false); ti.Label != "" || ti.Description != "DNS admins" {
		t.Fatalf("dns keeps its declaration: %+v", ti)
	}
}
