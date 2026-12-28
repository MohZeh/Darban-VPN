package identity

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// TestNoJSONSetsRechecked: only internal/auth sets Request.Rechecked, after the password again (B4-09). A document
// that names it, in any letter case, is refused by the core's own reader, and even encoding/json alone, which
// matches keys without regard to case, leaves it false.
func TestNoJSONSetsRechecked(t *testing.T) {
	for _, key := range []string{"rechecked", "Rechecked", "RECHECKED", "reChecked", "rechecKed"} {
		doc := []byte(`{"Channel":"person","Actor":{"Person":"p"},"` + key + `":true}`)
		var strict Request
		if err := strictjson.Decode(doc, &strict); err == nil || !strictjson.IsRefused(err) {
			t.Errorf("%s: strictjson took it (%v), want a refusal", key, err)
		}
		if strict.Rechecked {
			t.Errorf("%s: strictjson set Rechecked", key)
		}
		var loose Request
		if err := json.Unmarshal(doc, &loose); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		if loose.Rechecked {
			t.Errorf("%s: encoding/json set Rechecked", key)
		}
		if loose.Channel != ByPerson || loose.Actor.Person != "p" {
			t.Errorf("%s: the other fields were not read: %+v", key, loose)
		}
	}
	out, err := json.Marshal(Request{Channel: ByPerson, Rechecked: true})
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err := json.Unmarshal(out, &back); err != nil {
		t.Fatal(err)
	}
	for key := range back {
		if strings.EqualFold(key, "rechecked") {
			t.Errorf("Rechecked is written as %q", key)
		}
	}
}
