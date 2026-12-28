//go:build linux

package api

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

// Until a restore is past its commit, no verb changes a person, a program or an account: a resume and a rollback both
// replace those files. Signing in, signing out, ending a session and reading go on. From the commit on nothing is replaced
// any more, so a change is taken again.
func TestNoChangeOfAPersonOrAProgramWhileARestoreIsUnfinished(t *testing.T) {
	f := newFixture(t)
	generous(t)
	shop := f.service("Shop", identity.ReachOwn)
	viewer, off := f.add(identity.Viewer), f.add(identity.Viewer)
	person := func(id, rest string) string { return fmt.Sprintf(`{"person":%q%s}`, id, rest) }
	program := func(rest string) string { return fmt.Sprintf(`{"program":%q%s}`, shop.id, rest) }
	if resp := f.as(f.owner, "persons.disable", person(off.id, "")); resp.Status != v1.StatusOK {
		t.Fatalf("with no restore: %+v", resp)
	}
	var added v1.PersonAdded
	shaped(t, "persons.add", f.again(f.owner, "persons.add", "", `{"name":"Reza","role":"viewer","setup_code":true}`), &added)

	dir := filepath.Dir(f.Identity.Path)
	journal := filepath.Join(dir, "restore.journal")
	at := func(text string) {
		t.Helper()
		if err := os.WriteFile(journal, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stores := func() string {
		t.Helper()
		var all strings.Builder
		for _, name := range []string{"identity.json", "programs.json"} {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			all.Write(data)
		}
		return all.String()
	}
	held := func(what string, resp v1.Response) {
		t.Helper()
		refused(t, what, resp, "unavailable")
		if !strings.HasSuffix(resp.Detail, "restore_unfinished") {
			t.Errorf("%s does not say why: %s", what, resp.Detail)
		}
	}

	at("id=1\nstate=starting\n")
	before := stores()
	for verb, params := range map[string]string{
		"persons.add":          `{"name":"X","role":"viewer","setup_code":true}`,
		"persons.set_role":     person(viewer.id, `,"role":"operator"`),
		"persons.disable":      person(viewer.id, ""),
		"persons.enable":       person(off.id, ""),
		"persons.remove":       person(viewer.id, ""),
		"account.password":     fmt.Sprintf(`{"new_password":%q}`, otherPassword),
		"account.totp_enroll":  `{}`,
		"account.totp_confirm": `{"code":"123456"}`,
		"account.totp_disable": `{}`,
		"programs.add":         `{"name":"X","kind":"service","scopes":["read"],"reach":"own"}`,
		"programs.set_access":  program(`,"scopes":["read"],"reach":"own"`),
		"programs.new_key":     program(""),
		"programs.disable":     program(""),
		"programs.enable":      program(""),
		"programs.remove":      program(""),
	} {
		held(verb, f.again(f.owner, verb, "", params))
	}
	for verb, params := range map[string]string{
		"persons.add_owner":      `{"name":"X","setup_code":true}`,
		"persons.reset_password": person(viewer.id, fmt.Sprintf(`,"password":%q`, otherPassword)),
		"persons.reset_2fa":      person(viewer.id, ""),
	} {
		held(verb+" of root", f.send(Sudo, v1.Request{Verb: verb, Params: json.RawMessage(params)}))
	}
	// The first sign-in sets a password, so it waits too, and its code still works afterwards.
	first := v1.Request{Verb: "auth.setup", Program: &v1.ProgramKey{Key: f.console.key}, Params: json.RawMessage(
		fmt.Sprintf(`{"code":%q,"password":%q,"channel":"local","address":%q}`, added.Setup.Code, password, home))}
	held("auth.setup", f.send(Socket, first))

	again := f.signIn(viewer, f.console)
	for _, c := range []struct {
		who          member
		verb, params string
	}{
		{again, "whoami", `{}`}, {again, "account.sessions", `{}`}, {again, "account.sessions_end", `{"others":true}`},
		{again, "auth.logout", `{}`}, {f.owner, "persons.list", `{}`}, {f.owner, "programs.list", `{}`},
	} {
		if resp := f.as(c.who, c.verb, c.params); resp.Status != v1.StatusOK {
			t.Errorf("%s: %+v", c.verb, resp)
		}
	}
	if stores() != before {
		t.Error("a refused change was made")
	}

	// Every state before the commit, a rollback that is not finished, and a journal that says nothing.
	for _, text := range []string{"state=staged\n", "state=swapping\n", "state=swapped\n", "state=committed\nstate=undoing\n", "id=1\n", ""} {
		at(text)
		held(fmt.Sprintf("persons.disable at %q", text), f.as(f.owner, "persons.disable", person(viewer.id, "")))
		held(fmt.Sprintf("programs.disable at %q", text), f.as(f.owner, "programs.disable", program("")))
	}
	if stores() != before {
		t.Error("a refused change was made")
	}
	for _, state := range []string{"committed", "cleanup"} {
		at("id=1\nstate=" + state + "\n")
		for verb, params := range map[string]string{"persons.disable": person(viewer.id, ""), "programs.disable": program("")} {
			if resp := f.as(f.owner, verb, params); resp.Status != v1.StatusOK {
				t.Errorf("%s at %s: %+v", verb, state, resp)
			}
		}
	}
	if resp := f.send(Socket, first); resp.Status != v1.StatusOK {
		t.Errorf("auth.setup after the commit: %+v", resp)
	}
}
