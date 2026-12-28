package api

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
)

// deleted is a darban that deletes Sara, as darban user delete does last, and answers with the records.
func (s *server) deleted(t *testing.T, status string, exit int, reason, records string) {
	s.Host.Darban = func(args ...string) ([]byte, error) {
		s.asked = append(s.asked, args)
		if err := os.Remove(filepath.Join(s.Host.Users.Dir, s.sara+".json")); err != nil {
			t.Error(err)
		}
		return []byte(doc("user delete", status, exit, reason, records)), nil
	}
}

func TestAUserIsDeleted(t *testing.T) {
	srv := newServer(t)
	u, err := srv.Host.Users.Read(srv.sara)
	if err != nil {
		t.Fatal(err)
	}
	refused(t, "another version", srv.as(srv.mine, "users.delete", fmt.Sprintf(`{"user":%q,"if_version":%d}`, srv.sara, u.Version+1)), "conflict")
	if len(srv.asked) != 0 {
		t.Fatalf("darban was asked %v", srv.asked)
	}
	srv.deleted(t, "ok", 0, "null", fmt.Sprintf(`{"kind":"revoked","fields":{"name":%q,"serial":"AB"}},{"kind":"user","fields":{"id":%q,"event":"deleted"}}`, saraProfile, srv.sara))
	params := fmt.Sprintf(`{"user":%q,"if_version":%d}`, srv.sara, u.Version)
	var gone v1.Removed
	shaped(t, "users.delete", srv.as(srv.mine, "users.delete", params), &gone)
	if gone.ID != srv.sara {
		t.Errorf("the result: %+v", gone)
	}
	want := []string{"user", "delete", "--json", "--yes", "--caller", "program:" + srv.mine.id, "--if-version", strconv.FormatUint(u.Version, 10), "--", srv.sara}
	if len(srv.asked) != 1 || !slices.Equal(srv.asked[0], want) {
		t.Errorf("darban was asked %v, want %v", srv.asked, want)
	}
	on := fmt.Sprintf(`{"user":%q}`, srv.sara)
	for _, verb := range []string{"users.get", "usage.user", "users.delete", "shares.list", "sessions.list"} {
		notFound(t, verb+" of a user who was deleted", srv.as(srv.mine, verb, on))
	}
	var page v1.UsersPage
	if result(t, srv.as(srv.mine, "users.list", `{}`), &page); page.Total != 0 {
		t.Errorf("the list: %+v", page)
	}
}

// Without the part "user" a deletion that is partial is one that is done; with it the user is still listed.
func TestADeletionThatIsPartial(t *testing.T) {
	part := func(what, id string) string {
		return fmt.Sprintf(`{"kind":"partial","fields":{"what":%q,"id":%q,"detail":"x"}}`, what, id)
	}
	open := fmt.Sprintf(`{"kind":"open_session","fields":{"name":%q}}`, saraProfile)
	parts := func(resp v1.Response) (got []string) {
		for _, p := range resp.Partial {
			got = append(got, p.What)
		}
		return got
	}
	srv := newServer(t)
	params := fmt.Sprintf(`{"user":%q}`, srv.sara)
	for _, c := range []struct {
		records string
		want    []string
	}{
		{part("crl", srv.sara) + "," + part(partUser, srv.sara), []string{"crl", partUser}},
		{part("links", srv.sara) + "," + open + "," + part(partUser, srv.sara), []string{"links", partUser, partSession}},
		{part("links", srv.sara), []string{"links", partUser}},
		{part(partOutcome, "-"), []string{partOutcome}},
	} {
		srv.answer = doc("user delete", "partial", 3, "error", c.records)
		if resp := srv.as(srv.mine, "users.delete", params); resp.Status != v1.StatusPartial || !slices.Equal(parts(resp), c.want) {
			t.Errorf("%s: %+v, want %v", c.records, resp, c.want)
		}
	}
	srv.answer = doc("user delete", "failed", 1, "unavailable", `{"kind":"why","fields":{"word":"lost:`+saraProfile+`"}}`)
	refused(t, "a certificate that stands in the way", srv.as(srv.mine, "users.delete", params), "unavailable")

	srv.deleted(t, "ok", 0, "null", open)
	if resp := srv.as(srv.mine, "users.delete", params); resp.Status != v1.StatusPartial || !slices.Equal(parts(resp), []string{partSession}) {
		t.Errorf("with an open connection: %+v", resp)
	}
}
