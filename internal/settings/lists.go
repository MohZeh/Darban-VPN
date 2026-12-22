package settings

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/api/v1"
)

// The name lists of DNS on this server: the three that are downloaded, by their names in NAME_LISTS, and the
// owner's own names, blocked and allowed, kept in the settings file.
var (
	DownloadedLists = []string{"abroad", "ads", "malware"}
	OwnLists        = []struct{ ID, File string }{{"names_block", "NAMES_BLOCK"}, {"names_allow", "NAMES_ALLOW"}}
)

// The kinds of a name list in dns.lists.
const (
	ListDownloaded = "downloaded"
	ListOwn        = "own"
)

// NameLists are the name lists with their size and their last refresh: for a downloaded list, the time its file of
// facts (names-<list>.info in geoDir, written by names_fetch) was written and the count it holds, or 0 and 0 when
// it was never downloaded; for the owner's own lists, the names in the settings file, and 0 as the time, since
// nothing refreshes them.
func NameLists(geoDir, configPath string) (*v1.NameLists, error) {
	cfg, err := Config(configPath)
	if err != nil {
		return nil, err
	}
	out := &v1.NameLists{Lists: []v1.NameList{}}
	for _, id := range DownloadedLists {
		l := v1.NameList{ID: id, Kind: ListDownloaded}
		path := filepath.Join(geoDir, "names-"+id+".info")
		info, err := os.Stat(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return nil, err
		default:
			text, err := readSmall(path)
			if err != nil {
				return nil, err
			}
			l.Refreshed = info.ModTime().Unix()
			for _, line := range strings.Split(text, "\n") {
				if f := strings.Fields(line); len(f) == 2 && f[0] == "names" {
					l.Size, _ = strconv.Atoi(f[1])
				}
			}
		}
		out.Lists = append(out.Lists, l)
	}
	for _, own := range OwnLists {
		out.Lists = append(out.Lists, v1.NameList{ID: own.ID, Kind: ListOwn, Size: len(Items(cfg[own.File]))})
	}
	return out, nil
}

// The most days a list in use may be old before darban status warns of it (blocked_health and names_health): both are
// updated by darban-geo.timer, a list of names less often.
const (
	countryListDays = 7
	nameListDays    = 14
)

// StaleList is a list in use that was not refreshed for too long: its ID in dns.lists, or its country, and the day of its
// last refresh, 0 when it was never there.
type StaleList struct {
	ID        string
	Refreshed int64
}

// StaleLists are the lists that the settings use now and that are too old at now, the countries first. A list whose facts
// cannot be read is in the error, and does not hide the others.
func StaleLists(geoDir, configPath string, now int64) ([]StaleList, error) {
	cfg, err := Config(configPath)
	if err != nil {
		return nil, err
	}
	var out []StaleList
	var failed []error
	look := func(id, file string, days int64) {
		at, err := refreshedOn(filepath.Join(geoDir, file))
		if err != nil {
			failed = append(failed, err)
		} else if (now-at)/86400 > days {
			out = append(out, StaleList{ID: id, Refreshed: at})
		}
	}
	for _, cc := range Items(cfg["BLOCK_COUNTRIES"]) {
		look(cc, cc+".info", countryListDays)
	}
	for _, id := range Items(cfg["NAME_LISTS"]) {
		look(id, "names-"+id+".info", nameListDays)
	}
	return out, errors.Join(failed...)
}

// refreshedOn is the day in the line "date YYYY-MM-DD" of a file of facts: 0 when the file or the line is not there, which
// darban status takes for a list as old as can be.
func refreshedOn(path string) (int64, error) {
	text, err := readSmall(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(text, "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "date" {
			day, err := time.Parse(time.DateOnly, f[1])
			if err != nil {
				return 0, err
			}
			return day.Unix(), nil
		}
	}
	return 0, nil
}
