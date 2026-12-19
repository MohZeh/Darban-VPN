//go:build linux

package linkd

import (
	"errors"
	"io/fs"
	"os"
	"sort"
	"strings"
)

// Links are the links of the folder dir that still work, the oldest first. They are read without the lock: darban
// writes a record whole, by a rename, and the record goes before the other files of its link. A folder that is not
// there has none.
func Links(dir string) ([]Link, error) {
	list, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return []Link{}, nil
	}
	if err != nil {
		return nil, err
	}
	s := newStore(dir, func(string, ...any) {})
	out := []Link{}
	for _, e := range list {
		key, ok := strings.CutSuffix(e.Name(), ".meta")
		if !ok || !tokenRE.MatchString(key) || !e.Type().IsRegular() {
			continue
		}
		if r := s.read(key); r != nil {
			l := Link{Key: key, Name: r.name, Created: r.created, Expires: r.expires}
			for _, f := range r.extra {
				if f.key == "transport" && (f.value == "udp" || f.value == "tcp") {
					l.Transport = f.value
				}
			}
			out = append(out, l)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Created != out[j].Created {
			return out[i].Created < out[j].Created
		}
		return out[i].Key < out[j].Key
	})
	return out, nil
}
