package backup

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
)

// B5-07: each store's version is tied to the data format. A store's version that changes without a new data format,
// or a data format that lib/common.sh does not say, fails here.
func TestEveryStoreVersionIsTiedToTheDataFormat(t *testing.T) {
	latest := 0
	for f := range formats {
		latest = max(latest, f)
	}
	if latest != DataFormat {
		t.Errorf("the last row of formats is %d, and DataFormat is %d", latest, DataFormat)
	}
	if got := storeVersions(); !maps.Equal(got, formats[DataFormat]) {
		t.Errorf("the stores are at %v, and data format %d names %v: raise DataFormat and add a row", got, DataFormat,
			formats[DataFormat])
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "lib", "common.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^DARBAN_DATA_FORMAT=([0-9]+)$`).FindSubmatch(data)
	if m == nil || string(m[1]) != strconv.Itoa(DataFormat) {
		t.Errorf("lib/common.sh says %q, and DataFormat is %d", m, DataFormat)
	}
	// Stores.check refuses a backup of a store version this version does not write.
	for name, v := range storeVersions() {
		s := &Stores{}
		switch name {
		case "identity":
			s.Identity = v + 1
		case "users":
			s.Users = v + 1
		case "programs":
			s.Programs = v + 1
		case "usage":
			s.Usage = v + 1
		}
		if s.check() == nil {
			t.Errorf("a backup of %s at version %d is not refused", name, v+1)
		}
	}
}
