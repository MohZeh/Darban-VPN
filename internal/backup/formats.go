package backup

import (
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/programs"
	"github.com/MohZeh/Darban-VPN/v2/internal/usage"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// DataFormat is the format of what this version keeps in /var/lib/darban: DARBAN_DATA_FORMAT of lib/common.sh, which
// a test reads. Any change of a store's format raises it, in the same change, with a row of formats (B5-07): a
// version that reads an older format must not be restored over the data, nor restore a backup of it.
const DataFormat = 7

// formats are the versions of the stores at each data format since the stores had versions. The last row is this
// version's: a test fails when a store's version is not the one it names. Format 3 was only ever written by builds
// between two releases: it had one more store, which #227 took out of the core (docs/design/core-boundary.md), so a
// backup of it is refused. Format 4 was only ever written by such builds too, and a backup of it is refused by the version
// of its users (#228). So was format 5, whose users named their program as owner and kept no references (#134). No number is used again.
//
// The programs (programs.json, #134) came with format 6, and their store is at version 1 since; a backup holds them from
// the part of #134 that added the member darban/programs. That raised no format: the data kept in /var/lib/darban did not
// change, and a build of format 6 from before the member refuses a backup that holds it as a whole, by the name of the
// member, which is in no closed list of it, and by the version in its manifest, an unknown key: it neither takes it
// wrongly nor loses it silently. A backup of that member's builds without programs is read by those builds as before.
//
// Format 7 came with the usage of the users (/var/lib/darban/usage, G21): a version before it does not know the store.
//
// The endpoints (/etc/darban/endpoints) are the member darban/endpoints since v2.0, by the same reasoning: a file of the
// settings, not of a store, that only a server with such a list has. An older version refuses the whole backup of one.
var formats = map[int]map[string]int{
	2: {"identity": 1, "users": 1},
	3: {"identity": 1, "users": 1, "credit": 1},
	4: {"identity": 1, "users": 1},
	5: {"identity": 1, "users": 2},
	6: {"identity": 1, "users": 3, "programs": 1},
	7: {"identity": 1, "users": 3, "programs": 1, "usage": 1},
}

// storeVersions are the versions of the stores this version writes.
func storeVersions() map[string]int {
	return map[string]int{"identity": identity.FormatVersion, "users": users.FormatVersion, "programs": programs.FormatVersion,
		"usage": usage.FormatVersion}
}
