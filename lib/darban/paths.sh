#!/usr/bin/env bash
# The paths and constants of the manager, and the values it starts with. bin/darban sources it after lib/common.sh,
# whose DARBAN_LIB and DARBAN_SERVER_DIR it uses. The tests source a copy whose paths all point into a fake server.

DARBAN_REPO=MohZeh/Darban-VPN
DARBAN_URL=https://github.com/$DARBAN_REPO
DARBAN_EMAIL=zehtabex@gmail.com
BACKUP_ROOT=/var/backups/darban
SBIN_DIR=/usr/local/sbin
UNIT_DIR=/etc/systemd/system
LINK_DIR=$DARBAN_LINK_DIR
# The address of each link, and a link while it is being written: root's alone, apart from what the link service reads.
LINK_URL_DIR=$DARBAN_LINK_URLS
# Connection events: the script OpenVPN runs, its queue in a tmpfs of its own, and when each client was seen.
EVENT_SCRIPT=/usr/local/libexec/darban-ovpn-event
EVENT_DIR=/run/darban-events
LEDGER_DIR=/var/lib/darban/clients
# Encrypted backups of the CA, apart from the copies of the tool in $BACKUP_ROOT, which an update prunes. A restore
# that could not know later revocations leaves this mark until the owner acknowledges it.
PKI_BACKUP_DIR=/var/backups/darban-pki
PKI_BACKUPS_KEPT=14
# What a finished restore replaced is kept this long, and Diagnostics warn this many days before it goes (C.16.5).
PRE_RESTORE_KEEP_DAYS=30
PRE_RESTORE_WARN_DAYS=7
# A backup hook runs this long at most, then it is killed.
BACKUP_HOOK_SECONDS=120
# The only PATH a hook, and so each sender of backups, runs with.
BACKUP_HOOK_PATH=/usr/sbin:/usr/bin:/sbin:/bin
RESTORE_WARN=/var/lib/darban/restore-unverified
# The records of a restored server's clients that the backup did not have. Reported, never deleted.
RESTORE_EXTRAS=/var/lib/darban/restore-extras
# The ID of this server, 32 hexadecimal digits, which each backup's manifest records. darban-core backup pack makes
# it once, the first time a backup is made, and never replaces it.
SERVER_ID_FILE=/var/lib/darban/server-id
# The identity directory: the persons of the server, and their roles. Only darban-core persons reads
# and writes it (internal/identity); it is in each backup, as darban/identity.
IDENTITY_FILE=/var/lib/darban/identity.json
# The users and their profiles, a file for each user, and the plans: a client of the menu is a user with one profile.
# Only darban-core users reads and writes them (internal/users); they are in each backup, as users/.
USERS_DIR=/var/lib/darban/users
# What the users have used, a file for each user, beside the users: only darban-core users and backup read and write them
# (internal/usage). They are in each backup, as usage/.
USAGE_DIR=${USERS_DIR%/*}/usage
# What the kernel's counters said at the last look, in the tmpfs of the events: root's, and gone with a reboot as they are. Only
# darban-core users count writes it.
USAGE_METER=$EVENT_DIR/meter.json
# The folder of the watcher of the volumes: users.json, whom it watches, which darban-core users writes; check-now, a request for the
# five-minute check at once; and counters, the mark that the kernel's counters are loaded for the watcher alone.
WATCH_DIR=$DARBAN_WATCH_DIR
# The device of the VPN, as the kernel shows it.
VPN_DEVICE=/sys/class/net/tun0
# The users whose time was up at the last look, "<ID> <when it ended>" each, and those whose volume was used up, "<ID> volume
# <the volume>", so the audit log says it once for each end.
USERS_ENDED=${USERS_DIR%/*}/users-ended
# The events of the machine interface's events.since, beside the users: written by darban-core eventlog only.
EVENTLOG_DIR=${USERS_DIR%/*}/events
# The long-running jobs (G15): a file for each job, which only darban-core job reads and writes (internal/jobs).
JOBS_DIR=/var/lib/darban/jobs
# The opened backup the machine interface uploads for a restore, in memory: <ID>.part while it comes, <ID>.tar once it is
# whole. darban-core api writes it (internal/api/uploads.go); the restore job, the sweep and a reboot delete it.
RESTORE_UPLOADS=/run/darban-restore
# A change of settings that waits for its confirmation (G16): the plans, the pending change with the files it replaced,
# and the outcomes of the last changes (lib/darban/change.sh, docs/design/plan-apply-confirm.md).
CHANGE_DIR=/var/lib/darban/settings
# The keys a plan takes; the seconds a change waits for its confirmation, a plan stays good, and between two tries of a
# rollback that did not finish.
CHANGE_KEYS='port udp_port tcp_port protocol routing client_dns vpn_network data_ciphers keepalive verb tcp_mss port_share link_port server_address link_cert restart'
# The keys darban settings set takes: group 2 of the schema (internal/settings), applied at once without a plan (G17).
SETTINGS_SET_KEYS='download_ssh_host download_ssh_port download_ssh_user client_days link_hours user_ending_days user_volume_percent renew_remaining update_check countries country_direct blocked_addresses dns_server dns_upstream dns_tls dns_force dns_dnssec name_lists names_block names_allow'
CHANGE_WAIT=120
CHANGE_PLAN_LIFE=600
CHANGE_RETRY=30
# The lists of Settings > Blocked destinations: the ranges of each country, and of Iranian CDNs, made each day from
# public GeoIP data. A folder; darban-core geo adds the names of the files.
GEO_SOURCE=https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/release/
# Variables for the tests only (R18-16). Unset, they change nothing. Only root runs this tool, and sudo's env_reset
# drops them, so only a root shell that sets them itself can use them; that shell could change the files anyway.
#   DARBAN_TEST_RESTORE_FAIL=<step>             that restore step fails, as a full disk would
#   DARBAN_TEST_RESTORE_STOP=<rename>|after:<step>  the restore stops there, as a crash would
#   DARBAN_TEST_RESTORE_WAIT=<step>             the restore waits there, holding what it holds, until the file
#   DARBAN_TEST_RESTORE_WAIT_FILE=<file>          DARBAN_TEST_RESTORE_WAIT_FILE names is deleted
#   DARBAN_TEST_FAIL=save_config|dns_redirect|dns_push   that step fails once (saving the settings; the rules that send
#                                                 DNS here; server.conf with the DNS clients are told)
#   DARBAN_TEST_COPY_FAIL=write                 writing the copy for the SSH user fails at its first KiB, as a full disk would
#   DARBAN_TEST_HOME_COPY_HOOK=<command>        runs while that copy is made, to change its file under it
#   DARBAN_TEST_ACME_SERVER=<url>               acme.sh asks this ACME server, such as Pebble in Acceptance, instead
#   DARBAN_TEST_ACME_CA=<file>                    of Let's Encrypt, and trusts the HTTPS certificate in that file
#   DARBAN_TEST_CERT_GET_LIMIT=<seconds>        the job cert.get ends in this time instead of 300 seconds
#   DARBAN_TEST_CERT_INSTALL_NEED=<seconds>     cert.get installs a downloaded certbot only with this much time left
# scripts/check-modules.py checks that this list names every one the code reads.
# Each run of the worker takes at most this many events, or this many seconds; the path unit starts it again.
EVENT_MAX=500
EVENT_SECONDS=60
# How long the deletion of a user goes on revoking certificates before it publishes the CRL and says what is left: well
# within the 10 minutes a request of the machine interface may be pending.
REVOKE_SECONDS=300
# How long darban events waits for a worker already running: longer than one run takes, shorter than its unit allows.
EVENT_WORKER_WAIT=120
DEFAULT_CLIENT_DNS='1.1.1.1 9.9.9.9'
CONF_TEMP=''
OUT_DIR=/root/openvpn-clients
CONFIG_DIR=/etc/darban
DOMAIN_FILE=$CONFIG_DIR/domain
# The endpoint list of new profiles (lib/darban/clients.sh): without it, one direct row for each listener.
ENDPOINTS_FILE=$CONFIG_DIR/endpoints
UPDATE_CACHE=$CONFIG_DIR/.latest-version
# What "darban update list" says of that release: "<version> <its data format, 0 when it names none> <epoch it was published, 0
# when that is not known>".
UPDATE_DETAILS=$CONFIG_DIR/.latest-release
# After a failed check: "<epoch of the next try> <offline|limited|bad>". Gone once a check works again.
UPDATE_FAILED=$CONFIG_DIR/.update-check-failed
UPDATE_LOCK=$CONFIG_DIR/.update-check.lock
# Seconds between checks after one worked, and after one failed.
UPDATE_EVERY=3600
UPDATE_RETRY=600
LINK_ENV=$CONFIG_DIR/links.env
LINK_CERT=$CONFIG_DIR/link-cert.pem
LINK_KEY=$CONFIG_DIR/link-key.pem
# The ports a first link tries, in order. Uncommon on purpose: other programs, such as 3x-ui and Portainer,
# often take 443, 8443 and 9443, and a link would then block them while it lasts.
LINK_PORT_CHOICES='9347 9563 9741'
# Where a link certificate taken from another tool came from, so a renewal there reaches the links.
LINK_CERT_SOURCE=$CONFIG_DIR/link-cert.source
# The link port the firewall warning was last given for.
LINK_PORT_TOLD=$CONFIG_DIR/.link-port-told
LINK_MORE_LABEL='' LINK_MORE_NOTE=''
SYSTEM_CA_FILE=/etc/ssl/certs/ca-certificates.crt
# Where certbot, acme.sh and other programs such as 3x-ui and x-ui keep certificates.
CERT_SEARCH_DIRS='/etc/letsencrypt/live /root/cert /root/.acme.sh'
# Where certbot keeps the link certificate this tool gets. It can outlive a removal, for the next install.
LE_DIR=/etc/letsencrypt
# Each link certificate Let's Encrypt issued here, so the weekly limit is known before asking. Kept with it.
LINK_CERT_LOG=/var/lib/darban/link-certificates.log
# acme.sh, when this tool installed it for a server without snap: the program, its account and settings, the links'
# certificate it got, and a test certificate from Let's Encrypt's staging server apart from it. Remove everything
# takes the whole folder.
ACME_HOME=/var/lib/darban-acme
CONFIG_FILE=$CONFIG_DIR/config
# lib/common.sh reads the TCP MSS of the NAT rules from it.
DARBAN_CONFIG=$CONFIG_FILE
# Blocked destinations: what NAT loads (lib/common.sh reads it), and the folder of the last good list of each country,
# <code>.v4, with its date and size in <code>.info.
DARBAN_BLOCKED=$CONFIG_DIR/blocked.v4
GEO_DIR=$CONFIG_DIR/geo
# The routes that send those countries outside the tunnel; bin/darban-ovpn-event gives them at each connection, as
# OpenVPN's user, so they live beside server.conf, not in the folder only root can read. The small file is for
# OpenVPN 3 before 3.11.1, which refuses pushed options of more than 256 KiB; how much of each country the large one
# holds is in direct.info.
DIRECT_ROUTES=$DARBAN_SERVER_DIR/darban-direct.routes
DIRECT_ROUTES_SMALL=$DARBAN_SERVER_DIR/darban-direct-small.routes
DIRECT_INFO=$CONFIG_DIR/geo/direct.info
# The profiles of the users who are suspended or whose time is up, one for each line: bin/darban-ovpn-event refuses their connections, as OpenVPN's
# user, so it lives beside server.conf too.
DARBAN_DENIED=$DARBAN_SERVER_DIR/darban-denied
# Nine tenths of what OpenVPN 3 counts at most, 786432 bytes from 3.11.1 and 262144 before, so the other pushed
# options still fit.
DIRECT_BUDGET=707788
DIRECT_BUDGET_SMALL=235929
# The countries the menu offers by number; any other is typed as its two-letter code.
COUNTRY_CHOICES='ir af ru cn tr by tm'
COUNTRIES_MAX=10
# Settings > DNS on this server: Unbound answers clients on this server's VPN address, and asks the upstream DNS.
# The tool writes one file of its own there, and a drop-in that starts Unbound again when it stops; lib/common.sh
# reads the flag that sends clients' DNS to it.
UNBOUND_DIR=/etc/unbound/unbound.conf.d
UNBOUND_CONF=$UNBOUND_DIR/darban.conf
UNBOUND_DROPIN=$UNIT_DIR/unbound.service.d/darban.conf
# The root key of DNSSEC that Unbound reads and keeps up to date, and where the package dns-root-data has it.
UNBOUND_ROOT_KEY=/var/lib/unbound/root.key
DNS_ROOT_DATA=/usr/share/dns/root.key
DARBAN_DNS_REDIRECT=$CONFIG_DIR/dns-redirect
# The names Unbound refuses, as a zone of response policy, outside the folder Unbound reads as configuration.
UNBOUND_RPZ=/etc/unbound/darban.rpz
# The port of the upstream DNS that the daily check of Iranian sites abroad asks.
NAMES_DNS_PORT=53
NAMES_OWN_MAX=200
# The lines this tool added to server.conf for connection events, so their removal takes only those.
EVENT_LINES_FILE=$CONFIG_DIR/.event-lines
# The owner's age public key for backups, and the programs that get each new backup (v1.1 delivers them).
BACKUP_CONF=$CONFIG_DIR/backup.conf
BACKUP_HOOKS=$CONFIG_DIR/backup-hooks
# Sending the backups elsewhere (lib/darban/delivery.sh): the script the stubs in the hooks folder start, and its settings,
# which hold the secrets and are not part of backup.conf or of any backup.
BACKUP_SEND=/usr/local/libexec/darban-backup-send
BACKUP_SEND_CONF=$CONFIG_DIR/backup-send.conf
DELIVERY_SENDERS=(telegram email rclone)
# The second line of each stub of ours in the hooks folder begins so; it is how a stub of ours is told from a hook of the owner's.
DELIVERY_MARK='# Made by Darban: sends the newest backup to '
TLS_KEY=$DARBAN_SERVER_DIR/tls-crypt.key
DEFAULT_DATA_CIPHERS=AES-256-GCM:AES-128-GCM
PORT_BACKUPS_KEPT=5
# Both UDP and TCP in one OpenVPN needs this version or newer.
OPENVPN_BOTH_MIN=2.7.5
# port-share: OpenVPN hands a connection to its TCP port that is not OpenVPN to the link service, and writes a file
# here for each, named by the address the link service sees and holding the real one. In /run, made at boot by
# tmpfiles: OpenVPN's user writes it, the link service reads it, and nothing in it outlives a reboot.
PORT_SHARE_DIR=$DARBAN_SHARE_DIR
PORT_SHARE_TMPFILES=$DARBAN_SHARE_RULE
# The link service stays up while port-share is on, and starts again if it fails.
LINK_UNIT_DROPIN=$UNIT_DIR/darban-links.service.d/darban-port-share.conf
# The kernel's connection tracking table, which NAT uses; Diagnostics read how full it is.
CONNTRACK_DIR=/proc/sys/net/netfilter
# The same table's counters, one line per CPU in hex; the 11th column is the connections the kernel dropped.
CONNTRACK_STAT=/proc/net/stat/nf_conntrack
EXPIRY_WARN_DAYS=30
# Download hints; overridden by $CONFIG_FILE (see load_config). Empty host disables them.
DOWNLOAD_SSH_HOST=''
DOWNLOAD_SSH_PORT=22
DOWNLOAD_SSH_USER=root
# Days a new client certificate lasts; empty means the Easy-RSA default.
CLIENT_CERT_DAYS=''
# TCP port of temporary links; empty means the first free one is chosen when it is first needed.
LINK_PORT=''
# Hours a link, or a file kept on the server, lasts at most; empty means 24. The name stays from when it was for
# links only.
LINK_HOURS=''
# Days before the end of a user from which the overview lists them as needing attention; empty means 3.
USER_ENDING_DAYS=''
# Percent of their volume from which the overview lists a user as needing attention; empty means 90.
USER_VOLUME_PERCENT=''
RENEW_REMAINING=''
# Whether a new profile carries the identity of its share, so a connection with another copy of the same client
# does not end it. Off until OpenVPN Connect on every platform is shown to import such a profile.
SHARE_ID_IN_PROFILE=no
# The menu looks for a new release when it starts, at most once an hour; no turns that off.
UPDATE_CHECK=yes
# Blocked destinations: the countries whose ranges are blocked, as two-letter codes, and the owner's own ranges, each
# space separated. Before other countries came, BLOCK_IRAN=yes stood for the first, and is still read.
BLOCK_COUNTRIES=''
BLOCK_EXTRA=''
# Their sites outside the VPN: no, yes, or no-android, which gives the routes to every client but Android phones.
# IRAN_DIRECT is its older name, and is still read.
COUNTRY_DIRECT=no
# The owner's own list stays short enough to read in the menu.
BLOCK_EXTRA_MAX=200
# DNS on this server: on or off; the upstream DNS it asks, empty for the default; DNS over TLS to it; clients made to
# use it; and DNSSEC checked.
DNS_SERVER=no
DNS_UPSTREAM=''
DNS_TLS=no
DNS_FORCE=yes
DNS_DNSSEC=yes
# Blocked names: the lists on (abroad, ads, malware), and the owner's own names to block and to allow, space separated.
NAME_LISTS=''
NAMES_BLOCK=''
NAMES_ALLOW=''
# The largest TCP segment through the VPN, from Settings > Advanced; empty means the default of lib/common.sh. The
# NAT rules read it from the file themselves (darban_mss), so the installer and a restore take it too.
TCP_MSS=''
CONFIG_ISSUES=()
# The settings save_config writes, and each one's value as this process last read or wrote the file. A setting whose
# value in memory differs from it is one this process changed; every other one is read again from the file under the
# lock, since another session may have changed it meanwhile (config_reread).
CONFIG_KEYS='DOWNLOAD_SSH_HOST DOWNLOAD_SSH_PORT DOWNLOAD_SSH_USER CLIENT_CERT_DAYS LINK_PORT LINK_HOURS USER_ENDING_DAYS USER_VOLUME_PERCENT RENEW_REMAINING UPDATE_CHECK BLOCK_COUNTRIES BLOCK_EXTRA COUNTRY_DIRECT DNS_SERVER DNS_UPSTREAM DNS_TLS DNS_FORCE DNS_DNSSEC NAME_LISTS NAMES_BLOCK NAMES_ALLOW TCP_MSS'
declare -gA CONFIG_SEEN=()
CONFIG_READ=0
# 1 when darban-core could not judge the settings file: its values are not used, nothing is saved over it, and
# nothing is built from them (config_checked). CONFIG_WHY says so, for the caller's message.
CONFIG_UNCHECKED=0
CONFIG_WHY=''
# Normalized serial of the certificate OpenVPN serves; never listed, exported or revoked.
SERVER_SERIAL=''
USERS_FOLLOWED='' # what the last users_migrate said (lib/darban/clients.sh)
# Action subshell exit codes besides 0 (done), 1 (refused/failed, reason printed) and 130 (Ctrl+C).
RC_NO_PAUSE=10
RC_QUIT=12
# What an act_ function returns besides 0 (done) and 1 (failed, the reason printed); docs/design/actions-and-screens.md.
# A number never changes and is never reused. A screen turns each into what the menu did before.
ACT_INVALID=40
ACT_CONFLICT=41
ACT_NOT_FOUND=42
ACT_PARTIAL=43
ACT_UNAVAILABLE=44
# 45 and 46 were used between two releases and are retired: no other meaning is given to them.
# The service that asks has as many active users as it may, and a reference it used for another request (#134).
ACT_LIMIT=47
ACT_REFERENCE=48
ACTION_RC=0
ACTION_RAW_RC=0
# What darban user create gives the new user: the options of darban-core users create (a plan, or limits), which
# act_client_create checks before it issues a certificate. With CREATE_USER_STRICT a user that cannot be made is a
# partial result, not a warning. USER_MADE is the ID of the user users_add_client made.
CREATE_USER_OPTIONS=()
CREATE_USER_STRICT=0
# G23: act_user_addon. ADDON_CALLER is who asked (darban-core users --caller), "" for root; ADDON_DEFER, set by it
# for act_client_create, issues an add-on's profile without giving it to its user, and keeps the CA lock.
# ADDON_REFERENCE makes the add-on act once, "" for none. PROFILE_CALLER is who asked for act_profile_add.
ADDON_CALLER=''
ADDON_REFERENCE=''
PROFILE_CALLER=''
ADDON_DEFER=0
USER_MADE=''
# What revoke_preconditions read: the serial of the certificate file and the one the CA database lists.
REVOKE_SERIAL='' REVOKE_DB_SERIAL=''
# What client_index_options fills.
CLIENT_INDEX_OPTIONS=()
DARBAN_INT=0
SESSIONS_RESTARTED=0
ACTION_RUNNING=0
# Why this server cannot be managed right now; empty when it is healthy. Diagnostics and removal still work.
SERVER_PROBLEM=''
# 1 when setup left the checks from the CA key on to darban list, which has darban-core make the first (setup later).
SERVER_CHECK_LATER=0
CA_LOCKED=0
# Set once a client has been given a way to get its profile, so the tool can wait for its first connection.
SHARED=0
# What the scp and sftp commands should fetch; another SSH user than root gets a private copy of the file.
DOWNLOAD_FILE=''
HEALTH_BAD=0 HEALTH_WARN=0 HEALTH_OK=0
HEALTH_ENGINE=no HEALTH_LINKS=idle
HEALTH_PROBLEMS=()
HEALTH_GROUP=''
# Revoked clients are history: scr_list hides them unless LIST_ALL is set, and counts them in LIST_HIDDEN.
LIST_ALL=0
# darban list --json and darban status --json; the commands of lib/darban/cli.sh read their own --json (CLI_JSON).
LIST_JSON=0
CLI_JSON=0
# What darban settings fills (lib/darban/change.sh): JSON or text, the command, and the reason of a refusal.
SETTINGS_JSON=0
SETTINGS_COMMAND=''
CHANGE_WHY=''
CHANGE_WORK=''
CHANGE_RESEND=false
# The certificate of the link page is not for the new address of a plan; and the pairs of an apply that changes it: the one
# in use before, and the new one (change_cert_make).
CHANGE_CERT_MISMATCH=false
CHANGE_PAIR_OLD='' CHANGE_PAIR_NEW=''
LIST_HIDDEN=0
PROFILE_PASSWORD=''
# When the time of the user of a profile is up, set by profile_servable; empty when it has no end.
PROFILE_UNTIL=''
# The protocol a profile is shared for: auto, udp or tcp. Menu 5 asks only when the server listens on both.
PICKED_PROTOCOL=auto
CHOSEN=1
