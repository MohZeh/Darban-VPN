#!/usr/bin/env bash
# The ID of a client by its name, for the test suites (#110). A client made before v2.0, as the fixtures are, has its
# name as its ID. A new one has a random ID, and its name only in its record. A suite sources this file and sets:
#   CN_OF_CORE    darban-core
#   CN_OF_LEDGER  the folder of the client records (/var/lib/darban/clients on a server)
#   CN_OF_PKI     the PKI (/root/pki on a server)
# tests/run-tty-tests.py has the same in Python: cn_of.

cn_of() {
    # cn_of <name>: the ID of the client called <name>. Without a record of that name, the name itself, the ID of a
    # client made before v2.0. With several, made again under one name, the one whose certificate is still issued.
    # Fails, saying so, when that is not one.
    local name=$1 id found='' count=0
    local -a ids=()
    mapfile -t ids < <("${CN_OF_CORE:-/usr/local/lib/darban/darban-core}" ledger client find \
        --dir "${CN_OF_LEDGER:-/var/lib/darban/clients}" --name "$name" 2>/dev/null | awk -F '\t' '$1 == "id" {print $2}')
    if (( ${#ids[@]} == 0 )); then printf '%s\n' "$name"; return 0; fi
    if (( ${#ids[@]} == 1 )); then printf '%s\n' "${ids[0]}"; return 0; fi
    for id in "${ids[@]}"; do
        if [[ -e ${CN_OF_PKI:-/root/pki}/issued/$id.crt ]]; then found=$id; count=$((count + 1)); fi
    done
    if (( count == 1 )); then printf '%s\n' "$found"; return 0; fi
    printf 'cn_of: %s clients are called %s, and %s of them have a certificate issued\n' "${#ids[@]}" "$name" "$count" >&2
    return 1
}
