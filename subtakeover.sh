#!/usr/bin/env bash
#
# subtakeover.sh - Subdomain Takeover Triage Scanner
#
#   ████████╗ █████╗ ██╗  ██╗███████╗ ██████╗ ██╗   ██╗███████╗██████╗
#   ╚══██╔══╝██╔══██╗██║ ██╔╝██╔════╝██╔═══██╗██║   ██║██╔════╝██╔══██╗
#      ██║   ███████║█████╔╝ █████╗  ██║   ██║██║   ██║█████╗  ██████╔╝
#      ██║   ██╔══██║██╔═██╗ ██╔══╝  ██║   ██║╚██╗ ██╔╝██╔══╝  ██╔══██╗
#      ██║   ██║  ██║██║  ██╗███████╗╚██████╔╝ ╚████╔╝ ███████╗██║  ██║
#      ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚═════╝   ╚═══╝  ╚══════╝╚═╝  ╚═╝
#
#   This tool is being created by Rishu Rana
#   Twitter/X : @Rishurana2867
#   LinkedIn  : linkedin.com/in/rishurana2867
#   GitHub    : github.com/Rishurana2867
#
#   A lightweight, dependency-light subdomain takeover TRIAGE tool.
#   It surfaces candidates; it does not prove exploitability. Always verify
#   manually and only test targets you are authorised to test.
#
#   v1.4.0 changes:
#     - No more green "NOT VULNERABLE". A host that matches nothing is now
#       reported as "NO KNOWN FINGERPRINT" (neutral) - the scan only knows that
#       nothing in its fingerprint list matched, not that the host is safe.
#     - Dangling NS detection. For every NS record on a host:
#         * NS hostname returns NXDOMAIN and its registrable parent domain is
#           also unregistered (NXDOMAIN)  -> CRITICAL (priority 1): whole
#           delegated zone may be takeable by registering that domain.
#         * NS hostname NXDOMAIN but parent domain is registered -> LOW
#           (priority 3): usually a stale record.
#         * Nameserver resolves but does not answer authoritatively for the
#           zone (lame delegation) -> LOW (priority 3): often a leftover or
#           misconfigured server; check if the provider lets you claim the zone.
#     - Findings are collected and printed at the end sorted by priority.
#     - Fixed the CloudFront fingerprint (its '|' broke the field parser).
#
#   TWO WAYS TO RUN IT:
#
#   1) Interactive mode (no flags):   ./subtakeover.sh
#   2) Flag mode:
#        ./subtakeover.sh -d example.com
#        ./subtakeover.sh -l /path/to/subdomains.txt
#        ./subtakeover.sh -l subdomains.txt -o out.txt -t 20 -v
#
#   Dependencies: bash, dig (or host - but NS checks need dig), curl.
#
# ---------------------------------------------------------------------------

set -uo pipefail

# ----------------------------- version / update source -----------------------
VERSION="1.4.0"
UPDATE_URL="https://raw.githubusercontent.com/Rishurana2867/subtakeover/main/subtakeover.sh"

# ----------------------------- defaults -------------------------------------
INPUT_FILE=""
SINGLE_DOMAIN=""
OUTPUT_FILE=""
THREADS=10
TIMEOUT=8
VERBOSE=0
INSECURE_CURL="-k"
FINDINGS_FILE=""

BANNER="\033[1;36m"
OK="\033[1;32m"
WARN="\033[1;33m"
VULN="\033[1;31m"
NOFP="\033[1;34m"
LOWC="\033[0;33m"
BOLD="\033[1m"
DIM="\033[2m"
RESET="\033[0m"

LAST_MATCHED=0

# ----------------------------- usage ----------------------------------------
usage() {
    cat <<EOF
subtakeover.sh v${VERSION} - Subdomain Takeover Triage Scanner
Created by Rishu Rana (@Rishurana2867 on Twitter/X, linkedin.com/in/rishurana2867)

Run with no arguments for interactive mode (recommended):
  $0

Or use flags directly for scripting:
  $0 -d <domain>            Scan a single host
  $0 -l <file>               Scan every host listed in <file> (any path, one per line)

Options:
  -d <domain>     Single domain/subdomain to check
  -l <file>       Path to a file containing a list of subdomains (one per line)
  -o <file>       Write results to <file> as well as stdout
  -t <n>          Number of parallel workers (default: 10)
  -T <n>          Per-host network timeout in seconds (default: 8)
  -v              Verbose mode (show CNAME + reason for every host, not just hits)
  -u              Update this script to the latest version from GitHub
  -V              Show version and exit
  -h              Show this help message

Result states:
  CRITICAL   Dangling NS whose parent domain looks registrable (priority 1)
  VULNERABLE CNAME + response body both match a known fingerprint
  CHECK      Needs manual verification (CNAME match w/o body, etc.)
  LOW        Stale NS record / lame delegation - often just a leftover
  NO KNOWN FINGERPRINT   Nothing matched. NOT a guarantee the host is safe.

Examples:
  $0 -d test.example.com
  $0 -l ~/recon/targets/subdomains.txt -o takeover-results.txt -t 20 -v
  $0 -u
EOF
    exit 1
}

# ----------------------------- self-update ------------------------------------
update_self() {
    echo -e "${BANNER}[*] Checking for the latest version of subtakeover.sh...${RESET}"

    if ! command -v curl >/dev/null 2>&1; then
        echo "[!] 'curl' is required to self-update but was not found." >&2
        exit 1
    fi

    local script_path
    script_path="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"

    local tmp_new
    tmp_new="$(mktemp)"

    if ! curl -fsSL "$UPDATE_URL" -o "$tmp_new"; then
        echo "[!] Update failed — could not download from:" >&2
        echo "    $UPDATE_URL" >&2
        echo "    Check your internet connection or update the URL if the repo moved." >&2
        rm -f "$tmp_new"
        exit 1
    fi

    if [[ ! -s "$tmp_new" ]]; then
        echo "[!] Update failed — downloaded file was empty." >&2
        rm -f "$tmp_new"
        exit 1
    fi

    local remote_version
    remote_version=$(grep -m1 '^VERSION=' "$tmp_new" | cut -d'"' -f2)

    if [[ -n "$remote_version" && "$remote_version" == "$VERSION" ]]; then
        echo -e "${OK}[OK] You're already on the latest version (v${VERSION}).${RESET}"
        rm -f "$tmp_new"
        exit 0
    fi

    cp -f "$script_path" "${script_path}.bak" 2>/dev/null || true
    chmod +x "$tmp_new"
    mv "$tmp_new" "$script_path"

    echo -e "${OK}[OK] Updated: v${VERSION} -> v${remote_version:-unknown}${RESET}"
    echo "[*] Previous version backed up to: ${script_path}.bak"
    echo "[*] Run the script again to use the new version."
    exit 0
}

# ----------------------------- arg parsing -----------------------------------
if [[ $# -gt 0 ]]; then
    while getopts "d:l:o:t:T:vuVh" opt; do
        case "$opt" in
            d) SINGLE_DOMAIN="$OPTARG" ;;
            l) INPUT_FILE="$OPTARG" ;;
            o) OUTPUT_FILE="$OPTARG" ;;
            t) THREADS="$OPTARG" ;;
            T) TIMEOUT="$OPTARG" ;;
            v) VERBOSE=1 ;;
            u) update_self ;;
            V) echo "subtakeover.sh v${VERSION}"; exit 0 ;;
            h) usage ;;
            *) usage ;;
        esac
    done
fi

# ----------------------------- dependency check ------------------------------
for bin in curl; do
    if ! command -v "$bin" >/dev/null 2>&1; then
        echo "[!] Required tool '$bin' not found in PATH." >&2
        exit 1
    fi
done

RESOLVER="dig"
if ! command -v dig >/dev/null 2>&1; then
    if command -v host >/dev/null 2>&1; then
        RESOLVER="host"
        echo "[!] 'dig' not found - falling back to 'host'. Dangling NS checks will be skipped." >&2
    else
        echo "[!] Neither 'dig' nor 'host' found. Please install dnsutils/bind-tools." >&2
        exit 1
    fi
fi

# ----------------------------- fingerprint database --------------------------
# Format per line:  "cname_pattern|body_or_header_fingerprint|service_name"
# NOTE: the body fingerprint must not contain a literal '|'.
FINGERPRINTS=(
"github.io|There isn't a GitHub Pages site here|GitHub Pages"
"herokuapp.com|No such app|Heroku"
"herokudns.com|No such app|Heroku (herokudns)"
"s3.amazonaws.com|NoSuchBucket|Amazon S3"
"s3-website|NoSuchBucket|Amazon S3 (website endpoint)"
"azurewebsites.net|404 Web Site not found|Azure Web Apps"
"cloudapp.net|404 Web Site not found|Azure Cloud Service"
"blob.core.windows.net|BlobNotFound|Azure Blob Storage"
"trafficmanager.net|Error 404|Azure Traffic Manager"
"cloudfront.net|The request could not be satisfied|Amazon CloudFront"
"fastly.net|Fastly error: unknown domain|Fastly"
"pantheonsite.io|The gods are wise|Pantheon"
"wordpress.com|Do you want to register|WordPress.com"
"tumblr.com|Whatever you were looking for doesn't currently exist|Tumblr"
"shopify.com|Sorry, this shop is currently unavailable|Shopify"
"zendesk.com|Help Center Closed|Zendesk"
"statuspage.io|Hmmm.*page doesn't exist|Statuspage.io"
"surge.sh|project not found|Surge.sh"
"bitbucket.io|Repository not found|Bitbucket Pages"
"ghost.io|The thing you were looking for is no longer here|Ghost"
"desk.com|Sorry, We Couldn't Find That Page|Desk.com"
"unbouncepages.com|The requested URL was not found on this server|Unbounce"
"webflow.io|The page you are looking for doesn't exist or has been moved|Webflow"
"intercom.help|This page is reserved for artistic dogs|Intercom"
"helpscoutdocs.com|No settings were found for this company|Help Scout"
"readme.io|Project doesnt exist.*yet|ReadMe.io"
"wpengine.com|The site you were looking for couldn't be found|WP Engine"
"netlify.app|Not Found - Request ID|Netlify"
"pages.github.com|There isn't a GitHub Pages site here|GitHub Pages (legacy)"
"teamwork.com|Oops - We didn't find your site|Teamwork"
"uservoice.com|This UserVoice subdomain is currently available|UserVoice"
"ngrok.io|Tunnel.*not found|Ngrok"
)

# ----------------------------- helpers ---------------------------------------
log() {
    local level="$1"; shift
    local msg="$*"
    local line
    case "$level" in
        CRIT) line=$(printf "${VULN}${BOLD}[CRITICAL - DANGLING NS, PARENT DOMAIN REGISTRABLE]${RESET} %s" "$msg") ;;
        VULN) line=$(printf "${VULN}${BOLD}[VULNERABLE - SUBDOMAIN TAKEOVER]${RESET} %s" "$msg") ;;
        WARN) line=$(printf "${WARN}${BOLD}[CHECK - VERIFY MANUALLY]${RESET} %s" "$msg") ;;
        LOW)  line=$(printf "${LOWC}${BOLD}[LOW - STALE NS / LAME DELEGATION]${RESET} %s" "$msg") ;;
        OK)   line=$(printf "${OK}[OK]${RESET} %s" "$msg") ;;
        NOFP) line=$(printf "${NOFP}${BOLD}[NO KNOWN FINGERPRINT]${RESET} %s" "$msg") ;;
        *)    line=$(printf "[*] %s" "$msg") ;;
    esac
    echo -e "$line"
    if [[ -n "$OUTPUT_FILE" ]]; then
        echo "[$level] $msg" | sed -E 's/\x1B\[[0-9;]*[a-zA-Z]//g' >> "$OUTPUT_FILE"
    fi
}

# Record a finding for the sorted end-of-scan summary.
# priority: 1 = critical, 2 = check/vulnerable, 3 = low
record_finding() {
    local prio="$1"; shift
    [[ -n "${FINDINGS_FILE:-}" ]] && printf '%s\t%s\n' "$prio" "$*" >> "$FINDINGS_FILE"
}

get_cname() {
    local host="$1"
    if [[ "$RESOLVER" == "dig" ]]; then
        dig +short +time="$TIMEOUT" +tries=1 CNAME "$host" 2>/dev/null | tr -d '\n'
    else
        host -W "$TIMEOUT" "$host" 2>/dev/null | grep "is an alias for" | awk '{print $NF}' | tr -d '\n'
    fi
}

resolves_ip() {
    local host="$1"
    if [[ "$RESOLVER" == "dig" ]]; then
        dig +short +time="$TIMEOUT" +tries=1 A "$host" 2>/dev/null
    else
        host -W "$TIMEOUT" "$host" 2>/dev/null | grep "has address" | awk '{print $NF}'
    fi
}

# ---- DNS status helper: prints NOERROR / NXDOMAIN / SERVFAIL / REFUSED / NOREPLY
dns_status() {
    local rtype="$1" name="$2" st
    st=$(dig +time="$TIMEOUT" +tries=1 +noall +comments "$name" "$rtype" 2>/dev/null \
         | grep -o 'status: [A-Z]*' | head -1 | awk '{print $2}')
    echo "${st:-NOREPLY}"
}

# ---- Heuristic registrable-domain extractor (no public suffix list needed).
# Handles the common 2nd-level ccTLD patterns (co.uk, com.au, co.in, ...).
# It is a heuristic: for exotic suffixes, verify the result manually.
registrable_domain() {
    local d="${1%.}"
    local IFS='.'
    local -a p
    read -ra p <<< "$d"
    local n=${#p[@]}
    if (( n <= 2 )); then echo "$d"; return; fi
    local sld="${p[n-2]}" tld="${p[n-1]}"
    if [[ ${#tld} -eq 2 && "$sld" =~ ^(co|com|org|net|gov|edu|ac|or|ne|go|gob|nom|ltd|plc|me|sch|mil|id)$ ]]; then
        echo "${p[n-3]}.${sld}.${tld}"
    else
        echo "${sld}.${tld}"
    fi
}

# ---- Dangling NS / lame delegation check.
# Sets NS_FOUND=1 if anything was reported.
check_ns() {
    local host="$1"
    NS_FOUND=0
    [[ "$RESOLVER" != "dig" ]] && return 0

    local ns_list
    ns_list=$(dig +short +time="$TIMEOUT" +tries=1 NS "$host" 2>/dev/null | sed 's/\.$//' | grep -v '^$')
    [[ -z "$ns_list" ]] && return 0

    local ns st parent pst ip out
    while read -r ns; do
        [[ -z "$ns" ]] && continue
        st=$(dns_status A "$ns")

        if [[ "$st" == "NXDOMAIN" ]]; then
            parent=$(registrable_domain "$ns")
            pst=$(dns_status SOA "$parent")
            if [[ "$pst" == "NXDOMAIN" ]]; then
                log CRIT "$host -> NS $ns returns NXDOMAIN and parent domain '$parent' is NXDOMAIN too (looks free to register). Registering it may let you take over the whole delegated zone. Confirm with whois/registrar before anything else."
                record_finding 1 "CRITICAL  $host -> NS $ns | parent '$parent' appears unregistered"
            else
                log LOW "$host -> NS $ns returns NXDOMAIN but parent domain '$parent' is registered (status: $pst). Likely a stale record, not directly takeable."
                record_finding 3 "LOW       $host -> NS $ns NXDOMAIN, parent '$parent' registered"
            fi
            NS_FOUND=1

        elif [[ "$st" == "NOERROR" ]]; then
            ip=$(dig +short +time="$TIMEOUT" +tries=1 A "$ns" 2>/dev/null | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -1)
            [[ -z "$ip" ]] && continue
            out=$(dig +time="$TIMEOUT" +tries=1 +norecurse +noall +comments @"$ip" SOA "$host" 2>/dev/null)
            if ! grep -q 'status: NOERROR' <<< "$out" || ! grep -qE 'flags:.* aa[ ;]' <<< "$out"; then
                log LOW "$host -> NS $ns ($ip) is not authoritative for the zone (lame delegation). Often a leftover or misconfigured server; check whether the DNS provider lets you claim the zone."
                record_finding 3 "LOW       $host -> NS $ns lame delegation"
                NS_FOUND=1
            fi
        fi
    done <<< "$ns_list"
}

check_host() {
    local host="$1"
    host="$(echo "$host" | xargs)"
    [[ -z "$host" ]] && return

    local cname
    cname=$(get_cname "$host")

    local ip
    ip=$(resolves_ip "$host")

    local body=""
    if command -v curl >/dev/null 2>&1; then
        body=$(curl -s $INSECURE_CURL --max-time "$TIMEOUT" -L "https://$host" 2>/dev/null)
        if [[ -z "$body" ]]; then
            body=$(curl -s $INSECURE_CURL --max-time "$TIMEOUT" -L "http://$host" 2>/dev/null)
        fi
    fi

    # Arrays cannot be exported to xargs subshells, so rebuild from the exported string.
    local -a FPS
    mapfile -t FPS <<< "$FINGERPRINTS_STR"

    local matched=0
    for fp in "${FPS[@]}"; do
        IFS='|' read -r cname_pat body_pat service <<< "$fp"

        local cname_hit=0
        local body_hit=0

        if [[ -n "$cname" ]] && echo "$cname" | grep -qiE "$cname_pat"; then
            cname_hit=1
        fi
        if [[ -n "$body" ]] && echo "$body" | grep -qiE "$body_pat"; then
            body_hit=1
        fi

        if [[ "$cname_hit" -eq 1 && "$body_hit" -eq 1 ]]; then
            log VULN "$host -> CNAME: ${cname:-none} -> matches [$service] fingerprint (CNAME + response body). Likely TAKEOVER-ABLE."
            record_finding 2 "VULNERABLE $host -> $cname [$service] (CNAME + body)"
            matched=1
        elif [[ "$cname_hit" -eq 1 && -z "$ip" ]]; then
            log WARN "$host -> CNAME: $cname points to [$service] but host does not resolve to an IP. Possible dangling record — verify manually."
            record_finding 2 "CHECK      $host -> $cname [$service] (no IP, possible dangling)"
            matched=1
        elif [[ "$cname_hit" -eq 1 ]]; then
            log WARN "$host -> CNAME: $cname matches [$service] pattern but response body didn't confirm. Review manually."
            record_finding 2 "CHECK      $host -> $cname [$service] (body not confirmed)"
            matched=1
        fi
    done

    # Dangling NS / lame delegation
    check_ns "$host"
    [[ "$NS_FOUND" -eq 1 ]] && matched=1

    if [[ "$matched" -eq 0 && "$VERBOSE" -eq 1 ]]; then
        log OK "$host -> CNAME: ${cname:-none} | IP: ${ip:-unresolved} | no known fingerprint matched (this is not a guarantee the host is safe)"
    fi

    LAST_MATCHED="$matched"
}

export -f check_host get_cname resolves_ip log record_finding dns_status registrable_domain check_ns
FINGERPRINTS_STR=$(printf '%s\n' "${FINGERPRINTS[@]}")
export FINGERPRINTS_STR
export RESOLVER TIMEOUT OUTPUT_FILE VERBOSE INSECURE_CURL BANNER OK WARN VULN NOFP LOWC BOLD DIM RESET FINDINGS_FILE

print_banner() {
    echo -e "${BANNER}"
    echo "   ████████╗ █████╗ ██╗  ██╗███████╗ ██████╗ ██╗   ██╗███████╗██████╗ "
    echo "   ╚══██╔══╝██╔══██╗██║ ██╔╝██╔════╝██╔═══██╗██║   ██║██╔════╝██╔══██╗"
    echo "      ██║   ███████║█████╔╝ █████╗  ██║   ██║██║   ██║█████╗  ██████╔╝"
    echo "      ██║   ██╔══██║██╔═██╗ ██╔══╝  ██║   ██║╚██╗ ██╔╝██╔══╝  ██╔══██╗"
    echo "      ██║   ██║  ██║██║  ██╗███████╗╚██████╔╝ ╚████╔╝ ███████╗██║  ██║"
    echo "      ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚═════╝   ╚═══╝  ╚══════╝╚═╝  ╚═╝"
    echo ""
    echo "   Subdomain Takeover Triage Scanner — v${VERSION}"
    echo "   Created by Rishu Rana"
    echo "   Twitter/X : @Rishurana2867"
    echo "   LinkedIn  : linkedin.com/in/rishurana2867"
    echo "   GitHub    : github.com/Rishurana2867"
    echo -e "${RESET}"
}

# ----------------------------- interactive mode -------------------------------
run_interactive() {
    print_banner
    echo -e "${BOLD}What do you want to scan?${RESET}"
    echo "  1) A single target (e.g. sub.example.com)"
    echo "  2) A file of subdomains (give the full path — it can live anywhere on disk)"
    echo "  3) Every .txt file inside a folder (batch mode)"
    echo ""
    local choice
    read -rp "Enter choice [1-3]: " choice

    case "$choice" in
        1)
            read -rp "Enter the target domain/subdomain: " SINGLE_DOMAIN
            ;;
        2)
            read -rp "Enter the full path to your subdomains file: " INPUT_FILE
            INPUT_FILE="${INPUT_FILE/#\~/$HOME}"
            if [[ ! -f "$INPUT_FILE" ]]; then
                local fname
                fname="$(basename "$INPUT_FILE")"
                echo -e "${WARN}[!] File not found: $INPUT_FILE${RESET}"
                echo -e "${DIM}    Not sure of the exact path? Find it with:${RESET}"
                echo -e "${DIM}      find ~ -type f -name \"$fname\" 2>/dev/null${RESET}"
                echo -e "${DIM}    That searches your whole home folder and prints the real path to paste in.${RESET}"
                exit 1
            fi
            ;;
        3)
            local folder
            read -rp "Enter the folder path to scan (all .txt files inside it): " folder
            folder="${folder/#\~/$HOME}"
            if [[ ! -d "$folder" ]]; then
                echo -e "${WARN}[!] Folder not found: $folder${RESET}"
                echo -e "${DIM}    Not sure of the exact path? Find it with:${RESET}"
                echo -e "${DIM}      find ~ -type d -name \"$(basename "$folder")\" 2>/dev/null${RESET}"
                exit 1
            fi
            local tmp_combined
            tmp_combined=$(mktemp)
            find "$folder" -maxdepth 1 -type f -name "*.txt" -exec cat {} + > "$tmp_combined"
            if [[ ! -s "$tmp_combined" ]]; then
                echo -e "${WARN}[!] No .txt files with content found in: $folder${RESET}"
                rm -f "$tmp_combined"
                exit 1
            fi
            INPUT_FILE="$tmp_combined"
            ;;
        *)
            echo "Invalid choice. Exiting."
            exit 1
            ;;
    esac

    echo ""
    echo -e "${DIM}Just give a plain file name (e.g. results.txt) — it will be saved in your home${RESET}"
    echo -e "${DIM}directory (~). If you type a full path instead, that path is used as-is.${RESET}"
    read -rp "Save results to a file? (file name, or press Enter to skip): " OUTPUT_FILE
    if [[ -n "$OUTPUT_FILE" ]]; then
        if [[ "$OUTPUT_FILE" == /* || "$OUTPUT_FILE" == ~* ]]; then
            OUTPUT_FILE="${OUTPUT_FILE/#\~/$HOME}"
        elif [[ "$OUTPUT_FILE" != */* ]]; then
            OUTPUT_FILE="$HOME/$OUTPUT_FILE"
        fi
    fi

    echo -e "${DIM}y = print every host checked, including clean ones. N = only print hits that need attention.${RESET}"
    read -rp "Verbose mode? Show every host, not just hits (y/N): " verbose_ans
    if [[ "$verbose_ans" =~ ^[Yy]$ ]]; then
        VERBOSE=1
    fi

    if [[ -n "$INPUT_FILE" ]]; then
        read -rp "Parallel workers [default 10]: " threads_ans
        THREADS="${threads_ans:-10}"
    fi

    echo ""
}

# ----------------------------- end-of-scan summary ----------------------------
print_summary() {
    [[ -z "${FINDINGS_FILE:-}" || ! -s "$FINDINGS_FILE" ]] && return
    local summary
    summary=$(sort -t$'\t' -k1,1n -s "$FINDINGS_FILE" | cut -f2-)
    echo ""
    echo -e "${BOLD}=== Findings sorted by priority (critical first) ===${RESET}"
    echo "$summary"
    if [[ -n "$OUTPUT_FILE" ]]; then
        {
            echo ""
            echo "=== Findings sorted by priority (critical first) ==="
            echo "$summary"
        } >> "$OUTPUT_FILE"
    fi
}

# ----------------------------- main -------------------------------------------
if [[ $# -eq 0 ]]; then
    run_interactive
else
    print_banner
fi

if [[ -z "$SINGLE_DOMAIN" && -z "$INPUT_FILE" ]]; then
    usage
fi

if [[ -n "$INPUT_FILE" && ! -f "$INPUT_FILE" ]]; then
    echo "[!] Input file not found: $INPUT_FILE" >&2
    echo "    Not sure of the exact path? Find it with:" >&2
    echo "      find ~ -type f -name \"$(basename "$INPUT_FILE")\" 2>/dev/null" >&2
    echo "    That searches your whole home folder and prints the real path to use." >&2
    exit 1
fi

if [[ -n "$OUTPUT_FILE" ]]; then
    : > "$OUTPUT_FILE"
fi

FINDINGS_FILE=$(mktemp)
export FINDINGS_FILE
trap 'rm -f "$FINDINGS_FILE"' EXIT

START_TIME=$(date +%s)

if [[ -n "$SINGLE_DOMAIN" ]]; then
    echo "[*] Scanning single host: $SINGLE_DOMAIN"
    check_host "$SINGLE_DOMAIN"
    if [[ "$LAST_MATCHED" -eq 0 ]]; then
        log NOFP "$SINGLE_DOMAIN -> None of the ${#FINGERPRINTS[@]} known fingerprints or NS checks matched. This does NOT mean the host is safe: a service outside the fingerprint list would look the same. Verify manually if the CNAME points to a third-party service."
    fi
elif [[ -n "$INPUT_FILE" ]]; then
    TOTAL=$(grep -cve '^\s*$' "$INPUT_FILE")
    echo "[*] Loaded $TOTAL hosts from $INPUT_FILE"
    echo "[*] Running with $THREADS parallel workers (timeout ${TIMEOUT}s per host)"
    echo "[*] Checks: ${#FINGERPRINTS[@]} CNAME/body fingerprints + dangling NS / lame delegation"
    echo ""

    if command -v xargs >/dev/null 2>&1; then
        grep -ve '^\s*$' "$INPUT_FILE" | xargs -P "$THREADS" -I {} bash -c 'check_host "$@"' _ {}
    else
        while IFS= read -r line; do
            check_host "$line"
        done < "$INPUT_FILE"
    fi
fi

END_TIME=$(date +%s)
ELAPSED=$((END_TIME - START_TIME))

print_summary

echo ""
echo "[*] Scan complete in ${ELAPSED}s."
echo "[*] Hosts with no hit are reported as 'no known fingerprint', not as 'safe'."
if [[ -n "$OUTPUT_FILE" ]]; then
    echo "[*] Results saved to: $OUTPUT_FILE"
fi
echo "[*] Tool by Rishu Rana — @Rishurana2867 (Twitter/X) — linkedin.com/in/rishurana2867"
