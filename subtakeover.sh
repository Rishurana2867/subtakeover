#!/usr/bin/env bash
#
# subtakeover.sh - Subdomain Takeover Scanner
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
#   A lightweight, dependency-light subdomain takeover scanner.
#   Give it a single domain or a file of subdomains and it will:
#     1. Resolve each host and pull its CNAME chain
#     2. Fetch the HTTP(S) response body/headers
#     3. Match both against a fingerprint database of services
#        known to be vulnerable to subdomain takeover
#     4. Flag anything that looks dangling / takeover-able
#
#   Usage:
#     ./subtakeover.sh -d example.com              # single domain
#     ./subtakeover.sh -l subdomains.txt           # file, one host per line
#     ./subtakeover.sh -l subdomains.txt -o out.txt -t 20 -v
#
#   Dependencies: bash, dig (or host), curl. Optional: parallel/xargs for speed.
#
# ---------------------------------------------------------------------------

set -uo pipefail

# ----------------------------- defaults -------------------------------------
INPUT_FILE=""
SINGLE_DOMAIN=""
OUTPUT_FILE=""
THREADS=10
TIMEOUT=8
VERBOSE=0
INSECURE_CURL="-k"

BANNER="\033[1;36m"
OK="\033[1;32m"
WARN="\033[1;33m"
VULN="\033[1;31m"
RESET="\033[0m"

# ----------------------------- usage ----------------------------------------
usage() {
    cat <<EOF
subtakeover.sh - Subdomain Takeover Scanner
Created by Rishu Rana (@Rishurana2867 on Twitter/X, linkedin.com/in/rishurana2867)

Usage:
  $0 -d <domain>            Scan a single host
  $0 -l <file>               Scan every host listed in <file> (one per line)

Options:
  -d <domain>     Single domain/subdomain to check
  -l <file>       File containing a list of subdomains (one per line)
  -o <file>       Write results to <file> as well as stdout
  -t <n>          Number of parallel workers (default: 10)
  -T <n>          Per-host network timeout in seconds (default: 8)
  -v              Verbose mode (show CNAME + reason for every host, not just hits)
  -h              Show this help message

Examples:
  $0 -d test.example.com
  $0 -l subdomains.txt -o takeover-results.txt -t 20 -v
EOF
    exit 1
}

# ----------------------------- arg parsing -----------------------------------
while getopts "d:l:o:t:T:vh" opt; do
    case "$opt" in
        d) SINGLE_DOMAIN="$OPTARG" ;;
        l) INPUT_FILE="$OPTARG" ;;
        o) OUTPUT_FILE="$OPTARG" ;;
        t) THREADS="$OPTARG" ;;
        T) TIMEOUT="$OPTARG" ;;
        v) VERBOSE=1 ;;
        h) usage ;;
        *) usage ;;
    esac
done

if [[ -z "$SINGLE_DOMAIN" && -z "$INPUT_FILE" ]]; then
    usage
fi

if [[ -n "$INPUT_FILE" && ! -f "$INPUT_FILE" ]]; then
    echo "[!] Input file not found: $INPUT_FILE" >&2
    exit 1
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
    else
        echo "[!] Neither 'dig' nor 'host' found. Please install dnsutils/bind-tools." >&2
        exit 1
    fi
fi

# ----------------------------- fingerprint database --------------------------
# Format per line:  "cname_pattern|body_or_header_fingerprint|service_name"
# Pattern matching is case-insensitive substring matching.
# This list covers the most common takeover-prone services; extend as needed.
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
"cloudfront.net|ERROR\|Bad Request|Amazon CloudFront"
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
    # $1 = level (INFO/VULN/WARN), $2 = message
    local level="$1"; shift
    local msg="$*"
    local line
    case "$level" in
        VULN) line=$(printf "${VULN}[VULNERABLE]${RESET} %s" "$msg") ;;
        WARN) line=$(printf "${WARN}[CHECK]${RESET} %s" "$msg") ;;
        OK)   line=$(printf "${OK}[OK]${RESET} %s" "$msg") ;;
        *)    line=$(printf "[*] %s" "$msg") ;;
    esac
    echo -e "$line"
    if [[ -n "$OUTPUT_FILE" ]]; then
        # strip color codes for the file
        echo "$msg" | sed -E 's/\x1B\[[0-9;]*[a-zA-Z]//g' >> "$OUTPUT_FILE"
    fi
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

check_host() {
    local host="$1"
    host="$(echo "$host" | xargs)"  # trim whitespace
    [[ -z "$host" ]] && return

    local cname
    cname=$(get_cname "$host")

    local ip
    ip=$(resolves_ip "$host")

    local body=""
    local headers=""
    if command -v curl >/dev/null 2>&1; then
        body=$(curl -s $INSECURE_CURL --max-time "$TIMEOUT" -L "https://$host" 2>/dev/null)
        if [[ -z "$body" ]]; then
            body=$(curl -s $INSECURE_CURL --max-time "$TIMEOUT" -L "http://$host" 2>/dev/null)
        fi
    fi

    local matched=0
    for fp in "${FINGERPRINTS[@]}"; do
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
            matched=1
        elif [[ "$cname_hit" -eq 1 && -z "$ip" ]]; then
            log WARN "$host -> CNAME: $cname points to [$service] but host does not resolve to an IP. Possible dangling record — verify manually."
            matched=1
        elif [[ "$cname_hit" -eq 1 ]]; then
            log WARN "$host -> CNAME: $cname matches [$service] pattern but response body didn't confirm. Review manually."
            matched=1
        fi
    done

    if [[ "$matched" -eq 0 ]]; then
        if [[ "$VERBOSE" -eq 1 ]]; then
            log OK "$host -> CNAME: ${cname:-none} | IP: ${ip:-unresolved} | no known takeover fingerprint matched"
        fi
    fi
}

export -f check_host get_cname resolves_ip log
export RESOLVER TIMEOUT OUTPUT_FILE VERBOSE INSECURE_CURL BANNER OK WARN VULN RESET
for i in "${!FINGERPRINTS[@]}"; do
    export "FP_$i=${FINGERPRINTS[$i]}"
done

# ----------------------------- banner -----------------------------------------
print_banner() {
    echo -e "${BANNER}"
    echo "   ████████╗ █████╗ ██╗  ██╗███████╗ ██████╗ ██╗   ██╗███████╗██████╗ "
    echo "   ╚══██╔══╝██╔══██╗██║ ██╔╝██╔════╝██╔═══██╗██║   ██║██╔════╝██╔══██╗"
    echo "      ██║   ███████║█████╔╝ █████╗  ██║   ██║██║   ██║█████╗  ██████╔╝"
    echo "      ██║   ██╔══██║██╔═██╗ ██╔══╝  ██║   ██║╚██╗ ██╔╝██╔══╝  ██╔══██╗"
    echo "      ██║   ██║  ██║██║  ██╗███████╗╚██████╔╝ ╚████╔╝ ███████╗██║  ██║"
    echo "      ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚═════╝   ╚═══╝  ╚══════╝╚═╝  ╚═╝"
    echo ""
    echo "   Subdomain Takeover Scanner"
    echo "   Created by Rishu Rana"
    echo "   Twitter/X : @Rishurana2867"
    echo "   LinkedIn  : linkedin.com/in/rishurana2867"
    echo "   GitHub    : github.com/Rishurana2867"
    echo -e "${RESET}"
}

# ----------------------------- main -------------------------------------------
print_banner

if [[ -n "$OUTPUT_FILE" ]]; then
    : > "$OUTPUT_FILE"
fi

START_TIME=$(date +%s)

if [[ -n "$SINGLE_DOMAIN" ]]; then
    echo "[*] Scanning single host: $SINGLE_DOMAIN"
    check_host "$SINGLE_DOMAIN"
elif [[ -n "$INPUT_FILE" ]]; then
    TOTAL=$(grep -cve '^\s*$' "$INPUT_FILE")
    echo "[*] Loaded $TOTAL hosts from $INPUT_FILE"
    echo "[*] Running with $THREADS parallel workers (timeout ${TIMEOUT}s per host)"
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

echo ""
echo "[*] Scan complete in ${ELAPSED}s."
if [[ -n "$OUTPUT_FILE" ]]; then
    echo "[*] Results saved to: $OUTPUT_FILE"
fi
echo "[*] Tool by Rishu Rana — @Rishurana2867 (Twitter/X) — linkedin.com/in/rishurana2867"
