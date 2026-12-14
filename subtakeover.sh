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
#
#   TWO WAYS TO RUN IT:
#
#   1) Interactive mode (just run it with no flags) - it will ask you
#      whether you want to scan a single target or a file/folder, and
#      you can point it at a path ANYWHERE on disk - no need to move
#      your subdomains.txt into this script's folder.
#
#        ./subtakeover.sh
#
#   2) Flag mode (for scripting / CI / piping into other tools):
#
#        ./subtakeover.sh -d example.com
#        ./subtakeover.sh -l /full/or/relative/path/to/subdomains.txt
#        ./subtakeover.sh -l subdomains.txt -o out.txt -t 20 -v
#
#   Dependencies: bash, dig (or host), curl. Optional: xargs for speed.
#
# ---------------------------------------------------------------------------

set -uo pipefail

# ----------------------------- version / update source -----------------------
VERSION="1.3.0"
UPDATE_URL="https://raw.githubusercontent.com/Rishurana2867/subtakeover/main/subtakeover.sh"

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
SAFE="\033[1;32m"
BOLD="\033[1m"
DIM="\033[2m"
RESET="\033[0m"

# Tracks whether the most recent check_host call (direct, non-xargs call only —
# i.e. single-domain mode) found anything. Used to print an explicit
# NOT VULNERABLE line when nothing matched.
LAST_MATCHED=0

# ----------------------------- usage ----------------------------------------
usage() {
    cat <<EOF
subtakeover.sh v${VERSION} - Subdomain Takeover Scanner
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

Examples:
  $0 -d test.example.com
  $0 -l ~/recon/targets/subdomains.txt -o takeover-results.txt -t 20 -v
  $0 -u
EOF
    exit 1
}

# ----------------------------- self-update ------------------------------------
# Downloads the latest subtakeover.sh from the GitHub repo and replaces this
# file in place, preserving its executable permission. Keeps a one-step backup
# (subtakeover.sh.bak) in case the update needs to be rolled back.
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
# Only parse flags if at least one was actually passed. Zero args -> interactive mode.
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
    else
        echo "[!] Neither 'dig' nor 'host' found. Please install dnsutils/bind-tools." >&2
        exit 1
    fi
fi

# ----------------------------- fingerprint database --------------------------
# Format per line:  "cname_pattern|body_or_header_fingerprint|service_name"
# Pattern matching is case-insensitive substring matching.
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
    local level="$1"; shift
    local msg="$*"
    local line
    case "$level" in
        VULN) line=$(printf "${VULN}${BOLD}[VULNERABLE - SUBDOMAIN TAKEOVER]${RESET} %s" "$msg") ;;
        WARN) line=$(printf "${WARN}${BOLD}[CHECK - VERIFY MANUALLY]${RESET} %s" "$msg") ;;
        OK)   line=$(printf "${OK}[OK]${RESET} %s" "$msg") ;;
        SAFE) line=$(printf "${SAFE}${BOLD}[NOT VULNERABLE - NO TAKEOVER FOUND]${RESET} %s" "$msg") ;;
        *)    line=$(printf "[*] %s" "$msg") ;;
    esac
    echo -e "$line"
    if [[ -n "$OUTPUT_FILE" ]]; then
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

    if [[ "$matched" -eq 0 && "$VERBOSE" -eq 1 ]]; then
        log OK "$host -> CNAME: ${cname:-none} | IP: ${ip:-unresolved} | no known takeover fingerprint matched"
    fi

    LAST_MATCHED="$matched"
}

export -f check_host get_cname resolves_ip log
export RESOLVER TIMEOUT OUTPUT_FILE VERBOSE INSECURE_CURL BANNER OK WARN VULN RESET

print_banner() {
    echo -e "${BANNER}"
    echo "   ████████╗ █████╗ ██╗  ██╗███████╗ ██████╗ ██╗   ██╗███████╗██████╗ "
    echo "   ╚══██╔══╝██╔══██╗██║ ██╔╝██╔════╝██╔═══██╗██║   ██║██╔════╝██╔══██╗"
    echo "      ██║   ███████║█████╔╝ █████╗  ██║   ██║██║   ██║█████╗  ██████╔╝"
    echo "      ██║   ██╔══██║██╔═██╗ ██╔══╝  ██║   ██║╚██╗ ██╔╝██╔══╝  ██╔══██╗"
    echo "      ██║   ██║  ██║██║  ██╗███████╗╚██████╔╝ ╚████╔╝ ███████╗██║  ██║"
    echo "      ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚═════╝   ╚═══╝  ╚══════╝╚═╝  ╚═╝"
    echo ""
    echo "   Subdomain Takeover Scanner — v${VERSION}"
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
            INPUT_FILE="${INPUT_FILE/#\~/$HOME}"   # expand leading ~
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

START_TIME=$(date +%s)

if [[ -n "$SINGLE_DOMAIN" ]]; then
    echo "[*] Scanning single host: $SINGLE_DOMAIN"
    check_host "$SINGLE_DOMAIN"
    if [[ "$LAST_MATCHED" -eq 0 ]]; then
        log SAFE "$SINGLE_DOMAIN -> No dangling CNAME or known takeover fingerprint found. This target does not appear vulnerable to subdomain takeover."
    fi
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
