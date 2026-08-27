#!/bin/bash
#
# analyze_logs.sh - Web log analyzer with anomaly detection
#
# Parses access logs from Nginx, Apache, or any web server producing
# the common/combined log format, and flags SQLi, XSS, path traversal,
# and suspicious User-Agents through pattern matching. Exits with code
# 2 when security alerts are triggered so the script can be chained
# into cron jobs, CI/CD pipelines, or SIEM ingestion workflows.
#
# Author: Sebastián Rivera Valencia
#
# Usage:
#   ./analyze_logs.sh [logfile]
#   ./analyze_logs.sh /var/log/nginx/access.log
#
# Expected log format examples:
#   Nginx combined:
#     127.0.0.1 - - [01/Jan/2026:00:00:00 +0000] "GET /path HTTP/1.1" 200 512 "-" "Mozilla/5.0"
#   Apache combined:
#     127.0.0.1 - user [01/Jan/2026:00:00:00 +0000] "GET /path HTTP/1.1" 200 512 "-" "Mozilla/5.0"
#

# ----------------------------------------
# CONFIGURATION
# ----------------------------------------
LOG_FILE="${1:-access.log}"
BRUTE_FORCE_THRESHOLD=10   # 401/403 responses from the same IP
SQLI_ALERT_THRESHOLD=3
XSS_ALERT_THRESHOLD=3
PATH_TRAVERSAL_THRESHOLD=2

# ANSI colour codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
BOLD='\033[1m'
NC='\033[0m'

# ----------------------------------------
# PRE-FLIGHT CHECKS
# ----------------------------------------
if [ ! -f "$LOG_FILE" ]; then
    echo -e "${RED}[-] Log file not found: $LOG_FILE${NC}"
    echo "Usage: $0 [logfile]"
    exit 1
fi

TOTAL_EVENTS=$(wc -l < "$LOG_FILE")
if [ "$TOTAL_EVENTS" -eq 0 ]; then
    echo -e "${YELLOW}[!] Log file is empty.${NC}"
    exit 0
fi

# ----------------------------------------
# BANNER
# ----------------------------------------
echo -e "${CYAN}============================================================${NC}"
echo -e "${CYAN}   Web Log Anomaly Detector v1.0${NC}"
echo -e "${CYAN}   File:    $LOG_FILE${NC}"
echo -e "${CYAN}   Lines:   $TOTAL_EVENTS${NC}"
echo -e "${CYAN}   Date:    $(date '+%Y-%m-%d %H:%M:%S')${NC}"
echo -e "${CYAN}============================================================${NC}"

# ----------------------------------------
# 1. HTTP STATUS BREAKDOWN
# ----------------------------------------
echo -e "\n${BOLD}[1] HTTP Status Code Distribution${NC}"
echo "------------------------------------------------------------"
awk '{
    for (i=1; i<=NF; i++) {
        if ($i ~ /^"[A-Z]+$/ && $(i+1) ~ /HTTP/) {
            print $(i+3)
            break
        }
    }
}' "$LOG_FILE" | sort | uniq -c | sort -rn | head -10 \
    | awk '{ printf "  %-8s %s responses\n", $2, $1 }'

# ----------------------------------------
# 2. TOP SOURCE IPs
# ----------------------------------------
echo -e "\n${BOLD}[2] Top Source IPs${NC}"
echo "------------------------------------------------------------"
awk '{print $1}' "$LOG_FILE" | sort | uniq -c | sort -rn | head -10 \
    | awk '{ printf "  %-20s %s requests\n", $2, $1 }'

# ----------------------------------------
# 3. BRUTE-FORCE DETECTION (repeated 401/403 responses per IP)
# ----------------------------------------
echo -e "\n${BOLD}[3] Brute-Force Detection${NC}"
echo "------------------------------------------------------------"
BRUTE_RESULTS=$(awk '$9 == 401 || $9 == 403 {print $1}' "$LOG_FILE" \
    | sort | uniq -c | sort -rn \
    | awk -v t="$BRUTE_FORCE_THRESHOLD" '$1 > t')

if [ -z "$BRUTE_RESULTS" ]; then
    echo -e "  ${GREEN}[OK] No brute-force activity above threshold (>${BRUTE_FORCE_THRESHOLD} auth failures)${NC}"
else
    echo -e "  ${RED}[ALERT] Possible brute-force attempts detected:${NC}"
    echo "$BRUTE_RESULTS" | awk '{ printf "    %-20s %s auth failures\n", $2, $1 }'
fi

# ----------------------------------------
# 4. SQL INJECTION PATTERNS
# ----------------------------------------
echo -e "\n${BOLD}[4] SQL Injection Detection${NC}"
echo "------------------------------------------------------------"
# Patterns common to most SQLi payloads (case-insensitive).
SQLI_PATTERN="(%27|')|(\-\-)|(%23|#)|(union.+select)|(select.+from)|(or\s+1=1)|(or\s+'1'='1)|(sqlmap)|(sqlite_master)|(information_schema)"
SQLI_COUNT=$(grep -icE "$SQLI_PATTERN" "$LOG_FILE" 2>/dev/null || echo 0)

if [ "$SQLI_COUNT" -eq 0 ]; then
    echo -e "  ${GREEN}[OK] No SQL injection patterns detected${NC}"
elif [ "$SQLI_COUNT" -lt "$SQLI_ALERT_THRESHOLD" ]; then
    echo -e "  ${YELLOW}[WARN] $SQLI_COUNT SQLi pattern match(es) found (below alert threshold)${NC}"
else
    echo -e "  ${RED}[ALERT] $SQLI_COUNT SQL injection attempts detected${NC}"
    echo -e "  ${YELLOW}Sample offending requests (first 5):${NC}"
    grep -iE "$SQLI_PATTERN" "$LOG_FILE" | head -5 | sed 's/^/    /'
fi

# ----------------------------------------
# 5. XSS PATTERNS
# ----------------------------------------
echo -e "\n${BOLD}[5] Cross-Site Scripting Detection${NC}"
echo "------------------------------------------------------------"
XSS_PATTERN="(<script)|(%3Cscript)|(javascript:)|(onerror=)|(onload=)|(<img.+src=)|(<svg)|(alert\()|(document\.cookie)"
XSS_COUNT=$(grep -icE "$XSS_PATTERN" "$LOG_FILE" 2>/dev/null || echo 0)

if [ "$XSS_COUNT" -eq 0 ]; then
    echo -e "  ${GREEN}[OK] No XSS patterns detected${NC}"
elif [ "$XSS_COUNT" -lt "$XSS_ALERT_THRESHOLD" ]; then
    echo -e "  ${YELLOW}[WARN] $XSS_COUNT XSS pattern match(es) found (below alert threshold)${NC}"
else
    echo -e "  ${RED}[ALERT] $XSS_COUNT XSS attempts detected${NC}"
    echo -e "  ${YELLOW}Sample offending requests (first 5):${NC}"
    grep -iE "$XSS_PATTERN" "$LOG_FILE" | head -5 | sed 's/^/    /'
fi

# ----------------------------------------
# 6. PATH TRAVERSAL / LFI PATTERNS
# ----------------------------------------
echo -e "\n${BOLD}[6] Path Traversal / Local File Inclusion${NC}"
echo "------------------------------------------------------------"
LFI_PATTERN="(\.\./)|(\.\.%2f)|(%2e%2e/)|(/etc/passwd)|(/etc/shadow)|(boot\.ini)|(win\.ini)"
LFI_COUNT=$(grep -icE "$LFI_PATTERN" "$LOG_FILE" 2>/dev/null || echo 0)

if [ "$LFI_COUNT" -eq 0 ]; then
    echo -e "  ${GREEN}[OK] No path traversal patterns detected${NC}"
elif [ "$LFI_COUNT" -lt "$PATH_TRAVERSAL_THRESHOLD" ]; then
    echo -e "  ${YELLOW}[WARN] $LFI_COUNT path traversal attempt(s) found (below alert threshold)${NC}"
else
    echo -e "  ${RED}[ALERT] $LFI_COUNT path traversal / LFI attempts detected${NC}"
    grep -iE "$LFI_PATTERN" "$LOG_FILE" | head -5 | sed 's/^/    /'
fi

# ----------------------------------------
# 7. SUSPICIOUS USER-AGENTS
# ----------------------------------------
echo -e "\n${BOLD}[7] Suspicious User-Agents${NC}"
echo "------------------------------------------------------------"
UA_PATTERN="(sqlmap|nikto|nmap|masscan|acunetix|nessus|zap|w3af|dirbuster|gobuster|hydra|metasploit|python-requests|curl/|wget/|scanner)"
SUSPICIOUS_UA=$(grep -oiE "\"[^\"]*($UA_PATTERN)[^\"]*\"" "$LOG_FILE" 2>/dev/null \
    | sort -u | head -10)

if [ -z "$SUSPICIOUS_UA" ]; then
    echo -e "  ${GREEN}[OK] No automated tooling User-Agents detected${NC}"
else
    echo -e "  ${RED}[ALERT] Automated tools detected:${NC}"
    echo "$SUSPICIOUS_UA" | sed 's/^/    /'
fi

# ----------------------------------------
# 8. FINAL SUMMARY
# ----------------------------------------
echo -e "\n${CYAN}============================================================${NC}"
echo -e "${CYAN}   ANALYSIS SUMMARY${NC}"
echo -e "${CYAN}============================================================${NC}"

TOTAL_ALERTS=0
[ -n "$BRUTE_RESULTS" ] && TOTAL_ALERTS=$((TOTAL_ALERTS + 1))
[ "$SQLI_COUNT" -ge "$SQLI_ALERT_THRESHOLD" ] && TOTAL_ALERTS=$((TOTAL_ALERTS + 1))
[ "$XSS_COUNT" -ge "$XSS_ALERT_THRESHOLD" ] && TOTAL_ALERTS=$((TOTAL_ALERTS + 1))
[ "$LFI_COUNT" -ge "$PATH_TRAVERSAL_THRESHOLD" ] && TOTAL_ALERTS=$((TOTAL_ALERTS + 1))
[ -n "$SUSPICIOUS_UA" ] && TOTAL_ALERTS=$((TOTAL_ALERTS + 1))

echo "  Total lines analysed:       $TOTAL_EVENTS"
echo "  SQL injection matches:      $SQLI_COUNT"
echo "  XSS matches:                $XSS_COUNT"
echo "  Path traversal matches:     $LFI_COUNT"
echo "  Active security alerts:     $TOTAL_ALERTS"

if [ "$TOTAL_ALERTS" -gt 0 ]; then
    echo -e "\n  ${RED}${BOLD}SECURITY STATUS: ALERT - review findings above${NC}"
    exit 2
else
    echo -e "\n  ${GREEN}${BOLD}SECURITY STATUS: CLEAN${NC}"
    exit 0
fi
