#!/bin/bash
#
# analyze_logs.sh - Log analysis and anomaly detection for web applications
#
# Parses structured logfmt access logs to detect brute-force attempts,
# injection attacks, and suspicious User-Agents. Exits with code 2 when
# security alerts are triggered, making it suitable for CI/CD pipelines
# and scheduled monitoring (cron).
#
# Author: Sebastián Rivera Valencia
#
# Usage:
#   ./analyze_logs.sh [logfile]
#   ./analyze_logs.sh access.log
#

# ----------------------------------------
# CONFIGURATION
# ----------------------------------------
LOG_FILE="${1:-access.log}"
BRUTE_FORCE_THRESHOLD=5
SQLI_ALERT_THRESHOLD=3
XSS_ALERT_THRESHOLD=3

# ANSI colour codes for terminal output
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
echo -e "${CYAN}   Web Log Analyzer v1.0${NC}"
echo -e "${CYAN}   File:    $LOG_FILE${NC}"
echo -e "${CYAN}   Events:  $TOTAL_EVENTS${NC}"
echo -e "${CYAN}   Date:    $(date '+%Y-%m-%d %H:%M:%S')${NC}"
echo -e "${CYAN}============================================================${NC}"

# ----------------------------------------
# 1. EVENT TYPE BREAKDOWN
# ----------------------------------------
echo -e "\n${BOLD}[1] Event Type Breakdown${NC}"
echo "------------------------------------------------------------"
grep -oE 'event=[a-z_]+' "$LOG_FILE" \
    | sort | uniq -c | sort -rn \
    | awk '{ printf "  %-25s %s\n", $2, $1 }'

# ----------------------------------------
# 2. TOP SOURCE IPs
# ----------------------------------------
echo -e "\n${BOLD}[2] Top Source IPs${NC}"
echo "------------------------------------------------------------"
grep -oE 'ip=[^ ]+' "$LOG_FILE" \
    | sort | uniq -c | sort -rn | head -10 \
    | awk '{ printf "  %-25s %s requests\n", $2, $1 }'

# ----------------------------------------
# 3. BRUTE-FORCE DETECTION (login failures per IP)
# ----------------------------------------
echo -e "\n${BOLD}[3] Brute-Force Detection${NC}"
echo "------------------------------------------------------------"
BRUTE_RESULTS=$(grep 'event=login_failure' "$LOG_FILE" \
    | grep -oE 'ip=[^ ]+' \
    | sort | uniq -c | sort -rn \
    | awk -v t="$BRUTE_FORCE_THRESHOLD" '$1 > t')

if [ -z "$BRUTE_RESULTS" ]; then
    echo -e "  ${GREEN}[OK] No brute-force activity above threshold (>${BRUTE_FORCE_THRESHOLD} failures)${NC}"
else
    echo -e "  ${RED}[ALERT] Possible brute-force attempts detected:${NC}"
    echo "$BRUTE_RESULTS" | awk '{ printf "    %-25s %s failed logins\n", $2, $1 }'
fi

# ----------------------------------------
# 4. SQL INJECTION DETECTION
# ----------------------------------------
echo -e "\n${BOLD}[4] SQL Injection Detection${NC}"
echo "------------------------------------------------------------"
SQLI_COUNT=$(grep -c 'sqli_suspected=true' "$LOG_FILE")

if [ "$SQLI_COUNT" -eq 0 ]; then
    echo -e "  ${GREEN}[OK] No SQL injection attempts detected${NC}"
elif [ "$SQLI_COUNT" -lt "$SQLI_ALERT_THRESHOLD" ]; then
    echo -e "  ${YELLOW}[WARN] $SQLI_COUNT SQLi attempt(s) found (below alert threshold)${NC}"
else
    echo -e "  ${RED}[ALERT] $SQLI_COUNT SQL injection attempts detected${NC}"
    echo -e "  ${YELLOW}Unique payloads (first 5):${NC}"
    grep 'sqli_suspected=true' "$LOG_FILE" \
        | grep -oE 'attempted_user="[^"]*"' \
        | sort -u | head -5 \
        | sed 's/^/    /'
fi

# ----------------------------------------
# 5. STORED XSS DETECTION
# ----------------------------------------
echo -e "\n${BOLD}[5] Stored XSS Detection${NC}"
echo "------------------------------------------------------------"
XSS_COUNT=$(grep -c 'xss_suspected=true' "$LOG_FILE")

if [ "$XSS_COUNT" -eq 0 ]; then
    echo -e "  ${GREEN}[OK] No XSS payloads detected${NC}"
elif [ "$XSS_COUNT" -lt "$XSS_ALERT_THRESHOLD" ]; then
    echo -e "  ${YELLOW}[WARN] $XSS_COUNT XSS payload(s) found (below alert threshold)${NC}"
else
    echo -e "  ${RED}[ALERT] $XSS_COUNT Stored XSS attempts detected${NC}"
    echo -e "  ${YELLOW}Affected users (posting XSS):${NC}"
    grep 'xss_suspected=true' "$LOG_FILE" \
        | grep -oE 'user="[^"]*"' \
        | sort | uniq -c | sort -rn | head -5 \
        | awk '{ printf "    %-25s %s XSS posts\n", $2, $1 }'
fi

# ----------------------------------------
# 6. ANOMALOUS USER AGENTS
# ----------------------------------------
echo -e "\n${BOLD}[6] Suspicious User-Agents${NC}"
echo "------------------------------------------------------------"
SUSPICIOUS_UA=$(grep -oE 'ua="[^"]*"' "$LOG_FILE" \
    | sort -u \
    | grep -iE "(sqlmap|nikto|nmap|curl|python-requests|wget|burp|scanner|hydra)" \
    | head -10)

if [ -z "$SUSPICIOUS_UA" ]; then
    echo -e "  ${GREEN}[OK] No automated/scanner User-Agents detected${NC}"
else
    echo -e "  ${RED}[ALERT] Automated tools detected:${NC}"
    echo "$SUSPICIOUS_UA" | sed 's/^/    /'
fi

# ----------------------------------------
# 7. ADMIN LOGIN EVENTS
# ----------------------------------------
echo -e "\n${BOLD}[7] Privileged Access Events${NC}"
echo "------------------------------------------------------------"
ADMIN_LOGINS=$(grep -c 'event=login_success.*admin=true' "$LOG_FILE")

if [ "$ADMIN_LOGINS" -eq 0 ]; then
    echo -e "  ${GREEN}[OK] No admin logins recorded${NC}"
else
    echo -e "  ${YELLOW}[INFO] $ADMIN_LOGINS admin login(s) recorded${NC}"
    grep 'event=login_success.*admin=true' "$LOG_FILE" \
        | grep -oE 'ip=[^ ]+' \
        | sort | uniq -c | sort -rn | head -5 \
        | awk '{ printf "    %-25s %s logins\n", $2, $1 }'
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
[ -n "$SUSPICIOUS_UA" ] && TOTAL_ALERTS=$((TOTAL_ALERTS + 1))

echo "  Total events analysed:      $TOTAL_EVENTS"
echo "  SQL injection attempts:     $SQLI_COUNT"
echo "  Stored XSS attempts:        $XSS_COUNT"
echo "  Admin login events:         $ADMIN_LOGINS"
echo "  Active security alerts:     $TOTAL_ALERTS"

if [ "$TOTAL_ALERTS" -gt 0 ]; then
    echo -e "\n  ${RED}${BOLD}SECURITY STATUS: ALERT - review findings above${NC}"
    exit 2
else
    echo -e "\n  ${GREEN}${BOLD}SECURITY STATUS: CLEAN${NC}"
    exit 0
fi
