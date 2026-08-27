#!/bin/bash
#
# deploy.sh - Automated Docker deployment for containerised web applications
#
# Fully automates the container lifecycle: build, run, health-check,
# rollback, and teardown. Suitable as a local dev tool or the final
# stage of a CI/CD pipeline. Requires Docker and a Dockerfile in the
# current directory.
#
# Author: Sebastián Rivera Valencia
#
# Usage:
#   ./deploy.sh up       - Build and start the container
#   ./deploy.sh down     - Stop and remove the container
#   ./deploy.sh reset    - Tear down everything and rebuild fresh
#   ./deploy.sh status   - Show current container state
#   ./deploy.sh logs     - Tail the application logs
#

# ----------------------------------------
# CONFIGURATION
# ----------------------------------------
IMAGE_NAME="webapp:latest"
CONTAINER_NAME="webapp-container"
HOST_PORT=5050
CONTAINER_PORT=5050

# ANSI colour codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

# ----------------------------------------
# PRE-FLIGHT CHECKS
# ----------------------------------------
check_docker() {
    if ! command -v docker &> /dev/null; then
        echo -e "${RED}[-] Docker is not installed or not in PATH${NC}"
        exit 1
    fi
    if ! docker info &> /dev/null; then
        echo -e "${RED}[-] Docker daemon is not running. Please start Docker Desktop.${NC}"
        exit 1
    fi
}

check_port() {
    if netstat -ano 2>/dev/null | grep -q ":${HOST_PORT}.*LISTENING"; then
        echo -e "${YELLOW}[!] Port ${HOST_PORT} appears to be in use by another process${NC}"
        echo -e "${YELLOW}    Run './deploy.sh down' or stop the conflicting service${NC}"
        return 1
    fi
    return 0
}

# ----------------------------------------
# ACTIONS
# ----------------------------------------
action_up() {
    echo -e "${CYAN}[+] Building Docker image: ${IMAGE_NAME}${NC}"
    if ! docker build -t "${IMAGE_NAME}" . ; then
        echo -e "${RED}[-] Build failed. Aborting deployment.${NC}"
        exit 1
    fi

    if docker ps -a --format '{{.Names}}' | grep -q "^${CONTAINER_NAME}$"; then
        echo -e "${YELLOW}[!] Removing existing container '${CONTAINER_NAME}'${NC}"
        docker rm -f "${CONTAINER_NAME}" > /dev/null
    fi

    echo -e "${CYAN}[+] Starting container '${CONTAINER_NAME}' on port ${HOST_PORT}${NC}"
    if ! docker run -d \
        --name "${CONTAINER_NAME}" \
        -p ${HOST_PORT}:${CONTAINER_PORT} \
        --restart unless-stopped \
        "${IMAGE_NAME}" > /dev/null; then
        echo -e "${RED}[-] Container failed to start. Initiating rollback...${NC}"
        docker rm -f "${CONTAINER_NAME}" &> /dev/null
        exit 1
    fi

    echo -e "${CYAN}[+] Waiting for application to become ready...${NC}"
    sleep 3

    if curl -fsS "http://127.0.0.1:${HOST_PORT}" > /dev/null 2>&1; then
        echo -e "${GREEN}[+] Application is healthy and reachable${NC}"
        echo -e "${GREEN}[+] Open http://127.0.0.1:${HOST_PORT} in your browser${NC}"
    else
        echo -e "${YELLOW}[!] Container is running but health check failed${NC}"
        echo -e "${YELLOW}    Check './deploy.sh logs' for details${NC}"
    fi
}

action_down() {
    if docker ps -a --format '{{.Names}}' | grep -q "^${CONTAINER_NAME}$"; then
        echo -e "${CYAN}[+] Stopping and removing container '${CONTAINER_NAME}'${NC}"
        docker rm -f "${CONTAINER_NAME}" > /dev/null
        echo -e "${GREEN}[+] Container removed${NC}"
    else
        echo -e "${YELLOW}[!] No container named '${CONTAINER_NAME}' was found${NC}"
    fi
}

action_reset() {
    echo -e "${CYAN}[+] Performing full reset (container + image)${NC}"
    action_down
    if docker images --format '{{.Repository}}:{{.Tag}}' | grep -q "^${IMAGE_NAME}$"; then
        docker rmi "${IMAGE_NAME}" > /dev/null
        echo -e "${GREEN}[+] Image removed${NC}"
    fi
    action_up
}

action_status() {
    if docker ps --format '{{.Names}}' | grep -q "^${CONTAINER_NAME}$"; then
        echo -e "${GREEN}[+] Container '${CONTAINER_NAME}' is RUNNING${NC}"
        docker ps --filter "name=${CONTAINER_NAME}" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
    else
        echo -e "${YELLOW}[!] Container '${CONTAINER_NAME}' is NOT running${NC}"
    fi
}

action_logs() {
    if docker ps --format '{{.Names}}' | grep -q "^${CONTAINER_NAME}$"; then
        docker logs --tail 50 -f "${CONTAINER_NAME}"
    else
        echo -e "${RED}[-] Container '${CONTAINER_NAME}' is not running${NC}"
        exit 1
    fi
}

# ----------------------------------------
# MAIN
# ----------------------------------------
check_docker

case "${1:-up}" in
    up)     action_up ;;
    down)   action_down ;;
    reset)  action_reset ;;
    status) action_status ;;
    logs)   action_logs ;;
    *)
        echo "Usage: $0 {up|down|reset|status|logs}"
        exit 1
        ;;
esac
