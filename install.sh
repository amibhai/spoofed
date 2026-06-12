#!/bin/bash
# Spoof Toolkit — Auto-Install Script
# Supports: Debian/Ubuntu (apt), Arch (pacman), Fedora/RHEL (dnf)

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

INSTALL_DIR="$HOME/.spoof-toolkit"
VENV_DIR="$INSTALL_DIR/venv"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_PATH="/usr/local/bin/spoof-toolkit"

banner() {
    echo -e "${CYAN}${BOLD}"
    echo "  ╔══════════════════════════════════════════╗"
    echo "  ║     SPOOF TOOLKIT — INSTALLER v2.0       ║"
    echo "  ║       by amibhai | authorized use        ║"
    echo "  ╚══════════════════════════════════════════╝"
    echo -e "${RESET}"
}

log_ok()   { echo -e "  ${GREEN}[✓]${RESET} $1"; }
log_info() { echo -e "  ${CYAN}[*]${RESET} $1"; }
log_warn() { echo -e "  ${YELLOW}[!]${RESET} $1"; }
log_err()  { echo -e "  ${RED}[✗]${RESET} $1"; }

check_root() {
    if [[ $EUID -ne 0 ]]; then
        log_err "This installer must be run as root: sudo bash install.sh"
        exit 1
    fi
}

detect_os() {
    if command -v apt-get &>/dev/null; then
        OS="apt"
        log_ok "Detected: Debian/Ubuntu (apt)"
    elif command -v pacman &>/dev/null; then
        OS="pacman"
        log_ok "Detected: Arch Linux (pacman)"
    elif command -v dnf &>/dev/null; then
        OS="dnf"
        log_ok "Detected: Fedora/RHEL (dnf)"
    else
        log_err "Unsupported package manager. Install dependencies manually."
        exit 1
    fi
}

install_system_deps() {
    log_info "Installing system dependencies..."
    case "$OS" in
        apt)
            apt-get update -qq
            apt-get install -y -qq \
                python3 python3-pip python3-venv python3-dev \
                aircrack-ng wireless-tools iw net-tools \
                iptables libpcap-dev gcc make \
                tcpdump curl wget 2>/dev/null
            ;;
        pacman)
            pacman -Sy --noconfirm \
                python python-pip \
                aircrack-ng wireless_tools iw net-tools \
                iptables libpcap gcc make \
                tcpdump curl wget 2>/dev/null
            ;;
        dnf)
            dnf install -y -q \
                python3 python3-pip python3-devel \
                aircrack-ng wireless-tools iw net-tools \
                iptables libpcap-devel gcc make \
                tcpdump curl wget 2>/dev/null
            ;;
    esac
    log_ok "System dependencies installed"
}

setup_venv() {
    log_info "Creating virtual environment at $VENV_DIR..."
    mkdir -p "$INSTALL_DIR"
    python3 -m venv "$VENV_DIR"
    log_ok "Virtual environment created"
}

install_python_deps() {
    log_info "Installing Python dependencies..."
    "$VENV_DIR/bin/pip" install --quiet --upgrade pip
    "$VENV_DIR/bin/pip" install --quiet \
        "scapy>=2.5.0" \
        "rich>=13.7.0" \
        "aiofiles>=23.2.1" \
        "structlog>=24.1.0" \
        "aiohttp>=3.9.0"
    log_ok "Python dependencies installed"
}

create_launcher() {
    log_info "Creating launcher at $BIN_PATH..."
    cat > "$BIN_PATH" << EOF
#!/bin/bash
source "$VENV_DIR/bin/activate"
exec python3 "$SCRIPT_DIR/spoof_toolkit.py" "\$@"
EOF
    chmod +x "$BIN_PATH"
    log_ok "Launcher created: spoof-toolkit"
}

create_output_dir() {
    mkdir -p "$SCRIPT_DIR/output"
    chmod 755 "$SCRIPT_DIR/output"
    log_ok "Output directory ready"
}

run_preflight() {
    log_info "Running preflight check..."
    "$VENV_DIR/bin/python3" "$SCRIPT_DIR/spoof_toolkit.py" --preflight || true
}

main() {
    banner
    check_root
    detect_os
    install_system_deps
    setup_venv
    install_python_deps
    create_launcher
    create_output_dir

    echo ""
    echo -e "  ${GREEN}${BOLD}Installation complete!${RESET}"
    echo ""
    echo -e "  Run:  ${CYAN}sudo spoof-toolkit${RESET}           — interactive menu"
    echo -e "  Run:  ${CYAN}sudo spoof-toolkit --preflight${RESET} — check dependencies"
    echo -e "  Run:  ${CYAN}sudo spoof-toolkit --prism${RESET}    — launch live dashboard"
    echo ""
}

main "$@"
