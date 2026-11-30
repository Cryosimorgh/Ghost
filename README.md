# Ghost

Standalone WebRTC peer-to-peer messaging for Windows, Linux and macOS. The optional GUI and TUI executables embed the same discovery and chat libraries.

## First run

Enter your own discovery server hostname or hostname:port, then Save / Edit in the GUI. TLS is enabled and port 443 is assumed if omitted. The service must implement the newline-delimited JSON set/get/delete protocol over TCP/TLS. No discovery hostname is embedded in Ghost.

The saved endpoint lives in the OS-specific user configuration directory:
- Windows: %APPDATA%/Ghost/discovery.txt
- Linux: $XDG_CONFIG_HOME/Ghost/discovery.txt (or ~/.config/Ghost/discovery.txt)
- macOS: ~/Library/Application Support/Ghost/discovery.txt

To change it, edit the address and click Save / Edit while disconnected. The TUI prompts at first run; Ctrl+S edits the address. CLI commands `chat -configure` and `discovery -configure` update the same setting. Both peers must use the same discovery service. Environment overrides GHOST_DISCOVERY_HOST, GHOST_DISCOVERY_PORT, and GHOST_DISCOVERY_PLAIN (test-only) remain supported by the TUI. Explicit CLI -host/-port are per-run overrides.

## Chat

1. Host clicks Host and copies the generated room code.
2. Joiner enters only that room code.
3. ICE discovers addresses and tries direct paths, with TURN as a fallback when available.
4. Share room codes privately: they are random 128-bit secrets that authenticate encrypted signaling. Messages travel over DTLS/SCTP, not through the discovery directory.

## Host-operated TURN (coturn)

Ghost attempts to start [coturn](https://github.com/coturn/coturn) on the **hosting** computer for each room. Joiners do not install or run a TURN server. The host creates random per-room credentials, publishes them only within the encrypted offer, and stops its coturn instance on normal disconnect. Both peers need this release because the encrypted offer now carries relay information.

Install one supported backend on the host:
- Linux: install coturn from the distribution package manager (e.g. sudo apt install coturn). Stop any system coturn instance that occupies the same ports before hosting.
- macOS: install coturn (e.g. brew install coturn), or use Docker.
- Windows: install and start Docker Desktop in Linux-container mode, then run `docker pull coturn/coturn:4.7.0`.
- Docker on Linux/macOS is also supported. Pull the same image before starting Ghost.

Mode defaults to automatic: use native turnserver if available, otherwise Docker, otherwise report a warning and attempt direct ICE. Set GHOST_TURN_MODE=native or docker to require that backend, or off to disable relay. Native process credentials are kept in a temporary private config file; Docker users with access to the daemon can inspect container settings. Do not share the room code publicly.

Ghost discovers the host's IPv4 public address with STUN. Override it if necessary via GHOST_TURN_PUBLIC_IP (IPv4). STUN defaults to a public Google STUN service; set GHOST_STUN to your own comma-separated STUN URLs, or empty to disable. For a host with NAT, forward these ports **one-to-one** from the public address to the host:
- TCP and UDP 3478 (TURN).
- UDP 49160–49179 (relay allocations).

Allow these same ports in the host firewall. No fixed inbound TCP chat port is required. TURN uses UDP relay allocations, supports UDP/TCP client transport, and is authenticated; it is not TURN-over-TLS. The WebRTC payload remains DTLS encrypted. A host behind CGNAT or a restrictive VPN may be unable to provide a public relay. A publicly reachable TURN endpoint or appropriate NAT mapping is still necessary. Docker Desktop/WSL network mappings and real WAN behavior must be tested on the host. If Ghost or Docker is forcibly killed, a container may need manual cleanup: `docker ps --filter name=ghost-turn-`, then `docker rm -f CONTAINER_NAME`.

## Build

Go 1.24.4 or newer. Run `go mod tidy` and `go test ./...`.

    go build -o Ghost ./cmd/ghost
    go build -o Ghost-TUI ./cmd/tui
    go build -o chat ./cmd/chat
    go build -o discovery ./cmd/discovery

Use .exe names on Windows (optional -ldflags '-H windowsgui' for the GUI). Linux GUI opens a loopback-only browser interface. macOS release supports TUI and CLI. No companion executable is required by either frontend. Download binaries from Releases.

TUI: Tab/Shift+Tab, Enter, Ctrl+S edit discovery, Ctrl+D disconnect, Ctrl+C exit. Public release builds target Windows x64, Linux x64/ARM64 and macOS x64/ARM64. Live desktop/WAN tests remain necessary.
