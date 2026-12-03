# Ghost

Standalone WebRTC peer-to-peer messaging for Windows, Linux and macOS. The optional GUI and TUI executables embed the same discovery and chat libraries.

## First run

Enter your own discovery server hostname or hostname:port, then Save / Edit in the GUI. TLS is enabled and port 443 is assumed if omitted. The service must implement the newline-delimited JSON set/get/delete protocol over TCP/TLS. No discovery hostname is embedded in Ghost.

The saved endpoint lives in the OS-specific user configuration directory:
- Windows: %APPDATA%/Ghost/discovery.txt
- Linux: $XDG_CONFIG_HOME/Ghost/discovery.txt (or ~/.config/Ghost/discovery.txt)
- macOS: ~/Library/Application Support/Ghost/discovery.txt

To change it, edit the address and click Save / Edit while disconnected. The TUI prompts at first run; Ctrl+S edits the address. CLI commands `chat -configure` and `discovery -configure` update the same setting. Both peers must use the same discovery service. Environment overrides GHOST_DISCOVERY_HOST, GHOST_DISCOVERY_PORT, and GHOST_DISCOVERY_PLAIN (test-only) remain supported by the TUI. Explicit CLI -host/-port are per-run overrides.

## Base P2P chat

Both peers use normal Pion WebRTC ICE on automatically allocated ports, with STUN (default Google and Cloudflare STUN, configurable via GHOST_STUN). No custom TCP bootstrap, port forwarding, fixed inbound listener, SFU, or embedded TURN startup.

The host creates an offer, gathers ICE candidates, and stores the encrypted SDP through the existing TLS JSONL directory. The joiner reads it once, gathers an answer, and publishes that answer. The host polls only the answer manifest with bounded backoff, then retrieves each encrypted chunk once. The 128-byte directory value limit requires chunks; each peer reuses its TLS session during setup. The directory is never a message relay. Setup records are removed on connection/exit, with server TTL as fallback. All chat messages go over the reliable ordered encrypted WebRTC DataChannel. Both peers must use this version.

The client logs ICE state and actual selected pair type (direct-public, direct-local-or-private, or relay). No automatic firewall modification is attempted. Some restrictive NATs and UDP-blocking networks cannot establish direct WebRTC. If needed, configure a reachable TURN service on both peers using GHOST_TURN_URLS (comma-separated turn:/turns: URLs), GHOST_TURN_USERNAME and GHOST_TURN_PASSWORD. GHOST_ICE_RELAY_ONLY=1 is an explicit relay diagnostic, not default. No third-party TURN credentials or discovery hostname are bundled.

## Connection diagnostics

Verbose diagnostics are enabled automatically on every connection attempt and streamed live to the existing GUI console, CLI stdout and TUI log. A diagnostic file is retained as a backup. Logs are saved in the Ghost configuration directory under logs (Windows: %APPDATA%/Ghost/logs, Linux: ~/.config/Ghost/logs by default, macOS: ~/Library/Application Support/Ghost/logs). Each attempt gets its own UTC-timestamped file, capped at 8 MiB. The log includes network interfaces, individual local and remote ICE candidates and ports, Pion ICE trace, candidate-pair check counters and state transitions, selected route, discovery operation outcomes and elapsed times. Chat payloads and raw SDP are not intentionally logged; sensitive protocol fields are suppressed. Logs contain network addresses; inspect before sharing. Both peers' logs are needed to diagnose WAN failure. Discovery failures identify the DNS, TCP or TLS handshake stage. ICE excludes link-local candidates and permits 160 checks per pair to accommodate slow signaling; this cannot guarantee connectivity through restrictive NAT or VPN routing.

## Live WAN acceptance (required)

Use the same release on two actual devices on different Internet connections, for example fixed broadband and a cellular hotspot, with default firewalls and no router port forwarding. Use the deployed TLS discovery server, not a localhost fixture. Host a room, join it remotely, verify each peer's ICE route is direct-public (not relay or private), send fresh messages in both directions, and disconnect. Repeat with the roles reversed. Save both peers' logs, excluding room codes and discovery hostname. The provided tests/wan_peer.py (also bundled in releases as wan_peer.py) automates the bidirectional challenge and rejects local/private and relay routes; physical network separation must be independently established. Run `python wan_peer.py host` on the host and `python wan_peer.py join` on the other device, enter the host's room code, and require PASS on both. Reverse roles and repeat. Python is needed only for this optional acceptance harness, not for Ghost. A CI run or localhost test is not acceptance.

## Build

Go 1.24.4 or newer. Run `go mod tidy` and `go test ./...`.

    go build -o Ghost ./cmd/ghost
    go build -o Ghost-TUI ./cmd/tui
    go build -o chat ./cmd/chat
    go build -o discovery ./cmd/discovery

Use .exe names on Windows (optional -ldflags '-H windowsgui' for the GUI). Linux GUI opens a loopback-only browser interface. macOS release supports TUI and CLI. No companion executable is required by either frontend. Download binaries from Releases.

TUI: Tab/Shift+Tab, Enter, Ctrl+S edit discovery, Ctrl+D disconnect, Ctrl+C exit. Public release builds target Windows x64, Linux x64/ARM64 and macOS x64/ARM64. Live desktop/WAN tests remain necessary.
