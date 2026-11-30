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

## Host-operated TURN (embedded Pion)

Ghost starts an authenticated [Pion TURN](https://github.com/pion/turn) relay on the hosting computer for each room. Windows, Linux and macOS use the same pure Go implementation. No Docker, WSL, coturn, separate TURN process or installation is required. Joiners receive the relay credentials inside the encrypted room offer. ICE prefers direct paths when available. Disconnecting closes the room's TURN listener and allocations.

GHOST_TURN_MODE defaults to auto (try embedded TURN, fall back to direct ICE on setup failure); use embedded to require successful relay startup, or off to disable TURN. GHOST_ICE_RELAY_ONLY=1 forces TURN for diagnostics. The host uses STUN to discover its public IPv4 address; GHOST_TURN_PUBLIC_IP can override it. GHOST_STUN selects STUN URLs (empty disables STUN).

For public access, allow TCP/UDP 3478 and UDP 49160–49179 through the hosting computer's firewall. Behind a router, forward the same ports one-to-one to the host. The TURN listener supports UDP and TCP client transport; relay allocations are UDP only. The relay uses per-room credentials and a bounded port range; other private network destinations are denied. WebRTC payloads remain DTLS encrypted.

A host behind CGNAT, a restrictive VPN, or a NAT without suitable port mappings may not be publicly reachable. NAT hairpin behavior and real WAN connectivity still require testing. Embedded TURN does not eliminate these network constraints.

## Build

Go 1.24.4 or newer. Run `go mod tidy` and `go test ./...`.

    go build -o Ghost ./cmd/ghost
    go build -o Ghost-TUI ./cmd/tui
    go build -o chat ./cmd/chat
    go build -o discovery ./cmd/discovery

Use .exe names on Windows (optional -ldflags '-H windowsgui' for the GUI). Linux GUI opens a loopback-only browser interface. macOS release supports TUI and CLI. No companion executable is required by either frontend. Download binaries from Releases.

TUI: Tab/Shift+Tab, Enter, Ctrl+S edit discovery, Ctrl+D disconnect, Ctrl+C exit. Public release builds target Windows x64, Linux x64/ARM64 and macOS x64/ARM64. Live desktop/WAN tests remain necessary.
