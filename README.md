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

1. Host opens a temporary TCP signaling listener (default 8788), generates an authenticated room code, and publishes one compact encrypted endpoint record to the directory.
2. Joiner enters only the room code and performs exactly one GET to resolve the host's LAN/public IPv4 addresses and signaling port.
3. The peers authenticate a direct TLS 1.3 connection using the room secret and the host's ephemeral certificate fingerprint. All WebRTC offers/answers, ICE candidates and TURN credentials are exchanged on that connection, never through discovery.
4. Host deletes the directory record and closes its signaling listener after authenticating the joiner. After SDP exchange, the direct TLS connection closes too. Chat messages travel exclusively over the WebRTC DataChannel (direct or host TURN).

The directory receives only one SET, one GET and one DELETE per successful room. No polling, chunks, SDP, TURN credentials or message relay. Both peers must use this protocol version. An expired or unavailable room requires a new code. Keep room codes private.

The host must allow TCP 8788 through its firewall and forward it on its router for internet connections. This bootstrap is deliberately direct and cannot be replaced by an unreachable host TURN server. GHOST_SIGNAL_PORT overrides the listener port (0 selects a local ephemeral port for testing). No separate IP exchange is required. The current bootstrap uses IPv4; CGNAT may prevent reaching the host.

## Host-operated TURN (embedded Pion)

Ghost starts an authenticated [Pion TURN](https://github.com/pion/turn) relay on the hosting computer for each room. Windows, Linux and macOS use the same pure Go implementation. No Docker, WSL, coturn, separate TURN process or installation is required. Joiners receive relay credentials directly from the host over the authenticated TLS signaling connection. ICE prefers direct paths when available. Disconnecting closes the room's TURN listener and allocations.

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
