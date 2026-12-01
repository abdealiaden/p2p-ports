# p2p-ports

Connects two computers directly (hole punching via [iroh](https://iroh.computer)) and forwards chosen TCP and UDP ports between them. No server of your own and no account.

Both computers use the same secret. One is side A, the other side B. The secret derives both endpoint keys, so each side already knows the other's id; iroh's public discovery finds the current address and n0's public relays coordinate the punch (and carry traffic, slowly, if the punch fails).

- TCP ports travel as QUIC streams.
- UDP ports travel as unreliable QUIC datagrams (split and reassembled if larger than the path allows), so game streams don't stall on lost packets.
- Only the ports listed under "share" can be opened by the other side.

## Run

    p2p-ports                      # opens the settings page at http://127.0.0.1:7777
    p2p-ports --no-ui              # headless, reads ~/.config/p2p-ports.json
    p2p-ports --config FILE --no-ui

Config file:

    {"secret": "maple-otter-sunset-42", "side": "B",
     "share": ["tcp 47984", "udp 47998-48000"],
     "bring": ["tcp 22:2222"]}

`bring` lines: `tcp 47989` puts their 47989 on local 47989; `tcp 22:2222` puts their 22 on local 2222. Local ports listen on 127.0.0.1 only.

## Build

    cargo build --release                                                  # this machine
    cargo zigbuild --release --target x86_64-unknown-linux-gnu.2.31        # Linux
    cargo zigbuild --release --target x86_64-pc-windows-gnu                # Windows

## Limits

If both sides are behind NATs that give a new port per destination (symmetric NAT), or one is symmetric and the other filters strictly, no punch is possible and traffic goes through the shared relay, which is too slow for streaming. The status line says "direct" or "via relay".
