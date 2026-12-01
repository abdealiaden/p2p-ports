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

The page opens with a one-time token in its address; open it from the link p2p-ports prints. It only answers requests addressed to 127.0.0.1/localhost from that page, and never shows the saved secret again.

Config file (saved readable only by you):

    {"secret": "k7q2m-x9fpa-3hd8w-ne4tz-gv6rb-c", "side": "B",
     "share": ["tcp 47984", "udp 47998-48000"],
     "bring": ["tcp 22:2222"]}

A `share` line may end with the IP address of another device on the same network, to share that device's port instead of this computer's: `udp 9296 192.168.1.50`. The other side still reaches only the listed ports.

`bring` lines: `tcp 47989` puts their 47989 on local 47989; `tcp 22:2222` puts their 22 on local 2222. Local ports listen on 127.0.0.1 only.

## Build

    cargo build --release                                                  # this machine
    cargo zigbuild --release --target x86_64-unknown-linux-gnu.2.31        # Linux
    cargo zigbuild --release --target x86_64-pc-windows-gnu                # Windows

## PS5 Remote Play (chiaki-ng)

For when the PS5's network can't be reached from outside, but a computer on that network can run p2p-ports.

1. **Computer next to the PS5:** in the settings page, click the **PS5** preset under "Share my ports" and enter the PS5's IP (PS5: Settings → Network → Connection Status → View Connection Status). It shares `tcp 9295`, `udp 9295-9297` and `udp 9302` of the PS5.
2. **Your device:** click the **chiaki-ng** preset under "Bring their ports here".
3. Use the same secret on both, one as side A and one as side B, and wait for "connected: direct".
4. In chiaki-ng, add a remote host (the + icon) with address `127.0.0.1` and pick your registered PS5. The PS5 must have been registered with chiaki-ng on its local network first.

## Security

- **Use a long random secret.** Both keys come from it, and the public keys are visible (published for discovery), so a guessable secret can be cracked offline. The page's **Generate** button makes a 130-bit one; at least 16 characters are required. Keys are derived with argon2id to slow guessing further.
- Only ports under "share" can be opened by the other side, always on 127.0.0.1.
- The other side's limits: at most 128 TCP connections and 256 UDP flows to you at once; idle UDP flows close after 2 minutes.
- Brought ports listen on 127.0.0.1 with no further check, like `ssh -L`: any program or user on this computer can use them. Don't run it on a computer shared with people you don't trust.
- Don't share Sunshine's admin page (tcp 47990); pair on the host itself. The presets leave it out.

## Limits

If both sides are behind NATs that give a new port per destination (symmetric NAT), or one is symmetric and the other filters strictly, no punch is possible and traffic goes through the shared relay, which is too slow for streaming. The status line says "direct" or "via relay".
