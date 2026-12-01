# SecureShare — End-to-End Encrypted P2P Chat & File Transfer

A peer-to-peer command-line tool for exchanging **end-to-end encrypted messages and files**, written in C++17 directly on raw TCP sockets, with OpenSSL for the cryptography. There is no central server: every node both listens for and opens connections.

> Course project, Internet Technologies, Illinois Institute of Technology (Spring 2026).

## Features

- **Key exchange:** ephemeral ECDH on P-256 for each peer connection
- **Authenticated encryption:** AES-256-GCM, with a fresh random 96-bit IV for every message and a 128-bit authentication tag
- **Peer verification:** both sides display a *safety number* to compare out of band, to detect a man-in-the-middle
- **Chat:** with several peers at the same time
- **Encrypted file transfer:** in 64 KB chunks, with **resume**: an interrupted transfer continues from the last byte received
- **Keep-alive:** ping/pong to detect dead connections

## Build

Requires a C++17 compiler and the OpenSSL development headers (`libssl-dev` on Debian/Ubuntu).

```bash
make            # produces ./secureshare
make clean
```

## Usage

```bash
./secureshare <my_name> <listen_port>
```

```
/connect <ip> <port>   Connect to another node
/list                  Show connected peers
/<name> <message>      Send a text message to a peer
/file <name> <path>    Send a file to a peer
/quit                  Exit
```

Example with two nodes on the same machine:

```bash
# terminal 1
./secureshare bob 9001
# terminal 2
./secureshare alice 9002
> /connect 127.0.0.1 9001
> /bob hi bob
> /file bob ./report.pdf
```

Received files are saved in the working directory as `received_<filename>`. Partial downloads are kept as `.part` files so a transfer can resume.

## Design

```
main.cpp            CLI, peer table, message dispatch, file transfer workers
NetworkManager.*    TCP listen/connect, length-prefixed framing (sendAll / receiveAll loops)
CryptoHandler.*     ECDH key pair, shared secret, AES-256-GCM encrypt/decrypt, safety number
```

**Handshake.** When two nodes connect they exchange their DER-encoded ECDH public keys and both derive the same shared secret. They then send each other their names, already encrypted. Every later frame is encrypted with AES-256-GCM.

**Framing.** Each frame on the wire is a 4-byte big-endian length followed by `IV (12 B) ‖ ciphertext ‖ GCM tag (16 B)`. The first plaintext byte gives the message type:

| Type | Meaning |
| --- | --- |
| `0x00` | Text message |
| `0x02` | File offer (size + name) |
| `0x03` | Resume offset sent back by the receiver |
| `0x04` | File chunk |
| `0x05` | End of file |
| `0x06` | Disconnect |
| `0x07` / `0x08` | Ping / Pong |

## Limitations and roadmap

- Derive separate keys with **HKDF** (one per direction, plus one for the safety number) instead of a single SHA-256 of the ECDH secret
- Compute the safety number from both parties' public keys, as Signal does
- Cap the length prefix accepted by `receiveData` so a peer cannot force huge allocations
- Add message counters to reject replayed or reordered frames
- Strip directory components from received file names and use 64-bit file sizes (the current limit is 4 GB)
