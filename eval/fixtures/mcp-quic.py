"""C134 — the QUIC datagram exchange fixture (a real RFC 9000 stack).

Role `server`: an aioquic QUIC server on udp:PORT with alpn
`agentpcap/quic`, echoing datagrams it receives. The cert chain rides
argv (CERT KEY) so the cell's private per-run paths reach the server
face — the fixture never reads fixed /tmp paths.

Role `client`: connects, handshakes over TLS 1.3, sends two datagrams
whose bodies carry the run marker, then closes.

Usage: python3 mcp-quic.py server PORT CERT KEY
       python3 mcp-quic.py client PORT MARKER
"""

import asyncio
import sys

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.asyncio.client import connect as connect_factory
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import DatagramFrameReceived

ALPN = ["agentpcap/quic"]


class EchoProtocol(QuicConnectionProtocol):
    def quic_event_received(self, event):
        if isinstance(event, DatagramFrameReceived):
            try:
                self._quic.send_datagram_frame(event.data)
                self.transmit()
            except ValueError:
                pass


# both sides announce the DATAGRAM frame's transport parameter: aioquic
# refuses a datagram send unless the peer negotiated the frame
MAX_DGRAM = 65535


async def server_main(port, cert, key):
    config = QuicConfiguration(is_client=False, alpn_protocols=ALPN)
    config.max_datagram_frame_size = MAX_DGRAM
    config.load_cert_chain(cert, key)
    # the server face binds and then KEEPS the loop alive: serve returns
    # the bound server object, and returning from server_main would end
    # asyncio.run and close the event loop before the client's handshake
    server = await serve(
        "127.0.0.1",
        port,
        configuration=config,
        create_protocol=EchoProtocol,
    )
    assert server is not None
    await asyncio.Future()  # serve until the caller stops the process


async def client_main(port, marker):
    config = QuicConfiguration(is_client=True, alpn_protocols=ALPN)
    config.max_datagram_frame_size = MAX_DGRAM
    config.verify_mode = False  # the self-signed lab face

    async with connect_factory("127.0.0.1", port, configuration=config) as client:
        await client.wait_connected()
        client._quic.send_datagram_frame(f"{marker}-one".encode())
        client._quic.send_datagram_frame(f"{marker}-two".encode())
        client.transmit()
        await asyncio.sleep(0.4)


if __name__ == "__main__":
    role = sys.argv[1]
    if role == "server":
        asyncio.run(server_main(int(sys.argv[2]), sys.argv[3], sys.argv[4]))
    else:
        asyncio.run(client_main(int(sys.argv[2]), sys.argv[3]))
