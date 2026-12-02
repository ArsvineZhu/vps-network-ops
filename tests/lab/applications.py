"""HTTP/3 and WebRTC peers for the Linux namespace acceptance lab."""

import asyncio
import base64
import json
import socket
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aiortc import (
    AudioStreamTrack,
    RTCBundlePolicy,
    RTCConfiguration,
    RTCPeerConnection,
    RTCSessionDescription,
    VideoStreamTrack,
)
from dns import message, rdatatype, rrset
from probes import V4

HTTP3_PORT = 62871
DOH_PORT = 61401
DNS_NAME = "isolated-dns.lab.test."
DNS_ADDRESS = "192.0.2.41"
HTTP3_BODY = b"isolated HTTP/3 response"
MESSAGE = "isolated WebRTC DataChannel"


class Http3(QuicConnectionProtocol):
    def __init__(self, quic, stream_handler=None):
        super().__init__(quic, stream_handler)
        self.http = H3Connection(quic)
        self.response: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()
        self.content = bytearray()
        self.status = None

    def quic_event_received(self, event):
        for received in self.http.handle_event(event):
            if isinstance(received, HeadersReceived):
                self.status = dict(received.headers).get(b":status")
            elif isinstance(received, DataReceived):
                self.content.extend(received.data)
                if received.stream_ended and not self.response.done():
                    self.response.set_result(bytes(self.content))

    async def get(self):
        stream = self._quic.get_next_available_stream_id()
        self.http.send_headers(
            stream,
            [
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"sub.lab.test"),
                (b":path", b"/"),
            ],
            end_stream=True,
        )
        self.transmit()
        assert await self.response == HTTP3_BODY and self.status == b"200"


async def http3(cert: str):
    settings = QuicConfiguration(
        is_client=True, alpn_protocols=H3_ALPN, server_name="sub.lab.test", cafile=cert
    )
    async with connect(V4, HTTP3_PORT, configuration=settings, create_protocol=Http3) as protocol:
        assert isinstance(protocol, Http3)
        await protocol.get()


def doh(directory: Path):
    class Resolver(BaseHTTPRequestHandler):
        def reply(self, payload: bytes):
            query = message.from_wire(payload)
            question = query.question[0]
            response = message.make_response(query)
            assert question.name.to_text() == DNS_NAME and question.rdtype == rdatatype.A
            response.answer.append(rrset.from_text(DNS_NAME, 30, "IN", "A", DNS_ADDRESS))
            data = response.to_wire()
            self.send_response(200)
            self.send_header("Content-Type", "application/dns-message")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            encoded = parse_qs(urlsplit(self.path).query)["dns"][0]
            self.reply(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))

        def do_POST(self):  # noqa: N802
            self.reply(self.rfile.read(int(self.headers["Content-Length"])))

    with ThreadingHTTPServer((V4, DOH_PORT), Resolver) as server:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(directory / "leaf.pem", directory / "leaf.key")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.serve_forever()


def dns_probe():
    query = message.make_query(DNS_NAME, rdatatype.A)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        client.connect(("192.0.2.53", 53))
        client.send(query.to_wire())
        response = message.from_wire(client.recv(4096))
        assert query.is_response(response)
        assert next(iter(response.answer[0])).to_text() == DNS_ADDRESS


async def read_description(path: Path) -> RTCSessionDescription:
    while not path.exists():
        await asyncio.sleep(0.1)
    return RTCSessionDescription(**json.loads(path.read_bytes()))


def write_description(path: Path, peer: RTCPeerConnection):
    description = peer.localDescription
    assert description is not None
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps({"sdp": description.sdp, "type": description.type}))
    temporary.replace(path)


async def webrtc(directory: Path, receiver: bool):
    peer = RTCPeerConnection(
        RTCConfiguration(iceServers=[], bundlePolicy=RTCBundlePolicy.MAX_BUNDLE)
    )
    offer, answer = directory / "offer.json", directory / "answer.json"
    done = asyncio.Event()
    try:
        if receiver:
            frames = {"audio": asyncio.Event(), "video": asyncio.Event()}

            @peer.on("track")
            async def media(track):
                for _ in range(4):
                    frame = await track.recv()
                    assert frame.pts is not None
                frames[track.kind].set()

            @peer.on("datachannel")
            def datachannel(channel):
                @channel.on("message")
                async def echo(message):
                    assert message == MESSAGE
                    for event in frames.values():
                        await event.wait()
                    channel.send(message)
                    done.set()

            await peer.setRemoteDescription(await read_description(offer))
            await peer.setLocalDescription(await peer.createAnswer())
            write_description(answer, peer)
            await done.wait()
            stats = await peer.getStats()
            packets = {
                item.kind: item.packetsReceived
                for item in stats.values()
                if item.type == "inbound-rtp"
            }
            assert packets["audio"] > 0 and packets["video"] > 0
            print(f"WebRTC received RTP packets: {packets}; DataChannel echo sent", flush=True)
            await asyncio.sleep(0.8)
        else:
            peer.addTrack(AudioStreamTrack())
            peer.addTrack(VideoStreamTrack())
            channel = peer.createDataChannel("echo")

            @channel.on("open")
            def send():
                channel.send(MESSAGE)

            @channel.on("message")
            def verify(message):
                assert message == MESSAGE
                done.set()

            await peer.setLocalDescription(await peer.createOffer())
            write_description(offer, peer)
            await peer.setRemoteDescription(await read_description(answer))
            await done.wait()
    finally:
        await peer.close()


if __name__ == "__main__":
    mode, path = sys.argv[1:]
    if mode == "doh":
        doh(Path(path))
    elif mode == "dns":
        dns_probe()
    else:
        operation = http3(path) if mode == "http3" else webrtc(Path(path), mode == "receive")
        asyncio.run(asyncio.wait_for(operation, timeout=15))
