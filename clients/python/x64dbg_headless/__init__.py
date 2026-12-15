"""Client for x64dbg headless (protocol x64dbg-headless/rpc-1)."""

from .client import Client, ConnectionClosed, ProtocolError, PROTOCOL

__all__ = ["Client", "ConnectionClosed", "ProtocolError", "PROTOCOL"]
