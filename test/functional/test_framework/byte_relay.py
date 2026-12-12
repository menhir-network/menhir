#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""A TCP relay for functional tests: it sits between an initiating node and a responder and can edit the
first byte the initiator sends, or reset both sides once the initiator has sent a number of bytes."""

import select
import socket
import threading


def _close(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


class ByteRelay:
    """Relay connections on 127.0.0.1 to target_port. Only the initiator's bytes are edited.

    first_byte: replaces byte 0 of the initiator's stream, in each connection.
    reset_after: closes both sides once the initiator has sent this many bytes.
    """

    def __init__(self, target_port, *, first_byte=None, reset_after=None):
        self.target_port = target_port
        self.first_byte = first_byte
        self.reset_after = reset_after
        self.port = None
        self._listener = None
        self._thread = None
        self._closing = False

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()

    def start(self):
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(16)
        self.port = self._listener.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, name="byte-relay", daemon=True)
        self._thread.start()
        return self.port

    def stop(self):
        self._closing = True
        if self._thread is not None:
            self._thread.join()
            self._thread = None
        _close(self._listener)

    def _serve(self):
        # One thread multiplexes the listener and every relayed connection with select(), so each socket has one reader.
        connections = []  # (client, server, state) with state = [sent, first]
        while not self._closing:
            watched = [self._listener]
            for client, server, _ in connections:
                watched += [client, server]
            readable, _, _ = select.select(watched, [], [], 0.05)
            for sock in readable:
                if sock is self._listener:
                    client, _ = self._listener.accept()
                    client.setblocking(True)
                    try:
                        server = socket.create_connection(("127.0.0.1", self.target_port), timeout=10)
                    except OSError:
                        _close(client)
                        continue
                    server.settimeout(None)
                    connections.append((client, server, [0, True]))
                    continue
                for entry in list(connections):
                    client, server, state = entry
                    if sock is client or sock is server:
                        if not self._pump(entry, from_client=sock is client):
                            connections.remove(entry)
                            _close(client)
                            _close(server)
                        break
        for client, server, _ in connections:
            _close(client)
            _close(server)

    def _pump(self, entry, *, from_client):
        client, server, state = entry
        try:
            if not from_client:
                data = server.recv(65536)
                if not data:
                    return False
                client.sendall(data)
                return True
            data = client.recv(65536)
            if not data:
                return False
            if state[1] and self.first_byte is not None:
                data = bytes([self.first_byte]) + data[1:]
            state[1] = False
            if self.reset_after is not None and state[0] + len(data) >= self.reset_after:
                server.sendall(data[:self.reset_after - state[0]])
                return False
            state[0] += len(data)
            server.sendall(data)
            return True
        except OSError:
            return False
