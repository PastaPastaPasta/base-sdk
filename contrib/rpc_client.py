# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""A JSON-RPC client of one node, for the scripts that read chain data."""

from __future__ import annotations

import argparse
import base64
import http.client
import ipaddress
import json
from pathlib import Path
from typing import TYPE_CHECKING, TypeVar

if TYPE_CHECKING:
  from collections.abc import Callable, Sequence

T = TypeVar("T")

# Seconds to wait for a reply.
RPC_TIMEOUT = 600


class RpcError(Exception):
  """A failed call, or a reply without the expected members."""


def is_loopback(host: str) -> bool:
  """Whether *host* is `localhost` or a loopback address."""
  if host == "localhost":
    return True
  # An IPv6 address in a host:port pair comes in brackets.
  if host.startswith("[") and host.endswith("]"):
    host = host[1:-1]
  try:
    return ipaddress.ip_address(host).is_loopback
  except ValueError:
    return False


class Node:
  """A JSON-RPC client of one node, authenticated with its cookie."""

  def __init__(self, address: str, cookie: Path) -> None:
    host, _, port = address.rpartition(":")
    if not host or not port.isdigit():
      raise RpcError(f"{address!r} is not a host:port address")
    if not is_loopback(host):
      hint = "reach a remote node through a tunnel"
      raise RpcError(f"{host} is not a loopback address; {hint}")
    self.host = host
    self.port = int(port)
    token = base64.b64encode(cookie.read_bytes().strip()).decode()
    self.headers = {
      "Authorization": f"Basic {token}",
      "Content-Type": "application/json",
    }

  def call(self, method: str, *params: object) -> object:
    """Return the result of RPC *method* with *params*."""
    body = json.dumps({"id": 0, "method": method, "params": list(params)})
    conn = http.client.HTTPConnection(self.host, self.port, timeout=RPC_TIMEOUT)
    try:
      conn.request("POST", "/", body, self.headers)
      response = conn.getresponse()
      data = response.read()
    except http.client.HTTPException as err:
      raise RpcError(f"{method}: {err!r}") from err
    finally:
      conn.close()
    if response.status == http.client.UNAUTHORIZED:
      raise RpcError(f"{method}: the cookie was refused")
    # The node sends an error with another status and a JSON body naming it,
    # so the body is decoded before the status is checked.
    try:
      reply = json.loads(data)
    except ValueError:
      reply = None
    error = reply.get("error") if isinstance(reply, dict) else None
    if error is not None:
      raise RpcError(f"{method}: {error!r:.300}")
    if response.status != http.client.OK or not isinstance(reply, dict):
      raise RpcError(f"{method}: HTTP {response.status}, {data[:300]!r}")
    return reply.get("result")


def field(obj: object, key: str, kind: type[T]) -> T:
  """Return member *key* of the JSON object *obj*, checked to be a *kind*."""
  value = obj.get(key) if isinstance(obj, dict) else None
  # Python reads a JSON boolean as an int, so an int member refuses one.
  if not isinstance(value, kind) or (isinstance(value, bool) and kind is int):
    raise RpcError(f"{key!r} is not a {kind.__name__} in {obj!r:.300}")
  return value


def node_option(
  parser: argparse.ArgumentParser, *, per_chain: bool = False
) -> None:
  """Declare `--node`, given once, or once per chain with *per_chain*."""
  extra = {}
  if per_chain:
    extra = {
      "action": "append",
      "help": "RPC address and cookie file of a node, once per chain",
    }
  parser.add_argument(
    "--node", nargs=2, required=True, metavar=("HOST:PORT", "COOKIE"), **extra
  )


def connect(pair: Sequence[str]) -> Node:
  """Return the node that the address and cookie file in *pair* name."""
  address, cookie = pair
  return Node(address, Path(cookie).expanduser())


def print_rendered(
  description: str | None, render: Callable[[Node], str]
) -> None:
  """Print what *render* reads from the node that `--node` names."""
  parser = argparse.ArgumentParser(description=description)
  node_option(parser)
  print(render(connect(parser.parse_args().node)), end="")
