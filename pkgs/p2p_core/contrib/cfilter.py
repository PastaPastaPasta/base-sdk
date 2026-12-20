#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Print the literals of the BIP157 programs."""

from __future__ import annotations

from rpc_client import Node, RpcError, field, print_rendered

# The literals the programs take, by mainnet height. A block hash comes from
# getblockhash, a filter and a filter header from getblockfilter.
LITERALS = {
  999: ("HEADER",),
  1000: ("BLOCK_HASH", "FILTER", "HEADER"),
  1001: ("BLOCK_HASH", "FILTER"),
  1002: ("BLOCK_HASH", "FILTER"),
  2_000_000: ("BLOCK_HASH", "FILTER"),
}


def render(node: Node) -> str:
  """Return the literals of the programs, read from *node*."""
  lines = []
  for height, kinds in LITERALS.items():
    block_hash = node.call("getblockhash", height)
    if not isinstance(block_hash, str):
      raise RpcError(f"getblockhash {height} did not return a hash")
    result = node.call("getblockfilter", block_hash)
    for kind in kinds:
      if kind == "BLOCK_HASH":
        source, value = f"from getblockhash {height}", block_hash
      else:
        key = kind.lower()
        source = f"{key} from getblockfilter {block_hash}"
        value = field(result, key, str)
      lines.extend([
        f"    // Mainnet height {height:,}, {source}.",
        f'    constexpr char {kind}_{height}[] = "{value}";',
      ])
  return "\n".join(lines) + "\n"


if __name__ == "__main__":
  print_rendered(__doc__, render)
