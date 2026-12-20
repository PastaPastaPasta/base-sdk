#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Print live `clsig` and `isdlock` literals for the corpus programs."""

from __future__ import annotations

from rpc_client import Node, RpcError, print_rendered

CHAINS = {"main": "Mainnet", "test": "Testnet"}
MAX_LOCK_QUERY = 100


def render(node: Node) -> str:
  """Return literals for the live locks held by *node*."""
  info = node.call("getblockchaininfo")
  title = CHAINS.get(info.get("chain")) if isinstance(info, dict) else None
  if title is None:
    raise RpcError("the node is on neither mainnet nor testnet")
  chainlock = node.call("getbestchainlock")
  if not isinstance(chainlock, dict) or not isinstance(
      chainlock.get("hex"), str
  ):
    raise RpcError("getbestchainlock did not return a hex payload")
  block_hash = chainlock.get("blockhash")
  height = chainlock.get("height")
  if not isinstance(block_hash, str) or not isinstance(height, int):
    raise RpcError("getbestchainlock did not return a block and height")
  comment = (
    f"    // {title} height {height:,}, block hash {block_hash}, "
    "from getbestchainlock."
  )
  lines = [
    comment,
    "    constexpr char CLSIG_LIVE[] =",
    f'        "{chainlock["hex"]}";',
  ]
  txids = node.call("getrawmempool")
  if not isinstance(txids, list) or not all(
      isinstance(txid, str) for txid in txids
  ):
    raise RpcError("getrawmempool did not return transaction ids")
  found = []
  for start in range(0, len(txids), MAX_LOCK_QUERY):
    locks = node.call("getislocks", txids[start:start + MAX_LOCK_QUERY])
    if not isinstance(locks, list):
      raise RpcError("getislocks did not return an array")
    for lock in locks:
      if not isinstance(lock, dict):
        continue
      txid = lock.get("txid")
      inputs = lock.get("inputs")
      if not isinstance(txid, str) or not isinstance(inputs, list):
        raise RpcError("getislocks returned an incomplete lock")
      if isinstance(lock.get("hex"), str):
        found.append(lock)
  one = next((lock for lock in found if len(lock["inputs"]) == 1), None)
  many = max(found, key=lambda lock: len(lock["inputs"]), default=None)
  if one is None or many is None or len(many["inputs"]) < 2:
    raise RpcError("the mempool holds no locks with one and with more inputs")
  for label, lock in (("ONE", one), ("MANY", many)):
    txid = lock["txid"]
    inputs = lock["inputs"]
    count = "one input" if len(inputs) == 1 else f"{len(inputs)} inputs"
    lines.extend([
      f"    // {title} txid {txid}, {count}, from getislocks.",
      f"    constexpr char ISDLOCK_LIVE_{label}[] =",
      f'        "{lock["hex"]}";',
    ])
  return "\n".join(lines) + "\n"


if __name__ == "__main__":
  print_rendered(__doc__, render)
