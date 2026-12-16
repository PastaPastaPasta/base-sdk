/**
 * Copyright (c) 2026-present, The Dash Core developers
 * SPDX-License-Identifier: MIT
 * See the accompanying file LICENSE or https://opensource.org/license/MIT
 *
 * @description AST node accessors and navigation for the preamble rules.
 */

import dashpay.rust.common.ast
import rust

/** Gets an attribute of a preamble item (Use, Module, or ExternCrate). */
private Attr itemAttr(Item item) {
  result = item.(Use).getAnAttr() or
  result = item.(Module).getAnAttr() or
  result = item.(ExternCrate).getAnAttr()
}

/**
 * Gets the effective start line of `item`, accounting for leading
 * attributes (e.g. `#[cfg(...)]`).
 */
int effectiveStart(Item item) {
  if exists(itemAttr(item))
  then result = min(Attr a | a = itemAttr(item) | startLine(a))
  else result = startLine(item)
}

/** Gets the root (qualifier-less) segment of path `p`. */
private Path rootPath(Path p) {
  result = p.getQualifier*() and
  not exists(result.getQualifier())
}

/** Holds if module `m` is not nested inside another module. */
predicate isRootModule(Module m) {
  not exists(Module enclosing | m.getParentNode() = enclosing.getItemList())
}

/** Gets the first path segment of use declaration `u`. */
string usePrefix(Use u) { result = pathName(rootPath(u.getUseTree().getPath())) }
