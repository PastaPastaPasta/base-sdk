/**
 * Copyright (c) 2026-present, The Dash Core developers
 * SPDX-License-Identifier: MIT
 * See the accompanying file LICENSE or https://opensource.org/license/MIT
 *
 * @id base-sdk/unresolved-model-row
 * @name Model row with a missing parent or dependency item
 * @description A model row must name an item that exists, in a dependency as
 *              well as in the workspace.
 * @kind problem
 * @precision high
 * @problem.severity error
 * @tags maintainability
 */

import dashpay.rust.common.fmt
import dashpay.rust.common.paths
import dashpay.rust.common.secret.rules
import lib.crates
import lib.policy
import rust

/**
 * Gets the root file of the first enforced crate. Model files are outside the
 * database, so their findings are reported there.
 */
SourceFile modelAnchor() {
  result =
    min(SourceFile sf |
      isEnforcedCrate(sf.getFile()) and sf.getFile().getBaseName() = "lib.rs"
    |
      sf order by sf.getFile().getAbsolutePath()
    )
}

from ModelPath p
where
  not exists(itemOf(p)) and
  // `rust/zeroize/unresolved-model-row` reports dangling rows of its own pack
  // beside the parent, and doesn't read `publicTypes`.
  (not danglingRow(p) or p instanceof PublicTypePath)
select modelAnchor(), fmt("model row `{0}` names no item", p)
