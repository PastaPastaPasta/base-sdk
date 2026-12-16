/**
 * Copyright (c) 2026-present, The Dash Core developers
 * SPDX-License-Identifier: MIT
 * See the accompanying file LICENSE or https://opensource.org/license/MIT
 *
 * @id base-sdk/undeclared-secret
 * @name Secret type without a model row
 * @description A type named after secret material must be listed in
 *              `secretTypes` or hold a type that is.
 * @kind problem
 * @precision high
 * @problem.severity error
 * @tags security
 */

import dashpay.rust.common.ast
import dashpay.rust.common.filters
import dashpay.rust.common.secret.rules
import lib.crates
import lib.policy
import rust

from TypeItem t
where
  (t instanceof Struct or t instanceof Enum or t instanceof Union) and
  isEnforcedCrate(fileOf(t)) and
  not isTestCode(t) and
  isNamedSecret(t) and
  not Secrets::heldSecret(t)
select t, "type named after a secret has no `secretTypes` row"
