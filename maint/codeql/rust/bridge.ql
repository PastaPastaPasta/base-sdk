/**
 * Copyright (c) 2026-present, The Dash Core developers
 * SPDX-License-Identifier: MIT
 * See the accompanying file LICENSE or https://opensource.org/license/MIT
 *
 * @id base-sdk/secret-bridge
 * @name Secret wire type on a non-wiping encoder
 * @description Encodable secret types must stage through the erasing encoder.
 * @kind problem
 * @precision high
 * @problem.severity error
 * @tags security
 */

import dashpay.rust.common.secret.rules
import rust

/**
 * Holds if `t` reaches the wire through the erasing encoder.
 *
 * `impl_stype!` and `impl_sbytes!` emit `type Encoder = ArrEncoder<N>`. The
 * plain `impl_type!` and `impl_bytes!` emit `type Encoder = VecEncoder`.
 */
predicate usesSecretBridge(TypeItem t) {
  exists(Impl i, TypeAlias ta |
    i.getSelf() = t and
    implTraitName(i) = "Encodable" and
    ta = implItem(i) and
    nameOf(ta) = "Encoder" and
    typeHead(ta.getTypeRepr()) = "ArrEncoder"
  )
}

from TypeItem t
where
  Secrets::enforcedSecretType(t) and
  implementsTrait(t, "Encodable") and
  not usesSecretBridge(t) and
  not Secrets::ignoreLeakAt(t)
select t, "secret wire type stages through a non-wiping encoder"
