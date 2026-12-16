/**
 * Copyright (c) 2026-present, The Dash Core developers
 * SPDX-License-Identifier: MIT
 * See the accompanying file LICENSE or https://opensource.org/license/MIT
 *
 * @description Predicates for filtering types by context and shape.
 */

import dashpay.rust.common.filters
import rust

/**
 * Holds if `t` has a derive attribute but no expansions, indicating
 * the extractor could not semantically process the containing file.
 */
predicate hasUnexpandedDerive(TypeItem t) {
  exists(Attr a |
    a = t.getAnAttr() and
    pathName(a.getMeta().getMetaPath()) = "derive"
  ) and
  not exists(t.getADeriveMacroExpansion())
}

/** Holds if struct `s` has exactly one unnamed (tuple) field. */
predicate isSingleTupleField(Struct s) { count(s.getFieldList().(TupleFieldList).getField(_)) = 1 }

/** Holds if `t` has a lifetime parameter in its generic params. */
predicate hasLifetime(TypeItem t) {
  exists(t.getGenericParamList().getAGenericParam().(LifetimeParam))
}
