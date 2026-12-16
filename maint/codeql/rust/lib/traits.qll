/**
 * Copyright (c) 2026-present, The Dash Core developers
 * SPDX-License-Identifier: MIT
 * See the accompanying file LICENSE or https://opensource.org/license/MIT
 *
 * @description Helpers for impls qualified by crate and for declaration order.
 */

import dashpay.rust.common.traits
import rust

/** Gets the path of the trait `i` implements. */
private Path implTraitPath(Impl i) { result = i.getTraitTy().(PathTypeRepr).getPath() }

/**
 * Holds if `over` in `i` overrides the default body that `decl` supplies
 * in trait `t`, i.e. both layers define the same method name and the
 * trait's declaration carries a body of its own.
 */
predicate overridesDefault(Trait t, Function decl, Impl i, Function over) {
  decl = traitMethod(t) and
  decl.hasBody() and
  implTraitName(i) = nameOf(t) and
  over = implItem(i) and
  nameOf(over) = nameOf(decl)
}

/** Gets a method declared directly in `t`'s associated item list. */
private Function traitMethod(Trait t) { result = t.getAssocItemList().getAnAssocItem() }

/** Materialises manual impl metadata for join efficiency. */
pragma[nomagic]
private predicate manualImplInfo(Impl i, File f, string selfName, string traitName, AstNode scope) {
  f = fileOf(i) and
  selfName = implSelfName(i) and
  traitName = implTraitName(i) and
  not isMacroGenerated(i) and
  scope = i.(AstNode).getParentNode()
}

/** Materialises macro impl metadata for join efficiency. */
pragma[nomagic]
private predicate macroImplInfo(MacroItems m, Impl i, File f, string selfName, string traitName) {
  i = m.getItem(_) and
  f = fileOf(i) and
  selfName = implSelfName(i) and
  traitName = implTraitName(i)
}

/**
 * Holds if `i`'s trait reference carries a type or const argument, naming
 * `From<Foo>` rather than `Copy`. A lifetime does not count, since
 * `Deserialize<'de>` is still a property of the type.
 */
private predicate hasTraitTypeArg(Impl i) {
  exists(GenericArg a |
    a = implTraitPath(i).getSegment().getGenericArgList().getAGenericArg() and
    not a instanceof LifetimeArg
  )
}

/**
 * Holds if `t` implements `traitName` and the trait takes no type argument,
 * through a derive, a hand-written impl, or a macro. Parameterised traits are
 * excluded.
 */
predicate implementsPlainTrait(TypeItem t, string traitName) {
  exists(Impl i |
    i.getSelf() = t and
    fileOf(i).fromSource() and
    not hasTraitTypeArg(i) and
    traitName = implTraitName(i)
  )
}

/**
 * Holds if `t` implements `traitName` qualified under `crate`, with the trait
 * path spelled `<crate>::<traitName>`.
 */
predicate implementsTraitInCrate(TypeItem t, string traitName, string crate) {
  exists(Impl i, Path p |
    i.getSelf() = t and
    p = implTraitPath(i) and
    pathName(p) = traitName and
    pathQualifierName(p) = crate
  )
}

/**
 * Binds a hand-written `impl Trait for t` that is not from a
 * cfg_attr-gated derive (which escapes MacroItems wrapping but
 * always falls inside the type definition span).
 */
pragma[nomagic]
predicate manualTraitImpl(TypeItem t, string trait, Impl i, int line) {
  manualImplInfo(i, fileOf(t), nameOf(t), trait, t.(AstNode).getParentNode()) and
  line = startLine(i) and
  not lineWithin(line, t)
}

/** Binds a macro-generated (non-derive) `impl Trait for t`. */
pragma[nomagic]
predicate macroTraitImpl(TypeItem t, string trait, Impl i, int line) {
  exists(MacroItems m |
    macroImplInfo(m, i, fileOf(t), nameOf(t), trait) and
    not m = t.getADeriveMacroExpansion() and
    line = startLine(i)
  )
}

/** Binds an inherent impl (no trait) for `t`. */
pragma[nomagic]
predicate inherentImpl(TypeItem t, Impl i, int line) {
  not isMacroGenerated(i) and
  fileOf(i) = fileOf(t) and
  implSelfName(i) = nameOf(t) and
  not exists(implTraitName(i)) and
  i.(AstNode).getParentNode() = t.(AstNode).getParentNode() and
  line = startLine(i)
}
