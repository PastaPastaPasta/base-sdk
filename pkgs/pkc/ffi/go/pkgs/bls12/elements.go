//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package bls12

// #include <dashpay/pkc.h>
import "C"

import (
	"bytes"
	"encoding/hex"
)

// G1Element is a public key, a point in G1 other than the identity.
type G1Element struct {
	c C.dashpkc_bls12_pk
}

// G1ElementFromBytes parses a 48-byte compressed public key.
func G1ElementFromBytes(data []byte) (*G1Element, error) {
	if len(data) != G1ElementSize {
		return nil, ErrInvalidSize
	}
	var pk G1Element
	if err := check(C.dashpkc_bls12_pk_from_bytes(basic, ptr(data), &pk.c)); err != nil {
		return nil, err
	}
	return &pk, nil
}

// Add returns the sum of g and el, or nil when the sum is the identity.
func (g *G1Element) Add(el *G1Element) *G1Element {
	return aggregatePubKeys(g, el)
}

// EqualTo reports whether g and el are one point.
func (g *G1Element) EqualTo(el *G1Element) bool {
	return g.c == el.c
}

// Serialize returns the 48-byte compressed encoding of g.
func (g *G1Element) Serialize() []byte {
	return bytes.Clone(view(&g.c.bytes[0], G1ElementSize))
}

// HexString returns the encoding of g in hex.
func (g *G1Element) HexString() string {
	return hex.EncodeToString(view(&g.c.bytes[0], G1ElementSize))
}

// G2Element is a signature, a point in G2 other than the identity.
type G2Element struct {
	c C.dashpkc_bls12_sig
}

// G2ElementFromBytes parses a 96-byte compressed signature.
func G2ElementFromBytes(data []byte) (*G2Element, error) {
	if len(data) != G2ElementSize {
		return nil, ErrInvalidSize
	}
	var sig G2Element
	if err := check(C.dashpkc_bls12_sig_from_bytes(basic, ptr(data), &sig.c)); err != nil {
		return nil, err
	}
	return &sig, nil
}

// Add returns the sum of g and el, or nil when the sum is the identity.
func (g *G2Element) Add(el *G2Element) *G2Element {
	return aggregateSigs(g, el)
}

// EqualTo reports whether g and el are one point.
func (g *G2Element) EqualTo(el *G2Element) bool {
	return g.c == el.c
}

// Serialize returns the 96-byte compressed encoding of g.
func (g *G2Element) Serialize() []byte {
	return bytes.Clone(view(&g.c.bytes[0], G2ElementSize))
}

// HexString returns the encoding of g in hex.
func (g *G2Element) HexString() string {
	return hex.EncodeToString(view(&g.c.bytes[0], G2ElementSize))
}

func aggregatePubKeys(pks ...*G1Element) *G1Element {
	in := pkList(pks)
	var pk G1Element
	if check(C.dashpkc_bls12_pk_aggregate(first(in), C.size_t(len(in)), &pk.c)) != nil {
		return nil
	}
	return &pk
}

func aggregateSigs(sigs ...*G2Element) *G2Element {
	in := sigList(sigs)
	var sig G2Element
	if check(C.dashpkc_bls12_sig_aggregate(first(in), C.size_t(len(in)), &sig.c)) != nil {
		return nil
	}
	return &sig
}

func pkList(pks []*G1Element) []C.dashpkc_bls12_pk {
	out := make([]C.dashpkc_bls12_pk, len(pks))
	for i, pk := range pks {
		out[i] = pk.c
	}
	return out
}

func sigList(sigs []*G2Element) []C.dashpkc_bls12_sig {
	out := make([]C.dashpkc_bls12_sig, len(sigs))
	for i, sig := range sigs {
		out[i] = sig.c
	}
	return out
}
