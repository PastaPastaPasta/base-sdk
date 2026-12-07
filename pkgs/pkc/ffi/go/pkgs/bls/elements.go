//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package bls

// #include <dashpay/pkc.h>
import "C"

import (
	"bytes"
	"encoding/hex"
)

// G1Element is a public key, a point in G1 other than the identity.
type G1Element struct {
	c C.dashpkc_bls_pk
}

// G1ElementFromBytes parses a 48-byte compressed public key.
func G1ElementFromBytes(data []byte) (*G1Element, error) {
	if len(data) != G1ElementSize {
		return nil, ErrInvalidSize
	}
	var pk G1Element
	if err := check(C.dashpkc_bls_pk_from_bytes(ptr(data), &pk.c)); err != nil {
		return nil, err
	}
	return &pk, nil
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
