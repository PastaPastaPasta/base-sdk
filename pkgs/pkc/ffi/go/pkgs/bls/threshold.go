//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package bls

// #include <dashpay/pkc.h>
import "C"

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// HashSize is the size of a Hash.
const HashSize = sha256.Size

// Hash is a 32-byte digest, also used as a threshold participant id. An id
// reads as a big-endian integer.
type Hash [HashSize]byte

// HashFromString reads a hash from 64 hex digits that list its bytes in
// reverse.
func HashFromString(hexString string) (Hash, error) {
	var hash Hash
	data, err := hex.DecodeString(hexString)
	if err != nil {
		return hash, fmt.Errorf("bls: %w", err)
	}
	if len(data) != HashSize {
		return hash, ErrInvalidSize
	}
	for i, d := range data {
		hash[HashSize-(i+1)] = d
	}
	return hash, nil
}

// ThresholdSign signs hash with sk under legacy rules, keeping the IETF
// encoding of sk. It panics on a zero-value key, which no constructor returns.
func ThresholdSign(sk *PrivateKey, hash Hash) *G2Element {
	var sig G2Element
	must(struct{}{}, check(C.dashpkc_bls_sign_as(&sk.c, ptr(hash[:]), HashSize, &sig.c)))
	return &sig
}

// ThresholdVerify reports whether sig is the legacy rules signature of pk over
// hash.
func ThresholdVerify(pk *G1Element, hash Hash, sig *G2Element) bool {
	return C.dashpkc_bls_verify_as(&pk.c, ptr(hash[:]), HashSize, &sig.c) == C.DASHPKC_OK
}
