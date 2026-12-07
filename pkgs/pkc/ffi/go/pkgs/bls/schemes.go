//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package bls

// #include <dashpay/pkc.h>
import "C"

// Generator derives keys from seeds.
type Generator interface {
	KeyGen(seed []byte) (*PrivateKey, error)
}

// BasicSchemeMPL is the IETF basic scheme.
type BasicSchemeMPL struct{}

// NewBasicSchemeMPL returns the IETF basic scheme.
func NewBasicSchemeMPL() *BasicSchemeMPL {
	return &BasicSchemeMPL{}
}

// KeyGen derives a key from a seed of at least 32 bytes.
func (s *BasicSchemeMPL) KeyGen(seed []byte) (*PrivateKey, error) {
	var sk PrivateKey
	if err := check(C.dashpkc_bls_sk_from_seed(ptr(seed), C.size_t(len(seed)), &sk.c)); err != nil {
		return nil, err
	}
	return &sk, nil
}

// SkToG1 returns the public key of sk. It panics on a zero-value key, which no
// constructor returns.
func (s *BasicSchemeMPL) SkToG1(sk *PrivateKey) *G1Element {
	return must(sk.G1Element())
}

// must unwraps a result whose error the types rule out, as a key or element
// is valid from construction on.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
