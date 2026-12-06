//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package bls

// #include <dashpay/pkc.h>
import "C"

// Signer signs messages.
type Signer interface {
	Sign(sk *PrivateKey, msg []byte) *G2Element
}

// Generator derives keys from seeds.
type Generator interface {
	KeyGen(seed []byte) (*PrivateKey, error)
}

// Verifier checks signatures and aggregates of them.
type Verifier interface {
	Verify(pk *G1Element, msg []byte, sig *G2Element) bool
}

// Aggregator sums public keys and signatures.
type Aggregator interface {
	AggregatePubKeys(pks ...*G1Element) *G1Element
	AggregateSigs(sigs ...*G2Element) *G2Element
}

// Scheme is a complete set of signing rules.
type Scheme interface {
	Signer
	Generator
	Verifier
	Aggregator
	SkToG1(sk *PrivateKey) *G1Element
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
	if err := check(C.dashpkc_bls_sk_from_seed(basic, ptr(seed), C.size_t(len(seed)), &sk.c)); err != nil {
		return nil, err
	}
	return &sk, nil
}

// SkToG1 returns the public key of sk. It panics on a zero-value key, which no
// constructor returns.
func (s *BasicSchemeMPL) SkToG1(sk *PrivateKey) *G1Element {
	return must(sk.G1Element())
}

// Sign signs msg with sk. It panics on a zero-value key, which no constructor
// returns.
func (s *BasicSchemeMPL) Sign(sk *PrivateKey, msg []byte) *G2Element {
	var sig G2Element
	must(struct{}{}, check(C.dashpkc_bls_sign(&sk.c, ptr(msg), C.size_t(len(msg)), &sig.c)))
	return &sig
}

// Verify reports whether sig is the signature of pk over msg.
func (s *BasicSchemeMPL) Verify(pk *G1Element, msg []byte, sig *G2Element) bool {
	return C.dashpkc_bls_verify(&pk.c, ptr(msg), C.size_t(len(msg)), &sig.c) == C.DASHPKC_OK
}

// AggregatePubKeys sums pks, returning nil for no keys or an identity sum.
func (s *BasicSchemeMPL) AggregatePubKeys(pks ...*G1Element) *G1Element {
	return aggregatePubKeys(pks...)
}

// AggregateSigs sums sigs, returning nil for no signatures or an identity sum.
func (s *BasicSchemeMPL) AggregateSigs(sigs ...*G2Element) *G2Element {
	return aggregateSigs(sigs...)
}

// must unwraps a result whose error the types rule out, as a key or element
// is valid from construction on.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
