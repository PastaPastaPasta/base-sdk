//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package test_bls12

import (
	"bytes"
	"encoding/hex"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/pkgs/bls12"
)

func TestBLS12(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "bls12")
}

// filled returns n bytes of value v.
func filled(v byte, n int) []byte {
	return bytes.Repeat([]byte{v}, n)
}

// seed returns a 32-byte seed of value v.
func seed(v byte) []byte {
	return filled(v, 32)
}

func hashOf(v byte) bls12.Hash {
	var h bls12.Hash
	copy(h[:], seed(v))
	return h
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	Expect(err).NotTo(HaveOccurred())
	return b
}

func keyGen(s []byte) *bls12.PrivateKey {
	sk, err := bls12.NewBasicSchemeMPL().KeyGen(s)
	Expect(err).NotTo(HaveOccurred())
	return sk
}

func pubKey(sk *bls12.PrivateKey) *bls12.G1Element {
	pk, err := sk.G1Element()
	Expect(err).NotTo(HaveOccurred())
	return pk
}

// keyFromBytes parses a key, reducing it with modOrder.
func keyFromBytes(b []byte, modOrder bool) *bls12.PrivateKey {
	sk, err := bls12.PrivateKeyFromBytes(b, modOrder)
	Expect(err).NotTo(HaveOccurred())
	return sk
}

// referenceKeys are the two keys the reference signature vectors use.
func referenceKeys() (*bls12.PrivateKey, *bls12.PrivateKey) {
	secret2 := make([]byte, 32)
	for i := range secret2 {
		secret2[i] = byte(i * 314159 % 256)
	}
	return keyFromBytes(filled(1, 32), false), keyFromBytes(secret2, false)
}
