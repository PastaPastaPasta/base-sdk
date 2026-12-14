//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package test_bls12

import (
	"math/big"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/pkgs/bls12"
)

// One invalid encoding per type, from github.com/algorand/bls_sigs_ref,
// serdesZ.py.
var _ = Describe("G1ElementFromBytes", func() {
	DescribeTable("refuses",
		func(in string, want error) {
			pk, err := bls12.G1ElementFromBytes(unhex(in))
			Expect(pk).To(BeNil())
			Expect(err).To(MatchError(want))
		},
		Entry("a bad tag",
			"3a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaaa",
			bls12.ErrInvalidPublicKey),
		Entry("a short encoding",
			"9a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaa",
			bls12.ErrInvalidSize),
		Entry("a long encoding",
			"9a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaaaaa",
			bls12.ErrInvalidSize),
	)

	It("round trips a public key", func() {
		pk := pubKey(keyGen(seed(3)))
		back, err := bls12.G1ElementFromBytes(pk.Serialize())
		Expect(err).NotTo(HaveOccurred())
		Expect(back.EqualTo(pk)).To(BeTrue())
	})
})

var _ = Describe("G2ElementFromBytes", func() {
	DescribeTable("refuses",
		func(in string, want error) {
			sig, err := bls12.G2ElementFromBytes(unhex(in))
			Expect(sig).To(BeNil())
			Expect(err).To(MatchError(want))
		},
		Entry("a bad tag",
			"3a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaaa000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
			bls12.ErrInvalidSignature),
		Entry("a short identity",
			"c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
			bls12.ErrInvalidSize),
	)

	It("round trips a signature", func() {
		sig := bls12.NewBasicSchemeMPL().Sign(keyGen(seed(3)), []byte{1, 2, 3})
		back, err := bls12.G2ElementFromBytes(sig.Serialize())
		Expect(err).NotTo(HaveOccurred())
		Expect(back.EqualTo(sig)).To(BeTrue())
	})
})

var _ = Describe("PrivateKeyFromBytes", func() {
	order := unhex("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001")
	orderPlusOne := unhex("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000002")
	one := append(filled(0, 31), 1)

	It("refuses input other than 32 bytes", func() {
		for _, in := range [][]byte{nil, {}, filled(1, 31), filled(1, 33)} {
			sk, err := bls12.PrivateKeyFromBytes(in, false)
			Expect(sk).To(BeNil())
			Expect(err).To(MatchError(bls12.ErrInvalidSize))
		}
	})

	It("refuses a scalar at or above the order unless reducing", func() {
		_, err := bls12.PrivateKeyFromBytes(orderPlusOne, false)
		Expect(err).To(MatchError(bls12.ErrInvalidSecretKey))
		Expect(keyFromBytes(orderPlusOne, true).Serialize()).To(Equal(one))
	})

	It("reduces any bytes with modOrder", func() {
		want := new(big.Int).Mod(new(big.Int).SetBytes(filled(0xff, 32)), new(big.Int).SetBytes(order))
		Expect(keyFromBytes(filled(0xff, 32), true).Serialize()).To(Equal(want.FillBytes(make([]byte, 32))))
	})

	It("refuses a key that reduces to zero", func() {
		_, err := bls12.PrivateKeyFromBytes(order, true)
		Expect(err).To(MatchError(bls12.ErrZeroScalar))
		_, err = bls12.PrivateKeyFromBytes(filled(0, 32), false)
		Expect(err).To(MatchError(bls12.ErrInvalidSecretKey))
	})
})

// Vectors from the bls-signatures Go bindings, TestHashFromString.
var _ = Describe("HashFromString", func() {
	It("reads the bytes in reverse", func() {
		hash, err := bls12.HashFromString("0000000000000000000000000000000000000000000000000000000000000001")
		Expect(err).NotTo(HaveOccurred())
		Expect(hash).To(Equal(bls12.Hash{1}))
	})

	It("refuses input other than 32 bytes, or non-hex input", func() {
		_, err := bls12.HashFromString("")
		Expect(err).To(MatchError(bls12.ErrInvalidSize))
		_, err = bls12.HashFromString("000000000000000000000000000000000000000000000000000000000000000000")
		Expect(err).To(MatchError(bls12.ErrInvalidSize))
		_, err = bls12.HashFromString("_+")
		Expect(err).To(MatchError(ContainSubstring("invalid byte")))
	})
})
