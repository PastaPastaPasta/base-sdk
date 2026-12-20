//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package test_bls12

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/pkgs/bls12"
)

var _ = Describe("Aggregate", func() {
	scheme := bls12.NewBasicSchemeMPL()

	It("matches the reference aggregate of fixed keys", func() {
		sk1, sk2 := referenceKeys()
		msg := []byte{3, 1, 4, 1, 5, 9}
		Expect(scheme.AggregateSigs(scheme.Sign(sk1, msg), scheme.Sign(sk2, msg)).HexString()).To(Equal("987cfd3bcd62280287027483f29c55245ed831f51dd6bd999a6ff1a1f1f1f0b647778b0167359c71505558a76e158e66181ee5125905a642246b01e7fa5ee53d68a4fe9bfb29a8e26601f0b9ad577ddd18876a73317c216ea61f430414ec51c5"))
	})

	It("matches the reference aggregates of seeded keys and verifies them", func() {
		msgs := [][]byte{{7, 8, 9}, {10, 11, 12}, {1, 2, 3}, {1, 2, 3, 4}, {1, 2}}
		sk1, sk2 := keyGen(seed(0)), keyGen(seed(1))
		pk1, pk2 := pubKey(sk1), pubKey(sk2)
		sig1 := scheme.Sign(sk1, msgs[0])

		aggSig1 := scheme.AggregateSigs(sig1, scheme.Sign(sk2, msgs[1]))
		Expect(aggSig1.HexString()).To(Equal("aee003c8cdaf3531b6b0ca354031b0819f7586b5846796615aee8108fec75ef838d181f9d244a94d195d7b0231d4afcf06f27f0cc4d3c72162545c240de7d5034a7ef3a2a03c0159de982fbc2e7790aeb455e27beae91d64e077c70b5506dea3"))
		pks := []*bls12.G1Element{pk1, pk2}
		Expect(scheme.AggregateVerify(pks, msgs[:2], aggSig1)).To(BeTrue())
		Expect(scheme.AggregateVerify(pks, msgs[:2], sig1)).To(BeFalse())

		aggSig2 := scheme.AggregateSigs(scheme.Sign(sk1, msgs[2]), scheme.Sign(sk1, msgs[3]), scheme.Sign(sk2, msgs[4]))
		Expect(aggSig2.HexString()).To(Equal("a0b1378d518bea4d1100adbc7bdbc4ff64f2c219ed6395cd36fe5d2aa44a4b8e710b607afd965e505a5ac3283291b75413d09478ab4b5cfbafbeea366de2d0c0bcf61deddaa521f6020460fd547ab37659ae207968b545727beba0a3c5572b9c"))
		pks = []*bls12.G1Element{pk1, pk1, pk2}
		Expect(scheme.AggregateVerify(pks, msgs[2:], aggSig2)).To(BeTrue())
		Expect(scheme.AggregateVerify(pks, msgs[2:], aggSig1)).To(BeFalse())
	})

	It("sums every key and signature it is given", func() {
		msg := []byte{100, 2, 254, 88, 90, 45, 23}
		sk1, sk2 := keyGen(seed(7)), keyGen(seed(8))
		aggSk := bls12.PrivateKeyAggregate(sk1, sk2)
		Expect(pubKey(aggSk).EqualTo(pubKey(sk1).Add(pubKey(sk2)))).To(BeTrue())
		aggSig := scheme.AggregateSigs(scheme.Sign(sk1, msg), scheme.Sign(sk2, msg))
		Expect(scheme.Sign(aggSk, msg).EqualTo(aggSig)).To(BeTrue())
	})

	It("refuses keys and messages of different counts", func() {
		sk := keyGen(seed(1))
		sig := scheme.Sign(sk, []byte{1})
		Expect(scheme.AggregateVerify([]*bls12.G1Element{pubKey(sk)}, nil, sig)).To(BeFalse())
	})

	It("returns nil for nothing to sum", func() {
		Expect(scheme.AggregateSigs()).To(BeNil())
		Expect(scheme.AggregatePubKeys()).To(BeNil())
		Expect(bls12.PrivateKeyAggregate()).To(BeNil())
	})
})
