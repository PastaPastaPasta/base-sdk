//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package test

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/pkgs/bls"
)

var _ = Describe("Aggregate", func() {
	scheme := bls.NewBasicSchemeMPL()

	It("matches the reference aggregate of fixed keys", func() {
		sk1, sk2 := referenceKeys()
		msg := []byte{3, 1, 4, 1, 5, 9}
		Expect(scheme.AggregateSigs(scheme.Sign(sk1, msg), scheme.Sign(sk2, msg)).HexString()).To(Equal("987cfd3bcd62280287027483f29c55245ed831f51dd6bd999a6ff1a1f1f1f0b647778b0167359c71505558a76e158e66181ee5125905a642246b01e7fa5ee53d68a4fe9bfb29a8e26601f0b9ad577ddd18876a73317c216ea61f430414ec51c5"))
	})

	It("sums every key and signature it is given", func() {
		msg := []byte{100, 2, 254, 88, 90, 45, 23}
		sk1, sk2 := keyGen(seed(7)), keyGen(seed(8))
		aggSk := bls.PrivateKeyAggregate(sk1, sk2)
		Expect(pubKey(aggSk).EqualTo(pubKey(sk1).Add(pubKey(sk2)))).To(BeTrue())
		aggSig := scheme.AggregateSigs(scheme.Sign(sk1, msg), scheme.Sign(sk2, msg))
		Expect(scheme.Sign(aggSk, msg).EqualTo(aggSig)).To(BeTrue())
	})

	It("returns nil for nothing to sum", func() {
		Expect(scheme.AggregateSigs()).To(BeNil())
		Expect(scheme.AggregatePubKeys()).To(BeNil())
		Expect(bls.PrivateKeyAggregate()).To(BeNil())
	})
})
