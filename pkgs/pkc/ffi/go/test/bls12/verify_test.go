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

var _ = Describe("Verify", func() {
	scheme := bls12.NewBasicSchemeMPL()
	msg := []byte{100, 2, 254, 88, 90, 45, 23}

	It("accepts a signature over its own message only", func() {
		sk := keyGen(seed(1))
		sig := scheme.Sign(sk, msg)
		Expect(scheme.Verify(scheme.SkToG1(sk), msg, sig)).To(BeTrue())
		Expect(scheme.Verify(scheme.SkToG1(sk), msg[1:], sig)).To(BeFalse())
	})

	It("refuses a signature by another key", func() {
		sk1, sk2 := keyGen(seed(0)), keyGen(seed(1))
		Expect(scheme.Verify(pubKey(sk1), msg, scheme.Sign(sk2, msg))).To(BeFalse())
	})

	It("checks legacy and basic signatures each under its own rules", func() {
		sk := keyGen(seed(4))
		pk := pubKey(sk)
		hash := hashOf(9)
		legacy := bls12.ThresholdSign(sk, hash)
		basic := scheme.Sign(sk, hash[:])

		Expect(bls12.ThresholdVerify(pk, hash, legacy)).To(BeTrue())
		Expect(scheme.Verify(pk, hash[:], legacy)).To(BeFalse())
		Expect(scheme.Verify(pk, hash[:], basic)).To(BeTrue())
		Expect(bls12.ThresholdVerify(pk, hash, basic)).To(BeFalse())
	})
})
