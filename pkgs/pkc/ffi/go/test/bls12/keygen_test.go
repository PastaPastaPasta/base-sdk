//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package test_bls12

import (
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/pkgs/bls12"
)

var _ = Describe("KeyGen", func() {
	scheme := bls12.NewBasicSchemeMPL()

	It("refuses a seed shorter than 32 bytes", func() {
		_, err := scheme.KeyGen(filled(8, 31))
		Expect(err).To(MatchError(bls12.ErrInvalidKeyMaterial))
		_, err = scheme.KeyGen(filled(8, 32))
		Expect(err).NotTo(HaveOccurred())
	})

	It("matches the reference key", func() {
		sk := keyGen(seed(0))
		Expect(sk.HexString()).To(Equal("4a353be3dac091a0a7e640620372f5e1e2e4401717c1e79cac6ffba8f6905604"))
		Expect(pubKey(sk).HexString()).To(Equal("85695fcbc06cc4c4c9451f4dce21cbf8de3e5a13bf48f44cdbb18e2038ba7b8bb1632d7911ef1e2e08749bddbf165352"))
	})
})

var _ = Describe("PrivateKey", func() {
	It("formats as a placeholder under every verb", func() {
		sk := keyGen(seed(0))
		for _, out := range []string{
			fmt.Sprintf("%v", sk), fmt.Sprintf("%+v", *sk), fmt.Sprintf("%#v", sk),
			fmt.Sprintf("%x", sk), fmt.Sprintf("%d", *sk), fmt.Sprint([]*bls12.PrivateKey{sk}),
		} {
			Expect(out).To(ContainSubstring("bls12.PrivateKey(..)"))
		}
	})

	It("is refused once destroyed", func() {
		sk := keyGen(seed(0))
		sk.Destroy()
		Expect(sk.Serialize()).To(Equal(filled(0, 32)))
		_, err := sk.G1Element()
		Expect(err).To(MatchError(bls12.ErrInvalidSecretKey))
	})
})
