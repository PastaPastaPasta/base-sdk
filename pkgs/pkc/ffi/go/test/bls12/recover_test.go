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

var _ = Describe("Recover", func() {
	scheme := bls12.NewBasicSchemeMPL()
	msg := []byte{1, 2, 3, 4}

	It("pairs each share with its id", func() {
		const m = 3
		q := newQuorum(5, m, msg)
		var skShares []*bls12.PrivateKey
		var pkShares []*bls12.G1Element
		var sigShares []*bls12.G2Element
		for _, id := range q.ids[1 : m+1] {
			skShare, err := bls12.ThresholdPrivateKeyShare(q.sks, id)
			Expect(err).NotTo(HaveOccurred())
			skShares = append(skShares, skShare)
			pkShares = append(pkShares, pubKey(skShare))
			sigShares = append(sigShares, scheme.Sign(skShare, msg))
		}

		recSk, err := bls12.ThresholdPrivateKeyRecover(skShares, q.ids[1:m+1])
		Expect(err).NotTo(HaveOccurred())
		Expect(recSk.EqualTo(q.sks[0])).To(BeTrue())
		recPk, err := bls12.ThresholdPublicKeyRecover(pkShares, q.ids[1:m+1])
		Expect(err).NotTo(HaveOccurred())
		Expect(recPk.EqualTo(q.pks[0])).To(BeTrue())
		recSig, err := bls12.ThresholdSignatureRecover(sigShares, q.ids[1:m+1])
		Expect(err).NotTo(HaveOccurred())
		Expect(recSig.EqualTo(q.sigs[0])).To(BeTrue())
	})

	It("recovers a legacy rules signature that verifies under the master key", func() {
		const m = 3
		q := newQuorum(5, m, msg)
		hash, ids := hashOf(9), q.ids[1:m+1]
		var sigShares []*bls12.G2Element
		for _, id := range ids {
			skShare, err := bls12.ThresholdPrivateKeyShare(q.sks, id)
			Expect(err).NotTo(HaveOccurred())
			sigShares = append(sigShares, bls12.ThresholdSign(skShare, hash))
		}

		sig, err := bls12.ThresholdSignatureRecover(sigShares, ids)
		Expect(err).NotTo(HaveOccurred())
		Expect(sig.EqualTo(bls12.ThresholdSign(q.sks[0], hash))).To(BeTrue())
		Expect(bls12.ThresholdVerify(q.pks[0], hash, sig)).To(BeTrue())
	})

	It("refuses malformed share sets", func() {
		q := newQuorum(5, 3, msg)
		_, err := bls12.ThresholdPublicKeyRecover(q.pks[:1], q.ids[:1])
		Expect(err).To(MatchError(bls12.ErrInsufficientShares))
		_, err = bls12.ThresholdSignatureRecover(q.sigs[:2], q.ids[:1])
		Expect(err).To(MatchError(bls12.ErrCountMismatch))
		_, err = bls12.ThresholdPrivateKeyRecover(q.sks[:2], []bls12.Hash{q.ids[0], q.ids[0]})
		Expect(err).To(MatchError(bls12.ErrDuplicateShareID))
	})
})
