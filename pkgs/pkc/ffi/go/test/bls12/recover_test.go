//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package test_bls12

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/pkgs/bls"
)

var _ = Describe("Recover", func() {
	scheme := bls.NewBasicSchemeMPL()
	msg := []byte{1, 2, 3, 4}

	It("pairs each share with its id", func() {
		const m = 3
		q := newQuorum(5, m, msg)
		var skShares []*bls.PrivateKey
		var pkShares []*bls.G1Element
		var sigShares []*bls.G2Element
		for _, id := range q.ids[1 : m+1] {
			skShare, err := bls.ThresholdPrivateKeyShare(q.sks, id)
			Expect(err).NotTo(HaveOccurred())
			skShares = append(skShares, skShare)
			pkShares = append(pkShares, pubKey(skShare))
			sigShares = append(sigShares, scheme.Sign(skShare, msg))
		}

		recSk, err := bls.ThresholdPrivateKeyRecover(skShares, q.ids[1:m+1])
		Expect(err).NotTo(HaveOccurred())
		Expect(recSk.EqualTo(q.sks[0])).To(BeTrue())
		recPk, err := bls.ThresholdPublicKeyRecover(pkShares, q.ids[1:m+1])
		Expect(err).NotTo(HaveOccurred())
		Expect(recPk.EqualTo(q.pks[0])).To(BeTrue())
		recSig, err := bls.ThresholdSignatureRecover(sigShares, q.ids[1:m+1])
		Expect(err).NotTo(HaveOccurred())
		Expect(recSig.EqualTo(q.sigs[0])).To(BeTrue())
	})

	It("recovers a legacy rules signature that verifies under the master key", func() {
		const m = 3
		q := newQuorum(5, m, msg)
		hash, ids := hashOf(9), q.ids[1:m+1]
		var sigShares []*bls.G2Element
		for _, id := range ids {
			skShare, err := bls.ThresholdPrivateKeyShare(q.sks, id)
			Expect(err).NotTo(HaveOccurred())
			sigShares = append(sigShares, bls.ThresholdSign(skShare, hash))
		}

		sig, err := bls.ThresholdSignatureRecover(sigShares, ids)
		Expect(err).NotTo(HaveOccurred())
		Expect(sig.EqualTo(bls.ThresholdSign(q.sks[0], hash))).To(BeTrue())
		Expect(bls.ThresholdVerify(q.pks[0], hash, sig)).To(BeTrue())
	})

	It("refuses malformed share sets", func() {
		q := newQuorum(5, 3, msg)
		_, err := bls.ThresholdPublicKeyRecover(q.pks[:1], q.ids[:1])
		Expect(err).To(MatchError(bls.ErrInsufficientShares))
		_, err = bls.ThresholdSignatureRecover(q.sigs[:2], q.ids[:1])
		Expect(err).To(MatchError(bls.ErrCountMismatch))
		_, err = bls.ThresholdPrivateKeyRecover(q.sks[:2], []bls.Hash{q.ids[0], q.ids[0]})
		Expect(err).To(MatchError(bls.ErrDuplicateShareID))
	})
})
