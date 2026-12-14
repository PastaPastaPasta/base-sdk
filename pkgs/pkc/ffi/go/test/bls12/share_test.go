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

// quorum is m master keys, their public keys and their basic signatures over
// msg, with n participant ids.
type quorum struct {
	ids  []bls12.Hash
	sks  []*bls12.PrivateKey
	pks  []*bls12.G1Element
	sigs []*bls12.G2Element
}

func newQuorum(n, m int, msg []byte) quorum {
	var q quorum
	for i := range n {
		// The bytes differ, so reading the id in the wrong order changes it.
		q.ids = append(q.ids, bls12.Hash{byte(i + 1), 2})
	}
	for i := range m {
		sk := keyFromBytes(seed(byte(i+11)), true)
		q.sks = append(q.sks, sk)
		q.pks = append(q.pks, pubKey(sk))
		q.sigs = append(q.sigs, bls12.NewBasicSchemeMPL().Sign(sk, msg))
	}
	return q
}

var _ = Describe("Share", func() {
	scheme := bls12.NewBasicSchemeMPL()
	msg := []byte{1, 2, 3, 4}

	It("reads an id as a big-endian integer for every share", func() {
		q := newQuorum(5, 3, msg)
		r, _ := new(big.Int).SetString("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", 16)
		id := q.ids[1]
		x := new(big.Int).SetBytes(id[:])
		want := new(big.Int)
		for i := len(q.sks) - 1; i >= 0; i-- {
			want.Mul(want, x).Add(want, new(big.Int).SetBytes(q.sks[i].Serialize())).Mod(want, r)
		}

		share, err := bls12.ThresholdPrivateKeyShare(q.sks, id)
		Expect(err).NotTo(HaveOccurred())
		Expect(new(big.Int).SetBytes(share.Serialize())).To(Equal(want))

		pkShare, err := bls12.ThresholdPublicKeyShare(q.pks, id)
		Expect(err).NotTo(HaveOccurred())
		Expect(pkShare.EqualTo(pubKey(share))).To(BeTrue())
		sigShare, err := bls12.ThresholdSignatureShare(q.sigs, id)
		Expect(err).NotTo(HaveOccurred())
		Expect(sigShare.EqualTo(scheme.Sign(share, msg))).To(BeTrue())
	})

	It("refuses a polynomial of one coefficient or a zero id", func() {
		q := newQuorum(5, 3, msg)
		_, err := bls12.ThresholdPrivateKeyShare(q.sks[:1], q.ids[0])
		Expect(err).To(MatchError(bls12.ErrInsufficientCoefficients))
		_, err = bls12.ThresholdSignatureShare(q.sigs, bls12.Hash{})
		Expect(err).To(MatchError(bls12.ErrZeroScalar))
	})
})
