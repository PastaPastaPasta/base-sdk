//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package test

import (
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	_ "github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/pkgs/bls"
)

func TestBLS(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "bls")
}
