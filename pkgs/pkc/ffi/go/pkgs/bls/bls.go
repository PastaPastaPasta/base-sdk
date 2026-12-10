//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package bls

// #cgo CFLAGS: -I${SRCDIR}/../../../c/include -I${SRCDIR}/../../../../../../meta/ffi/include -DDASHPAY_STATIC
// #cgo LDFLAGS: ${SRCDIR}/../../../../../../target/release/libdashpkc.a
// #cgo darwin LDFLAGS: -liconv -lm
// #cgo linux LDFLAGS: -lm -ldl -lpthread
// #cgo windows LDFLAGS: -lkernel32 -lntdll -luserenv -lws2_32 -ldbghelp -lsynchronization
// #include <dashpay/pkc.h>
import "C"
