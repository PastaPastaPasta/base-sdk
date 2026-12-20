//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package bls12

// pkg-config finds the library on Unix systems. Windows has no pkg-config, so
// a Windows build names the headers in CGO_CFLAGS and the archive in
// CGO_LDFLAGS.

// #cgo CFLAGS: -DDASHPAY_STATIC
// #cgo !windows pkg-config: dash-pkc
// #cgo darwin LDFLAGS: -liconv -lm
// #cgo linux LDFLAGS: -lm -ldl -lpthread
// #cgo windows LDFLAGS: -lkernel32 -lntdll -luserenv -lws2_32 -ldbghelp -lsynchronization
// #include <dashpay/pkc.h>
import "C"

import (
	"errors"
	"unsafe"
)

// Error is a failure the native library reports.
type Error int32

// Failures the native library reports, comparable with errors.Is.
const (
	ErrFFIInvalidInput          Error = C.DASHPKC_ERR_FFI_INVALID_INPUT
	ErrCountMismatch            Error = C.DASHPKC_ERR_COUNT_MISMATCH
	ErrDuplicateMessage         Error = C.DASHPKC_ERR_DUPLICATE_MESSAGE
	ErrDuplicateShareID         Error = C.DASHPKC_ERR_DUPLICATE_SHARE_ID
	ErrEmptyAggregation         Error = C.DASHPKC_ERR_EMPTY_AGGREGATION
	ErrIndexOutOfRange          Error = C.DASHPKC_ERR_INDEX_OUT_OF_RANGE
	ErrIndexTooLarge            Error = C.DASHPKC_ERR_INDEX_TOO_LARGE
	ErrInsufficientCoefficients Error = C.DASHPKC_ERR_INSUFFICIENT_COEFFICIENTS
	ErrInsufficientShares       Error = C.DASHPKC_ERR_INSUFFICIENT_SHARES
	ErrInvalidCiphertextLength  Error = C.DASHPKC_ERR_INVALID_CIPHERTEXT_LENGTH
	ErrInvalidIVSeed            Error = C.DASHPKC_ERR_INVALID_IV_SEED
	ErrInvalidKeyMaterial       Error = C.DASHPKC_ERR_INVALID_KEY_MATERIAL
	ErrInvalidPlaintextLength   Error = C.DASHPKC_ERR_INVALID_PLAINTEXT_LENGTH
	ErrInvalidPublicKey         Error = C.DASHPKC_ERR_INVALID_PUBLIC_KEY
	ErrInvalidSecretKey         Error = C.DASHPKC_ERR_INVALID_SECRET_KEY
	ErrInvalidSignature         Error = C.DASHPKC_ERR_INVALID_SIGNATURE
	ErrInvalidThreshold         Error = C.DASHPKC_ERR_INVALID_THRESHOLD
	ErrInvalidTweak             Error = C.DASHPKC_ERR_INVALID_TWEAK
	ErrVerifyFailed             Error = C.DASHPKC_ERR_VERIFY_FAILED
	ErrZeroScalar               Error = C.DASHPKC_ERR_ZERO_SCALAR
	ErrDecryptFailed            Error = C.DASHPKC_ERR_DECRYPT_FAILED
	ErrEnvelopeTooLarge         Error = C.DASHPKC_ERR_ENVELOPE_TOO_LARGE
)

var messages = map[Error]string{
	ErrFFIInvalidInput:          "invalid input to the native library",
	ErrCountMismatch:            "paired input counts differ",
	ErrDuplicateMessage:         "repeated message in a distinct-message aggregate",
	ErrDuplicateShareID:         "duplicate share id in recovery set",
	ErrEmptyAggregation:         "no items provided for aggregation",
	ErrIndexOutOfRange:          "recipient index past the end of the message",
	ErrIndexTooLarge:            "recipient index above the supported maximum",
	ErrInsufficientCoefficients: "fewer than two master values to evaluate a share",
	ErrInsufficientShares:       "not enough shares to recover",
	ErrInvalidCiphertextLength:  "ciphertext is empty or not a whole number of cipher blocks",
	ErrInvalidIVSeed:            "initialisation vector seed is all zeroes",
	ErrInvalidKeyMaterial:       "seed shorter than 32 bytes",
	ErrInvalidPlaintextLength:   "plaintext is empty or not a whole number of cipher blocks",
	ErrInvalidPublicKey:         "invalid public key bytes",
	ErrInvalidSecretKey:         "invalid secret key bytes",
	ErrInvalidSignature:         "invalid signature bytes",
	ErrInvalidThreshold:         "threshold is below 2, exceeds id count or no ids supplied",
	ErrInvalidTweak:             "tweak is not below the group order, or the result is the identity",
	ErrVerifyFailed:             "signature verification failed",
	ErrZeroScalar:               "input reduces to zero in the scalar field",
	ErrDecryptFailed:            "envelope does not authenticate under this key",
	ErrEnvelopeTooLarge:         "envelope encodes past its size bound",
}

// Error describes the failure.
func (e Error) Error() string {
	if msg, ok := messages[e]; ok {
		return "bls12: " + msg
	}
	return "bls12: unknown native error"
}

// ErrInvalidSize reports input bytes of the wrong length for their type.
var ErrInvalidSize = errors.New("bls12: input has the wrong size")

// Sizes of the serialized values.
const (
	PrivateKeySize = C.DASHPKC_BLS12_SK_SIZE
	G1ElementSize  = C.DASHPKC_BLS12_PK_SIZE
	G2ElementSize  = C.DASHPKC_BLS12_SIG_SIZE
)

// basic tags every value this package makes, as IETF encoded.
const basic = C.DASHPKC_BLS_SCHEME_BASIC

func check(status C.dashpkc_status) error {
	if status == C.DASHPKC_OK {
		return nil
	}
	return Error(status)
}

// ptr is the address of a buffer's first byte, or nil when it has none.
func ptr(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

// view is the n bytes at p, borrowed.
func view(p *C.uint8_t, n int) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(p)), n)
}

// first is the address of a list's first item, or nil when it has none.
func first[T any](items []T) *T {
	if len(items) == 0 {
		return nil
	}
	return &items[0]
}
