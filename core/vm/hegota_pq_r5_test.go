// Copyright 2026 IoTeX Foundation
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package vm

import (
	"bytes"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// TestNewAccountGasChargedAfterBalanceCheck verifies Round 5 Item 1:
// params.CallNewAccountGas (25,000) is charged strictly AFTER the balance check
// in value-bearing frames, contract APPROVE frames (including fallback second
// paymasters and self-subcall observation), and default codeless VERIFY APPROVE
// frames, tested on both sides of the 25,000 gas threshold.
func TestNewAccountGasChargedAfterBalanceCheck(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()

	t.Run("ValueFrameInsufficientBalanceBothSidesOf25000", func(t *testing.T) {
		sender := common.HexToAddress("0x0000000000000000000000000000000000050101")
		paymaster := common.HexToAddress("0x0000000000000000000000000000000000050102")
		coldEmpty := common.HexToAddress("0x0000000000000000000000000000000000050103")
		warmEmpty := common.HexToAddress("0x0000000000000000000000000000000000050104")

		// Test frame gas limits both below (10,000 and 27,000 < 27,600) and above (60,000 > 27,600)
		// the 25,000 + entry-access threshold.
		for _, limit := range []uint64{10_000, 27_000, 60_000} {
			sdb := newR3StateDB(t)
			sdb.CreateAccount(sender)
			sdb.SetCode(sender, makeApproveCode(nil, byte(types.ApproveExecution)), tracing.CodeChangeUnspecified)
			sdb.AddBalance(sender, uint256.NewInt(50), tracing.BalanceChangeUnspecified)
			sdb.CreateAccount(paymaster)
			sdb.SetCode(paymaster, makeApproveCode(nil, byte(types.ApprovePayment)), tracing.CodeChangeUnspecified)
			sdb.AddBalance(paymaster, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

			// 1. Direct executeNonProofFrame assertion: error MUST be ErrInsufficientBalance (not ErrOutOfGas)
			//    and GasUsed MUST be only the frame-entry access cost (2,600 cold / 100 warm).
			evmDirect, rules := newR3EVM(cfg, sdb.Copy(), big.NewInt(1))
			precompiles := ActivePrecompiles(rules)
			evmDirect.StateDB.Prepare(rules, sender, evmDirect.Context.Coinbase, nil, precompiles, nil)

			coldFrame := types.Frame{
				Mode:      types.ModeSender,
				Target:    &coldEmpty,
				GasLimits: types.Limits{Execution: limit},
				Value:     uint256.NewInt(51), // > sender balance (50)
			}
			fctx := &FrameContext{Sender: sender, Frames: []types.Frame{coldFrame}, SenderApproved: true}
			evmDirect.TxContext.FrameContext = fctx
			recCold, errCold := executeNonProofFrame(evmDirect, fctx, &fctx.Frames[0], sender, precompiles)
			if !errors.Is(errCold, ErrInsufficientBalance) {
				t.Fatalf("limit=%d cold empty value frame err = %v, want ErrInsufficientBalance", limit, errCold)
			}
			if recCold.Status != FrameStatusFailed || recCold.GasUsed != params.ColdAccountAccessCostEIP2929 {
				t.Fatalf("limit=%d cold empty value frame receipt = %+v, want status=0 gasUsed=%d", limit, recCold, params.ColdAccountAccessCostEIP2929)
			}

			// Warm empty target direct check:
			evmDirect.StateDB.AddAddressToAccessList(warmEmpty)
			warmFrame := types.Frame{
				Mode:      types.ModeSender,
				Target:    &warmEmpty,
				GasLimits: types.Limits{Execution: limit},
				Value:     uint256.NewInt(51),
			}
			fctxWarm := &FrameContext{Sender: sender, Frames: []types.Frame{warmFrame}, SenderApproved: true}
			evmDirect.TxContext.FrameContext = fctxWarm
			recWarm, errWarm := executeNonProofFrame(evmDirect, fctxWarm, &fctxWarm.Frames[0], sender, precompiles)
			if !errors.Is(errWarm, ErrInsufficientBalance) {
				t.Fatalf("limit=%d warm empty value frame err = %v, want ErrInsufficientBalance", limit, errWarm)
			}
			if recWarm.Status != FrameStatusFailed || recWarm.GasUsed != params.WarmStorageReadCostEIP2929 {
				t.Fatalf("limit=%d warm empty value frame receipt = %+v, want status=0 gasUsed=%d", limit, recWarm, params.WarmStorageReadCostEIP2929)
			}

			// 2. Full ExecuteFrameTx assertion across cold empty and warm empty targets.
			ftx := &types.FrameTx{
				ChainID: uint256.MustFromBig(cfg.ChainID),
				Sender:  sender,
				Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
				Frames: []types.Frame{
					{Mode: types.ModeVerify, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 10_000}, Value: new(uint256.Int)},
					{Mode: types.ModeVerify, Target: &paymaster, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: 10_000}, Value: new(uint256.Int)},
					// Frame 2: cold empty target, value 51 > 50 -> fails at balance check (GasUsed = 2,600)
					{Mode: types.ModeSender, Target: &coldEmpty, GasLimits: types.Limits{Execution: limit}, Value: uint256.NewInt(51)},
					// Frame 3: zero-value touch warms warmEmpty without funding it (GasUsed = 2,600)
					{Mode: types.ModeSender, Target: &warmEmpty, GasLimits: types.Limits{Execution: 10_000}, Value: new(uint256.Int)},
					// Frame 4: warm empty target, value 51 > 50 -> fails at balance check (GasUsed = 100)
					{Mode: types.ModeSender, Target: &warmEmpty, GasLimits: types.Limits{Execution: limit}, Value: uint256.NewInt(51)},
				},
			}
			evm, _ := newR3EVM(cfg, sdb, big.NewInt(1))
			res, err := ExecuteFrameTx(evm, ftx, precompiles, FrameExecConfig{})
			if err != nil {
				t.Fatalf("limit=%d ExecuteFrameTx failed: %v", limit, err)
			}
			if r := res.FrameReceipts[2]; r.Status != FrameStatusFailed || r.GasUsed != params.ColdAccountAccessCostEIP2929 {
				t.Fatalf("limit=%d cold empty frame receipt = %+v, want status=0 gasUsed=%d", limit, r, params.ColdAccountAccessCostEIP2929)
			}
			if r := res.FrameReceipts[4]; r.Status != FrameStatusFailed || r.GasUsed != params.WarmStorageReadCostEIP2929 {
				t.Fatalf("limit=%d warm empty frame receipt = %+v, want status=0 gasUsed=%d", limit, r, params.WarmStorageReadCostEIP2929)
			}
			if !sdb.Empty(coldEmpty) || !sdb.Empty(warmEmpty) {
				t.Fatalf("limit=%d empty targets must remain empty", limit)
			}
			if got := sdb.GetBalance(sender).Uint64(); got != 50 {
				t.Fatalf("limit=%d sender balance = %d, want 50", limit, got)
			}
		}
	})

	t.Run("ContractApproveInsufficientPayerBalanceAndFallbackPaymaster", func(t *testing.T) {
		const senderKeyHex = "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d"
		priv, _ := crypto.HexToECDSA(senderKeyHex)
		emptySender := crypto.PubkeyToAddress(priv.PublicKey)

		poorPaymaster := common.HexToAddress("0x0000000000000000000000000000000000050201")
		richPaymaster := common.HexToAddress("0x0000000000000000000000000000000000050202")
		// PUSH1 2 (3) + PUSH1 0 (3) + PUSH1 0 (3) + APPROVE (0 on revert) = 9 + 2,600 cold entry = 2,609
		const revertApproveGas = params.ColdAccountAccessCostEIP2929 + 9
		const paidApproveGas = revertApproveGas + params.CallNewAccountGas // 27,609

		for _, limit := range []uint64{10_000, 27_000, 60_000} {
			// A. Single contract paymaster in ModeVerify with insufficient balance:
			//    must fail with ErrExecutionReverted (NOT ErrOutOfGas) and use 2,609 gas on both sides of 25,000.
			sdbV := newR3StateDB(t)
			sdbV.CreateAccount(poorPaymaster)
			sdbV.SetCode(poorPaymaster, makeApproveCode(nil, byte(types.ApprovePayment)), tracing.CodeChangeUnspecified)
			sdbV.AddBalance(poorPaymaster, uint256.NewInt(1), tracing.BalanceChangeUnspecified) // < maxCost

			ftxV := &types.FrameTx{
				ChainID: uint256.MustFromBig(cfg.ChainID),
				Sender:  emptySender,
				Fees:    types.Fees{MaxFee: uint256.NewInt(1e9), MaxPriorityFeePerGas: uint256.NewInt(0)},
				Frames: []types.Frame{
					{Mode: types.ModeVerify, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 1_000}, Value: new(uint256.Int)},
					{Mode: types.ModeVerify, Target: &poorPaymaster, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: limit}, Value: new(uint256.Int)},
				},
			}
			_, proofV := signSecp256k1ProofFrame(t, ftxV, senderKeyHex)
			ftxV.Frames = append([]types.Frame{proofV}, ftxV.Frames...)

			// Check direct executeNonProofFrame on poorPaymaster:
			evmDirect, rules := newR3EVM(cfg, sdbV.Copy(), big.NewInt(10))
			precompiles := ActivePrecompiles(rules)
			evmDirect.StateDB.Prepare(rules, emptySender, evmDirect.Context.Coinbase, nil, precompiles, nil)
			fctx := &FrameContext{
				Sender:         emptySender,
				MaxCost:        uint256.NewInt(1_000_000),
				Frames:         ftxV.Frames,
				CurrentFrame:   2,
				SenderApproved: true,
			}
			evmDirect.TxContext.FrameContext = fctx
			recDirect, errDirect := executeNonProofFrame(evmDirect, fctx, &ftxV.Frames[2], params.FrameTxEntryPoint, precompiles)
			if !errors.Is(errDirect, ErrExecutionReverted) || errors.Is(errDirect, ErrOutOfGas) {
				t.Fatalf("limit=%d direct contract APPROVE err = %v, want ErrExecutionReverted (not ErrOutOfGas)", limit, errDirect)
			}
			if recDirect.Status != FrameStatusFailed || recDirect.GasUsed != revertApproveGas {
				t.Fatalf("limit=%d direct contract APPROVE receipt = %+v, want status=0 gasUsed=%d", limit, recDirect, revertApproveGas)
			}

			// Check ExecuteFramePrefix and ExecuteFrameTx error wrapping (note: top-level
			// ErrFrameTxVerifyFailed uses %v intentionally so top-level errors are not ErrExecutionReverted).
			evmPre, _ := newR3EVM(cfg, sdbV.Copy(), big.NewInt(10))
			_, preErr := ExecuteFramePrefix(evmPre, ftxV, precompiles, FrameExecConfig{})
			if !errors.Is(preErr, ErrFrameTxVerifyFailed) || !strings.Contains(preErr.Error(), ErrExecutionReverted.Error()) || strings.Contains(preErr.Error(), ErrOutOfGas.Error()) {
				t.Fatalf("limit=%d prefix contract APPROVE err = %v, want ErrFrameTxVerifyFailed with %q", limit, preErr, ErrExecutionReverted)
			}
			evmTx, _ := newR3EVM(cfg, sdbV.Copy(), big.NewInt(10))
			_, txErr := ExecuteFrameTx(evmTx, ftxV, precompiles, FrameExecConfig{})
			if !errors.Is(txErr, ErrFrameTxVerifyFailed) || !strings.Contains(txErr.Error(), ErrExecutionReverted.Error()) || strings.Contains(txErr.Error(), ErrOutOfGas.Error()) {
				t.Fatalf("limit=%d full contract APPROVE err = %v, want ErrFrameTxVerifyFailed with %q", limit, txErr, ErrExecutionReverted)
			}

			// B. Fallback second paymaster in ModeDefault:
			//    poorPaymaster reverts with 2,609 gas (NOT 27,609 and NOT OOG), then richPaymaster
			//    succeeds and pays 27,609 gas (charging 25,000 ONCE across the transaction, never 50,000).
			sdbF := newR3StateDB(t)
			sdbF.CreateAccount(poorPaymaster)
			sdbF.SetCode(poorPaymaster, makeApproveCode(nil, byte(types.ApprovePayment)), tracing.CodeChangeUnspecified)
			sdbF.AddBalance(poorPaymaster, uint256.NewInt(1), tracing.BalanceChangeUnspecified)
			sdbF.CreateAccount(richPaymaster)
			sdbF.SetCode(richPaymaster, makeApproveCode(nil, byte(types.ApprovePayment)), tracing.CodeChangeUnspecified)
			sdbF.AddBalance(richPaymaster, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

			ftxF := &types.FrameTx{
				ChainID: uint256.MustFromBig(cfg.ChainID),
				Sender:  emptySender,
				Fees:    types.Fees{MaxFee: uint256.NewInt(1e9), MaxPriorityFeePerGas: uint256.NewInt(0)},
				Frames: []types.Frame{
					{Mode: types.ModeVerify, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 1_000}, Value: new(uint256.Int)},
					{Mode: types.ModeDefault, Target: &poorPaymaster, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: limit}, Value: new(uint256.Int)},
					{Mode: types.ModeDefault, Target: &richPaymaster, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: 60_000}, Value: new(uint256.Int)},
				},
			}
			_, proofF := signSecp256k1ProofFrame(t, ftxF, senderKeyHex)
			ftxF.Frames = append([]types.Frame{proofF}, ftxF.Frames...)

			evmF, _ := newR3EVM(cfg, sdbF, big.NewInt(10))
			resF, errF := ExecuteFrameTx(evmF, ftxF, precompiles, FrameExecConfig{})
			if errF != nil {
				t.Fatalf("limit=%d fallback paymaster tx failed: %v", limit, errF)
			}
			if resF.Payer != richPaymaster {
				t.Fatalf("limit=%d Payer = %s, want %s", limit, resF.Payer.Hex(), richPaymaster.Hex())
			}
			if r := resF.FrameReceipts[2]; r.Status != FrameStatusFailed || r.GasUsed != revertApproveGas {
				t.Fatalf("limit=%d poorPaymaster receipt = %+v, want status=0 gasUsed=%d (no 25,000 surcharge)", limit, r, revertApproveGas)
			}
			if r := resF.FrameReceipts[3]; r.Status != FrameStatusSuccess || r.GasUsed != paidApproveGas {
				t.Fatalf("limit=%d richPaymaster receipt = %+v, want status=1 gasUsed=%d", limit, r, paidApproveGas)
			}
		}

		// C. Self-subcall observation: an underfunded paymaster subcalling itself with a
		//    10,000-gas stipend (< 25,000) observes a clean revert returning leftover gas
		//    rather than an OOG burning all 10,000 forwarded gas.
		probePaymaster := common.HexToAddress("0x0000000000000000000000000000000000050203")
		// If CALLDATASIZE > 0: APPROVE(ApprovePayment, 0, 0) (reverts due to insufficient balance).
		// Else: PUSH1 1, PUSH1 0, MSTORE8; CALL(gas=10_000, addr=ADDRESS, val=0, in=0..1, out=0..0); SSTORE(slot=1, GAS); STOP.
		var probeCode []byte
		probeCode = append(probeCode, byte(CALLDATASIZE), byte(PUSH1), 0, byte(JUMPI)) // placeholder JUMPI dest
		probeCode = append(probeCode,
			byte(PUSH1), 0x01, byte(PUSH1), 0x00, byte(MSTORE8),
			byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x01, byte(PUSH1), 0x00, byte(PUSH1), 0x00,
			byte(ADDRESS),
			byte(PUSH2), 0x27, 0x10, // 10,000 stipend (< 25,000)
			byte(CALL), byte(POP),
			byte(STOP),
		)
		jumpDest := byte(len(probeCode))
		probeCode[2] = jumpDest
		probeCode = append(probeCode,
			byte(JUMPDEST),
			byte(PUSH1), byte(types.ApprovePayment), byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(APPROVE),
		)

		sdbP := newR3StateDB(t)
		sdbP.CreateAccount(probePaymaster)
		sdbP.SetCode(probePaymaster, probeCode, tracing.CodeChangeUnspecified)
		sdbP.AddBalance(probePaymaster, uint256.NewInt(1), tracing.BalanceChangeUnspecified)
		sdbP.CreateAccount(richPaymaster)
		sdbP.SetCode(richPaymaster, makeApproveCode(nil, byte(types.ApprovePayment)), tracing.CodeChangeUnspecified)
		sdbP.AddBalance(richPaymaster, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		ftxP := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  emptySender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e9), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 1_000}, Value: new(uint256.Int)},
				{Mode: types.ModeDefault, Target: &probePaymaster, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: 20_000}, Value: new(uint256.Int)},
				{Mode: types.ModeDefault, Target: &richPaymaster, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: 60_000}, Value: new(uint256.Int)},
			},
		}
		_, proofP := signSecp256k1ProofFrame(t, ftxP, senderKeyHex)
		ftxP.Frames = append([]types.Frame{proofP}, ftxP.Frames...)

		evmP, rulesP := newR3EVM(cfg, sdbP, big.NewInt(10))
		resP, errP := ExecuteFrameTx(evmP, ftxP, ActivePrecompiles(rulesP), FrameExecConfig{})
		if errP != nil {
			t.Fatalf("self-subcall probe tx failed: %v", errP)
		}
		// Had the 10,000-gas subcall burned all 10,000 gas via OOG, GasUsed would exceed 12,600;
		// because it reverted cleanly without charging 25,000, total frame GasUsed is ~2,800 (< 4,000).
		if r := resP.FrameReceipts[2]; r.Status != FrameStatusSuccess || r.GasUsed >= 4_000 {
			t.Fatalf("probePaymaster receipt = %+v, want status=1 and GasUsed < 4,000 (subcall reverted cleanly, not OOG)", r)
		}
	})

	t.Run("DefaultCodelessVerifyApproveInsufficientPayerBalance", func(t *testing.T) {
		const senderKeyHex = "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d"
		const sponsorKeyHex = "6cbed15c793ce57650b9877cf6fa156fbef513c4e6134f022a85b1ffdd59b2a1"
		senderPriv, _ := crypto.HexToECDSA(senderKeyHex)
		emptySender := crypto.PubkeyToAddress(senderPriv.PublicKey)
		sponsorPriv, _ := crypto.HexToECDSA(sponsorKeyHex)
		poorSponsor := crypto.PubkeyToAddress(sponsorPriv.PublicKey)
		secp := params.Secp256k1VerifierAddress

		for _, limit := range []uint64{10_000, 27_000, 60_000} {
			sdb := newR3StateDB(t)
			sdb.AddBalance(poorSponsor, uint256.NewInt(1), tracing.BalanceChangeUnspecified) // < maxCost

			p0 := make([]byte, 64+65)
			copy(p0[12:32], emptySender.Bytes())
			p1 := make([]byte, 64+65)
			copy(p1[12:32], poorSponsor.Bytes())
			ftx := &types.FrameTx{
				ChainID: uint256.MustFromBig(cfg.ChainID),
				Sender:  emptySender,
				Fees:    types.Fees{MaxFee: uint256.NewInt(1e9), MaxPriorityFeePerGas: uint256.NewInt(0)},
				Frames: []types.Frame{
					{Mode: types.ModeProof, Target: &secp, GasLimits: types.Limits{Execution: 10_000}, Value: new(uint256.Int), Data: p0},
					{Mode: types.ModeProof, Target: &secp, GasLimits: types.Limits{Execution: 10_000}, Value: new(uint256.Int), Data: p1},
					{Mode: types.ModeVerify, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 1_000}, Value: new(uint256.Int)},
					{Mode: types.ModeVerify, Target: &poorSponsor, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: limit}, Value: new(uint256.Int)},
				},
			}
			sigHash := ftx.SigHash()
			sig0, _ := crypto.Sign(sigHash.Bytes(), senderPriv)
			p0[64] = sig0[64]
			copy(p0[65:129], sig0[:64])
			sig1, _ := crypto.Sign(sigHash.Bytes(), sponsorPriv)
			p1[64] = sig1[64]
			copy(p1[65:129], sig1[:64])

			// Direct executeNonProofFrame assertion: GasUsed == 2,600 (cold poorSponsor) and ErrExecutionReverted.
			evmDirect, rules := newR3EVM(cfg, sdb.Copy(), big.NewInt(10))
			precompiles := ActivePrecompiles(rules)
			evmDirect.StateDB.Prepare(rules, emptySender, evmDirect.Context.Coinbase, nil, precompiles, nil)
			fctx := &FrameContext{
				Sender:         emptySender,
				MaxCost:        uint256.NewInt(1_000_000),
				SigHash:        sigHash,
				Frames:         ftx.Frames,
				Claims:         types.FrameTxClaims(ftx.Frames, emptySender, sigHash),
				CurrentFrame:   3,
				SenderApproved: true,
			}
			evmDirect.TxContext.FrameContext = fctx
			rec, vmerr := executeNonProofFrame(evmDirect, fctx, &ftx.Frames[3], params.FrameTxEntryPoint, precompiles)
			if !errors.Is(vmerr, ErrExecutionReverted) || errors.Is(vmerr, ErrOutOfGas) {
				t.Fatalf("limit=%d codeless VERIFY err = %v, want ErrExecutionReverted (not ErrOutOfGas)", limit, vmerr)
			}
			if rec.Status != FrameStatusFailed || rec.GasUsed != params.ColdAccountAccessCostEIP2929 {
				t.Fatalf("limit=%d codeless VERIFY receipt = %+v, want status=0 gasUsed=%d", limit, rec, params.ColdAccountAccessCostEIP2929)
			}

			// ExecuteFramePrefix and ExecuteFrameTx assertions:
			evmPre, _ := newR3EVM(cfg, sdb.Copy(), big.NewInt(10))
			_, preErr := ExecuteFramePrefix(evmPre, ftx, precompiles, FrameExecConfig{})
			if !errors.Is(preErr, ErrFrameTxVerifyFailed) || !strings.Contains(preErr.Error(), ErrExecutionReverted.Error()) || strings.Contains(preErr.Error(), ErrOutOfGas.Error()) {
				t.Fatalf("limit=%d codeless prefix err = %v, want ErrFrameTxVerifyFailed with %q", limit, preErr, ErrExecutionReverted)
			}
			evmTx, _ := newR3EVM(cfg, sdb.Copy(), big.NewInt(10))
			_, txErr := ExecuteFrameTx(evmTx, ftx, precompiles, FrameExecConfig{})
			if !errors.Is(txErr, ErrFrameTxVerifyFailed) || !strings.Contains(txErr.Error(), ErrExecutionReverted.Error()) || strings.Contains(txErr.Error(), ErrOutOfGas.Error()) {
				t.Fatalf("limit=%d codeless full err = %v, want ErrFrameTxVerifyFailed with %q", limit, txErr, ErrExecutionReverted)
			}
		}
	})
}

// TestPrePaymentSetDelegateOnEmptySender verifies Round 5 Item 2:
// executing codeless SET_DELEGATE on an EIP-161-empty tx.sender before payment
// approval charges CallNewAccountGas (25,000) in SET_DELEGATE (36,700 cold /
// 34,200 warm), does NOT double-charge 25,000 in the subsequent paymaster
// APPROVE frame, and fails OOG (consuming all frame gas) when given < 36,700.
func TestPrePaymentSetDelegateOnEmptySender(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()
	const senderKeyHex = "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d"
	priv, _ := crypto.HexToECDSA(senderKeyHex)
	emptySender := crypto.PubkeyToAddress(priv.PublicKey)

	impl := common.HexToAddress("0x0000000000000000000000000000000000050301")
	paymaster := common.HexToAddress("0x0000000000000000000000000000000000050302")
	setDelData := append(bytes.Clone(types.FrameTxSetDelegateSelector), impl.Bytes()...)

	const (
		wantColdEmptySetDel = params.WarmStorageReadCostEIP2929 + params.ColdAccountAccessCostEIP2929 + params.SetSelfDelegateWriteGas + params.CallNewAccountGas // 36,700
		wantWarmEmptySetDel = params.WarmStorageReadCostEIP2929 + params.WarmStorageReadCostEIP2929 + params.SetSelfDelegateWriteGas + params.CallNewAccountGas   // 34,200
		wantPaymasterNoNew  = params.ColdAccountAccessCostEIP2929 + 9                                                                                             // 2,609
		wantPaymasterNew    = wantPaymasterNoNew + params.CallNewAccountGas                                                                                       // 27,609
	)

	// 1. Cold impl: exact 36,700 SET_DELEGATE succeeds, later paymaster pays 2,609 (no second 25,000).
	t.Run("Cold36700AndNoDouble25000OnPaymaster", func(t *testing.T) {
		sdb := newR3StateDB(t)
		sdb.CreateAccount(impl)
		sdb.SetCode(impl, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
		sdb.CreateAccount(paymaster)
		sdb.SetCode(paymaster, makeApproveCode(nil, byte(types.ApprovePayment)), tracing.CodeChangeUnspecified)
		sdb.AddBalance(paymaster, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  emptySender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 1_000}, Value: new(uint256.Int)},
				{Mode: types.ModeSender, GasLimits: types.Limits{Execution: wantColdEmptySetDel}, Value: new(uint256.Int), Data: setDelData},
				// Paymaster budget 5,000 (< 27,609): proves paymaster is NOT charged a second 25,000!
				{Mode: types.ModeDefault, Target: &paymaster, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: 5_000}, Value: new(uint256.Int)},
			},
		}
		_, proof := signSecp256k1ProofFrame(t, ftx, senderKeyHex)
		ftx.Frames = append([]types.Frame{proof}, ftx.Frames...)

		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		res, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("ExecuteFrameTx failed: %v", err)
		}
		if r := res.FrameReceipts[2]; r.Status != FrameStatusSuccess || r.GasUsed != wantColdEmptySetDel {
			t.Fatalf("cold pre-payment SET_DELEGATE receipt = %+v, want status=1 gasUsed=%d", r, wantColdEmptySetDel)
		}
		if r := res.FrameReceipts[3]; r.Status != FrameStatusSuccess || r.GasUsed != wantPaymasterNoNew {
			t.Fatalf("subsequent paymaster receipt = %+v, want status=1 gasUsed=%d", r, wantPaymasterNoNew)
		}
		if !bytes.Equal(sdb.GetCode(emptySender), types.AddressToEIP7851Delegation(impl)) {
			t.Fatalf("emptySender code = %x, want 0xef0101||impl", sdb.GetCode(emptySender))
		}
	})

	// 2. Warm impl: preceding ModeDefault warms impl, then SET_DELEGATE costs exact 34,200.
	t.Run("Warm34200AndNoDouble25000OnPaymaster", func(t *testing.T) {
		sdb := newR3StateDB(t)
		sdb.CreateAccount(impl)
		sdb.SetCode(impl, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
		sdb.CreateAccount(paymaster)
		sdb.SetCode(paymaster, makeApproveCode(nil, byte(types.ApprovePayment)), tracing.CodeChangeUnspecified)
		sdb.AddBalance(paymaster, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  emptySender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 1_000}, Value: new(uint256.Int)},
				{Mode: types.ModeDefault, Target: &impl, GasLimits: types.Limits{Execution: 5_000}, Value: new(uint256.Int)},
				{Mode: types.ModeSender, GasLimits: types.Limits{Execution: wantWarmEmptySetDel}, Value: new(uint256.Int), Data: setDelData},
				{Mode: types.ModeDefault, Target: &paymaster, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: 5_000}, Value: new(uint256.Int)},
			},
		}
		_, proof := signSecp256k1ProofFrame(t, ftx, senderKeyHex)
		ftx.Frames = append([]types.Frame{proof}, ftx.Frames...)

		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		res, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("ExecuteFrameTx failed: %v", err)
		}
		if r := res.FrameReceipts[3]; r.Status != FrameStatusSuccess || r.GasUsed != wantWarmEmptySetDel {
			t.Fatalf("warm pre-payment SET_DELEGATE receipt = %+v, want status=1 gasUsed=%d", r, wantWarmEmptySetDel)
		}
		if r := res.FrameReceipts[4]; r.Status != FrameStatusSuccess || r.GasUsed != wantPaymasterNoNew {
			t.Fatalf("subsequent paymaster receipt = %+v, want status=1 gasUsed=%d", r, wantPaymasterNoNew)
		}
	})

	// 3. OOG below 36,700 (both 11,700 and 36,699) consumes ALL frame gas, keeps sender empty,
	//    and causes the subsequent paymaster APPROVE frame to pay 25,000 (27,609).
	for _, oogBudget := range []uint64{11_700, wantColdEmptySetDel - 1} {
		sdb := newR3StateDB(t)
		sdb.CreateAccount(impl)
		sdb.SetCode(impl, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
		sdb.CreateAccount(paymaster)
		sdb.SetCode(paymaster, makeApproveCode(nil, byte(types.ApprovePayment)), tracing.CodeChangeUnspecified)
		sdb.AddBalance(paymaster, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  emptySender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 1_000}, Value: new(uint256.Int)},
				{Mode: types.ModeSender, GasLimits: types.Limits{Execution: oogBudget}, Value: new(uint256.Int), Data: setDelData},
				{Mode: types.ModeDefault, Target: &paymaster, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			},
		}
		_, proof := signSecp256k1ProofFrame(t, ftx, senderKeyHex)
		ftx.Frames = append([]types.Frame{proof}, ftx.Frames...)

		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		res, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("oogBudget=%d ExecuteFrameTx failed: %v", oogBudget, err)
		}
		if r := res.FrameReceipts[2]; r.Status != FrameStatusFailed || r.GasUsed != oogBudget {
			t.Fatalf("oogBudget=%d SET_DELEGATE receipt = %+v, want status=0 gasUsed=%d (all frame gas)", oogBudget, r, oogBudget)
		}
		if len(sdb.GetCode(emptySender)) != 0 {
			t.Fatalf("oogBudget=%d sender code mutated on OOG: %x", oogBudget, sdb.GetCode(emptySender))
		}
		if r := res.FrameReceipts[3]; r.Status != FrameStatusSuccess || r.GasUsed != wantPaymasterNew {
			t.Fatalf("oogBudget=%d paymaster after failed SET_DELEGATE receipt = %+v, want status=1 gasUsed=%d", oogBudget, r, wantPaymasterNew)
		}
	}
}

// TestRound5MutationGaps verifies Round 5 Item 3 (all 6 mutation-testing gaps a..f).
func TestRound5MutationGaps(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()

	// Gap (a): EIP-2929 cold/warm access-list state after a failed frame (reverted
	// to pre-frame warm set) and after an atomic batch rollback (reverted to pre-batch warm set).
	t.Run("a_AccessListRollbackOnFailedFrameAndAtomicBatch", func(t *testing.T) {
		sender := common.HexToAddress("0x0000000000000000000000000000000000050401")
		failWarmer := common.HexToAddress("0x0000000000000000000000000000000000050402")
		acctTouchedByFail := common.HexToAddress("0x0000000000000000000000000000000000050403")
		batchAcct := common.HexToAddress("0x0000000000000000000000000000000000050404")
		slotReader := common.HexToAddress("0x0000000000000000000000000000000000050405")
		batchReverter := common.HexToAddress("0x0000000000000000000000000000000000050406")

		// failWarmer touches acctTouchedByFail via BALANCE, then REVERT(0, 0).
		var failWarmerCode []byte
		failWarmerCode = append(failWarmerCode, byte(PUSH20))
		failWarmerCode = append(failWarmerCode, acctTouchedByFail.Bytes()...)
		failWarmerCode = append(failWarmerCode, byte(BALANCE), byte(POP), byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(REVERT))

		// slotReader: PUSH1 0x07 (3) + SLOAD (2,100 cold / 100 warm) + POP (2) + STOP (0) = 5 + SLOAD
		slotReaderCode := []byte{byte(PUSH1), 0x07, byte(SLOAD), byte(POP), byte(STOP)}

		sdb := newR3StateDB(t)
		sdb.CreateAccount(sender)
		sdb.SetCode(sender, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		sdb.CreateAccount(failWarmer)
		sdb.SetCode(failWarmer, failWarmerCode, tracing.CodeChangeUnspecified)
		for _, a := range []common.Address{acctTouchedByFail, batchAcct} {
			sdb.CreateAccount(a)
			sdb.SetCode(a, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
		}
		sdb.CreateAccount(slotReader)
		sdb.SetCode(slotReader, slotReaderCode, tracing.CodeChangeUnspecified)
		sdb.CreateAccount(batchReverter)
		sdb.SetCode(batchReverter, []byte{byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(REVERT)}, tracing.CodeChangeUnspecified)

		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  sender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 1: fails after touching failWarmer and acctTouchedByFail
				{Mode: types.ModeSender, Target: &failWarmer, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 2: acctTouchedByFail MUST still be cold (2,600, not 100)
				{Mode: types.ModeSender, Target: &acctTouchedByFail, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 3 (batch start): touches batchAcct (cold 2,600) and succeeds
				{Mode: types.ModeSender, Target: &batchAcct, Flags: types.AtomicBatchFlag, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 4 (in batch): batchAcct is warm inside the batch (100)
				{Mode: types.ModeSender, Target: &batchAcct, Flags: types.AtomicBatchFlag, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 5 (in batch): warms slotReader (2,600) + storage slot 7 (2,100) + 5 = 4,705
				{Mode: types.ModeSender, Target: &slotReader, Flags: types.AtomicBatchFlag, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 6 (batch end): reverts, rolling back Frames 3..6 including access list!
				{Mode: types.ModeSender, Target: &batchReverter, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 7 (post-batch): batchAcct MUST be cold again (2,600, not 100)
				{Mode: types.ModeSender, Target: &batchAcct, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 8 (post-batch): slotReader AND slot 7 MUST both be cold again (2,600 + 2,100 + 5 = 4,705)
				{Mode: types.ModeSender, Target: &slotReader, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			},
		}

		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		res, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("ExecuteFrameTx failed: %v", err)
		}
		if res.FrameReceipts[1].Status != FrameStatusFailed {
			t.Fatalf("Frame 1 expected failure: %+v", res.FrameReceipts[1])
		}
		if got := res.FrameReceipts[2].GasUsed; got != params.ColdAccountAccessCostEIP2929 {
			t.Fatalf("Frame 2 after failed frame GasUsed = %d, want cold %d", got, params.ColdAccountAccessCostEIP2929)
		}
		if got := res.FrameReceipts[3].GasUsed; got != params.ColdAccountAccessCostEIP2929 {
			t.Fatalf("Frame 3 batch-entry GasUsed = %d, want cold %d", got, params.ColdAccountAccessCostEIP2929)
		}
		if got := res.FrameReceipts[4].GasUsed; got != params.WarmStorageReadCostEIP2929 {
			t.Fatalf("Frame 4 in-batch GasUsed = %d, want warm %d", got, params.WarmStorageReadCostEIP2929)
		}
		wantColdSlotFrame := params.ColdAccountAccessCostEIP2929 + params.ColdSloadCostEIP2929 + 5
		if got := res.FrameReceipts[5].GasUsed; got != wantColdSlotFrame {
			t.Fatalf("Frame 5 in-batch slot GasUsed = %d, want %d", got, wantColdSlotFrame)
		}
		if got := res.FrameReceipts[7].GasUsed; got != params.ColdAccountAccessCostEIP2929 {
			t.Fatalf("Frame 7 post-batch-rollback GasUsed = %d, want cold %d (warm state leaked!)", got, params.ColdAccountAccessCostEIP2929)
		}
		if got := res.FrameReceipts[8].GasUsed; got != wantColdSlotFrame {
			t.Fatalf("Frame 8 post-batch-rollback slot GasUsed = %d, want cold %d (warm slot leaked!)", got, wantColdSlotFrame)
		}
	})

	// Gap (b): a contract PROOF frame does NOT warm its verifier contract for subsequent frames.
	t.Run("b_ContractProofDoesNotWarmVerifier", func(t *testing.T) {
		sender := common.HexToAddress("0x0000000000000000000000000000000000050501")
		verifier := common.HexToAddress("0x0000000000000000000000000000000000050502")
		claim := make([]byte, 64)
		claim[0] = 1

		// sender VERIFY frame touches verifier via BALANCE (2,600 if cold, 100 if warm) before APPROVE.
		var verifyOps []byte
		verifyOps = append(verifyOps, byte(PUSH20))
		verifyOps = append(verifyOps, verifier.Bytes()...)
		verifyOps = append(verifyOps, byte(BALANCE), byte(POP))

		sdb := newR3StateDB(t)
		sdb.CreateAccount(verifier)
		sdb.SetCode(verifier, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
		sdb.CreateAccount(sender)
		sdb.SetCode(sender, makeApproveCode(verifyOps, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		// Frame 1 VERIFY gas: 100 (warm sender) + PUSH20(3) + BALANCE(cold verifier = 2,600) + POP(2) + 9 (APPROVE) = 2,714.
		const wantVerifyGas = params.WarmStorageReadCostEIP2929 + 3 + params.ColdAccountAccessCostEIP2929 + 2 + 9

		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  sender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeProof, Target: &verifier, GasLimits: types.Limits{Execution: 10_000}, Value: new(uint256.Int), Data: claim},
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 2: second PROOF frame vs non-PROOF frame check; verifier was warmed by Frame 1,
				// so also verify a standalone verifier2 that is ONLY touched in PROOF and then in ModeSender!
			},
		}
		verifier2 := common.HexToAddress("0x0000000000000000000000000000000000050503")
		sdb.CreateAccount(verifier2)
		sdb.SetCode(verifier2, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
		ftx.Frames = []types.Frame{
			{Mode: types.ModeProof, Target: &verifier, GasLimits: types.Limits{Execution: 10_000}, Value: new(uint256.Int), Data: claim},
			{Mode: types.ModeProof, Target: &verifier2, GasLimits: types.Limits{Execution: 10_000}, Value: new(uint256.Int), Data: claim},
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			{Mode: types.ModeSender, Target: &verifier2, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
		}

		evmPre, rules := newR3EVM(cfg, sdb.Copy(), big.NewInt(1))
		pres, err := ExecuteFramePrefix(evmPre, ftx, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("ExecuteFramePrefix failed: %v", err)
		}
		if wantPrefix := uint64(10_000 + 10_000 + wantVerifyGas); pres.PrefixGasUsed != wantPrefix {
			t.Fatalf("PrefixGasUsed = %d, want %d (PROOF frame must not warm verifier)", pres.PrefixGasUsed, wantPrefix)
		}

		evmTx, _ := newR3EVM(cfg, sdb, big.NewInt(1))
		res, err := ExecuteFrameTx(evmTx, ftx, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("ExecuteFrameTx failed: %v", err)
		}
		if got := res.FrameReceipts[2].GasUsed; got != wantVerifyGas {
			t.Fatalf("VERIFY GasUsed = %d, want %d (verifier must remain cold after PROOF)", got, wantVerifyGas)
		}
		if got := res.FrameReceipts[3].GasUsed; got != params.ColdAccountAccessCostEIP2929 {
			t.Fatalf("ModeSender targeting verifier2 GasUsed = %d, want cold %d", got, params.ColdAccountAccessCostEIP2929)
		}
	})

	// Gap (c): a successful SET_DELEGATE warms its delegate target for subsequent frames,
	// and running out of gas at its write (gas < writeCost after target access succeeded)
	// consumes ALL of the frame's gas (GasUsed == frame.GasLimits.Execution).
	t.Run("c_SetDelegateWarmsTargetAndWriteOOGBurnsAllFrameGas", func(t *testing.T) {
		const keyHex = "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d"
		priv, _ := crypto.HexToECDSA(keyHex)
		sender := crypto.PubkeyToAddress(priv.PublicKey)
		impl := common.HexToAddress("0x0000000000000000000000000000000000050601")
		setDelData := append(bytes.Clone(types.FrameTxSetDelegateSelector), impl.Bytes()...)

		// 1. Successful SET_DELEGATE warms impl: subsequent frame targeting impl costs warm 100 (and budget 100 succeeds!).
		sdb := newR3StateDB(t)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		sdb.CreateAccount(impl)
		sdb.SetCode(impl, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)

		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  sender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				{Mode: types.ModeSender, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int), Data: setDelData},
				// Exact budget 100: succeeds ONLY if SET_DELEGATE warmed impl!
				{Mode: types.ModeDefault, Target: &impl, GasLimits: types.Limits{Execution: params.WarmStorageReadCostEIP2929}, Value: new(uint256.Int)},
			},
		}
		_, proof := signSecp256k1ProofFrame(t, ftx, keyHex)
		ftx.Frames = append([]types.Frame{proof}, ftx.Frames...)

		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		res, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("ExecuteFrameTx failed: %v", err)
		}
		const wantSetDelCold = params.WarmStorageReadCostEIP2929 + params.ColdAccountAccessCostEIP2929 + params.SetSelfDelegateWriteGas // 11,700
		if r := res.FrameReceipts[2]; r.Status != FrameStatusSuccess || r.GasUsed != wantSetDelCold {
			t.Fatalf("SET_DELEGATE receipt = %+v, want status=1 gasUsed=%d", r, wantSetDelCold)
		}
		if r := res.FrameReceipts[3]; r.Status != FrameStatusSuccess || r.GasUsed != params.WarmStorageReadCostEIP2929 {
			t.Fatalf("post-SET_DELEGATE impl frame receipt = %+v, want status=1 gasUsed=%d (warm)", r, params.WarmStorageReadCostEIP2929)
		}

		// 2. Write OOG (budgets 5,000 and 11,699: > 2,700 target access, < 11,700 total) consumes ALL frame gas
		//    and reverts the access-list warm entry on impl.
		for _, oogLimit := range []uint64{5_000, wantSetDelCold - 1} {
			sdbOOG := newR3StateDB(t)
			sdbOOG.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
			sdbOOG.CreateAccount(impl)
			sdbOOG.SetCode(impl, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)

			ftxOOG := &types.FrameTx{
				ChainID: uint256.MustFromBig(cfg.ChainID),
				Sender:  sender,
				Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
				Frames: []types.Frame{
					{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
					{Mode: types.ModeSender, GasLimits: types.Limits{Execution: oogLimit}, Value: new(uint256.Int), Data: setDelData},
					{Mode: types.ModeDefault, Target: &impl, GasLimits: types.Limits{Execution: 10_000}, Value: new(uint256.Int)},
				},
			}
			_, proofOOG := signSecp256k1ProofFrame(t, ftxOOG, keyHex)
			ftxOOG.Frames = append([]types.Frame{proofOOG}, ftxOOG.Frames...)

			evmOOG, _ := newR3EVM(cfg, sdbOOG, big.NewInt(1))
			resOOG, err := ExecuteFrameTx(evmOOG, ftxOOG, ActivePrecompiles(rules), FrameExecConfig{})
			if err != nil {
				t.Fatalf("oogLimit=%d ExecuteFrameTx failed: %v", oogLimit, err)
			}
			if r := resOOG.FrameReceipts[2]; r.Status != FrameStatusFailed || r.GasUsed != oogLimit {
				t.Fatalf("oogLimit=%d write-OOG SET_DELEGATE receipt = %+v, want status=0 gasUsed=%d", oogLimit, r, oogLimit)
			}
			if len(sdbOOG.GetCode(sender)) != 0 {
				t.Fatalf("oogLimit=%d sender code mutated on OOG: %x", oogLimit, sdbOOG.GetCode(sender))
			}
			if r := resOOG.FrameReceipts[3]; r.Status != FrameStatusSuccess || r.GasUsed != params.ColdAccountAccessCostEIP2929 {
				t.Fatalf("oogLimit=%d post-OOG impl frame receipt = %+v, want cold gasUsed=%d", oogLimit, r, params.ColdAccountAccessCostEIP2929)
			}
		}
	})

	// Gap (d): SETSELFDELEGATE skips the 9,000 write cost when the account is already
	// permanently delegated (0xef0101) to the exact same delegate target (both via
	// committed 0xef0101 code and via same-frame pending delegation).
	t.Run("d_SetSelfDelegateSkips9000WhenAlreadyDelegatedToSameTarget", func(t *testing.T) {
		sender := common.HexToAddress("0x0000000000000000000000000000000000050701")
		acct7851 := common.HexToAddress("0x0000000000000000000000000000000000050702")
		acct7702 := common.HexToAddress("0x0000000000000000000000000000000000050703")
		implSame := common.HexToAddress("0x0000000000000000000000000000000000050704")
		twiceCaller := common.HexToAddress("0x0000000000000000000000000000000000050705")

		// implSame: PUSH20 implSame (3) + SETSELFDELEGATE (100 warm + 0 when unchanged, or +9,000 when changing)
		implCode := append([]byte{byte(PUSH20)}, implSame.Bytes()...)
		implCode = append(implCode, byte(SETSELFDELEGATE))

		// twiceCaller calls acct7702 twice in the same frame:
		// 1st call upgrades 0xef0100 -> pending implSame (charges 9,000);
		// 2nd call sees pending == implSame (skips 9,000!).
		buildCall := func(target common.Address) []byte {
			c := []byte{
				byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00,
				byte(PUSH20),
			}
			c = append(c, target.Bytes()...)
			c = append(c, byte(PUSH2), 0xc3, 0x50, byte(CALL), byte(POP))
			return c
		}
		twiceCode := append(buildCall(acct7702), buildCall(acct7702)...)
		twiceCode = append(twiceCode, byte(STOP))

		sdb := newR3StateDB(t)
		sdb.CreateAccount(sender)
		sdb.SetCode(sender, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		sdb.CreateAccount(implSame)
		sdb.SetCode(implSame, implCode, tracing.CodeChangeUnspecified)
		sdb.CreateAccount(acct7851)
		sdb.SetCode(acct7851, types.AddressToEIP7851Delegation(implSame), tracing.CodeChangeUnspecified)
		sdb.CreateAccount(acct7702)
		sdb.SetCode(acct7702, types.AddressToDelegation(implSame), tracing.CodeChangeUnspecified)
		sdb.CreateAccount(twiceCaller)
		sdb.SetCode(twiceCaller, twiceCode, tracing.CodeChangeUnspecified)

		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  sender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 1: cold acct7851 (2,600) + cold implSame (2,600) + PUSH20 (3) + SETSELFDELEGATE (100, skips 9,000!) = 5,303
				{Mode: types.ModeSender, Target: &acct7851, GasLimits: types.Limits{Execution: 6_000}, Value: new(uint256.Int)},
				// Frame 2: warm acct7851 (100) + warm implSame (100) + PUSH20 (3) + SETSELFDELEGATE (100, skips 9,000!) = 303
				{Mode: types.ModeSender, Target: &acct7851, GasLimits: types.Limits{Execution: 500}, Value: new(uint256.Int)},
				// Frame 3: twiceCaller calls 0xef0100 acct7702 twice; 1st charges 9,000, 2nd skips 9,000 (so total < 24,000, i.e., one 9,000 write)
				{Mode: types.ModeSender, Target: &twiceCaller, GasLimits: types.Limits{Execution: 100_000}, Value: new(uint256.Int)},
			},
		}

		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		res, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("ExecuteFrameTx failed: %v", err)
		}
		const wantColdNoop = params.ColdAccountAccessCostEIP2929 + params.ColdAccountAccessCostEIP2929 + 3 + params.WarmStorageReadCostEIP2929 // 5,303
		if r := res.FrameReceipts[1]; r.Status != FrameStatusSuccess || r.GasUsed != wantColdNoop {
			t.Fatalf("Frame 1 unchanged 0xef0101 SETSELFDELEGATE receipt = %+v, want status=1 gasUsed=%d", r, wantColdNoop)
		}
		const wantWarmNoop = params.WarmStorageReadCostEIP2929 + params.WarmStorageReadCostEIP2929 + 3 + params.WarmStorageReadCostEIP2929 // 303
		if r := res.FrameReceipts[2]; r.Status != FrameStatusSuccess || r.GasUsed != wantWarmNoop {
			t.Fatalf("Frame 2 warm unchanged 0xef0101 SETSELFDELEGATE receipt = %+v, want status=1 gasUsed=%d", r, wantWarmNoop)
		}
		// Frame 3 breakdown:
		//   twiceCaller cold entry (2,600)
		//   1st CALL: 7 PUSH + POP (23) + CALL acct7702 cold (2,600) + implSame warm (100) + PUSH20 (3) + SETSELFDELEGATE (100 + 9,000) = 11,826
		//   2nd CALL: 7 PUSH + POP (23) + CALL acct7702 warm (100)   + implSame warm (100) + PUSH20 (3) + SETSELFDELEGATE (100 + 0)     = 326
		//   STOP (0) -> exact total = 14,752 (vs 23,752 if 2nd call charged 9,000 again).
		const wantTwice = 2600 + (23 + 2600 + 100 + 3 + 100 + 9000) + (23 + 100 + 100 + 3 + 100)
		if r := res.FrameReceipts[3]; r.Status != FrameStatusSuccess || r.GasUsed != wantTwice {
			t.Fatalf("Frame 3 same-frame pending==target SETSELFDELEGATE receipt = %+v, want status=1 gasUsed=%d", r, wantTwice)
		}
	})

	// Gap (e): 3,100 (100 + 3,000) minimum execution gas for a PROOF frame targeting 0x81a1
	// (3,099 fails, 3,100 succeeds), and CALL / CALLCODE / STATICCALL / DELEGATECALL to 0x81a1
	// inside EVM execution halts/fails consuming forwarded gas.
	t.Run("e_ProtocolVerifier0x81a1MinGas3100AndCallsHalt", func(t *testing.T) {
		const keyHex = "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d"
		priv, _ := crypto.HexToECDSA(keyHex)
		sender := crypto.PubkeyToAddress(priv.PublicKey)

		const min81a1Gas = params.WarmStorageReadCostEIP2929 + params.Secp256k1VerifierGas // 3,100

		for _, proofGas := range []uint64{min81a1Gas - 1, min81a1Gas} {
			sdb := newR3StateDB(t)
			sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

			ftx := &types.FrameTx{
				ChainID: uint256.MustFromBig(cfg.ChainID),
				Sender:  sender,
				Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
				Frames: []types.Frame{
					{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 10_000}, Value: new(uint256.Int)},
				},
			}
			_, proof := signSecp256k1ProofFrame(t, ftx, keyHex)
			proof.GasLimits.Execution = proofGas
			// Re-sign because SigHash commits to frame GasLimits!
			ftx.Frames = append([]types.Frame{proof}, ftx.Frames...)
			sigHash := ftx.SigHash()
			sig, _ := crypto.Sign(sigHash.Bytes(), priv)
			ftx.Frames[0].Data[64] = sig[64]
			copy(ftx.Frames[0].Data[65:129], sig[:64])

			evmPre, rules := newR3EVM(cfg, sdb.Copy(), big.NewInt(1))
			_, preErr := ExecuteFramePrefix(evmPre, ftx, ActivePrecompiles(rules), FrameExecConfig{})
			evmTx, _ := newR3EVM(cfg, sdb, big.NewInt(1))
			res, txErr := ExecuteFrameTx(evmTx, ftx, ActivePrecompiles(rules), FrameExecConfig{})

			if proofGas < min81a1Gas {
				if !errors.Is(preErr, ErrFrameTxProofFailed) || !errors.Is(txErr, ErrFrameTxProofFailed) {
					t.Fatalf("proofGas=%d expected ErrFrameTxProofFailed: pre=%v tx=%v", proofGas, preErr, txErr)
				}
			} else {
				if preErr != nil || txErr != nil {
					t.Fatalf("proofGas=%d expected success: pre=%v tx=%v", proofGas, preErr, txErr)
				}
				if res.FrameReceipts[0].GasUsed != min81a1Gas {
					t.Fatalf("0x81a1 PROOF GasUsed = %d, want %d", res.FrameReceipts[0].GasUsed, min81a1Gas)
				}
			}
		}

		// EVM message calls (CALL, CALLCODE, STATICCALL, DELEGATECALL) to 0x81a1 must halt (push 0)
		// and consume the entire forwarded gas stipend, and a direct ModeSender frame to 0x81a1 must fail.
		for idx, op := range []OpCode{CALL, CALLCODE, STATICCALL, DELEGATECALL} {
			callerContract := common.BigToAddress(big.NewInt(int64(0x50810 + idx)))
			var code []byte
			code = append(code, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00)
			if op == CALL || op == CALLCODE {
				code = append(code, byte(PUSH1), 0x00) // value = 0
			}
			code = append(code, byte(PUSH20))
			code = append(code, params.Secp256k1VerifierAddress.Bytes()...)
			code = append(code,
				byte(PUSH2), 0x4e, 0x20, // 20,000 forwarded gas stipend
				byte(op),
				// Store subcall return flag + 0x10 in slot 1 so we distinguish 0 (0x10) from 1 (0x11)
				byte(PUSH1), 0x10, byte(ADD), byte(PUSH1), 0x01, byte(SSTORE),
				byte(STOP),
			)

			sdb := newR3StateDB(t)
			sdb.CreateAccount(sender)
			sdb.SetCode(sender, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
			sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
			sdb.CreateAccount(callerContract)
			sdb.SetCode(callerContract, code, tracing.CodeChangeUnspecified)

			secp := params.Secp256k1VerifierAddress
			ftx := &types.FrameTx{
				ChainID: uint256.MustFromBig(cfg.ChainID),
				Sender:  sender,
				Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
				Frames: []types.Frame{
					{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
					{Mode: types.ModeSender, Target: &callerContract, GasLimits: types.Limits{Execution: 100_000}, Value: new(uint256.Int)},
					{Mode: types.ModeSender, Target: &secp, GasLimits: types.Limits{Execution: 40_000}, Value: new(uint256.Int)},
				},
			}
			evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
			res, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
			if err != nil {
				t.Fatalf("op %s ExecuteFrameTx failed: %v", op, err)
			}
			// Slot 1 must equal 0x10 (subcall pushed 0 = halt/fail) AND frame GasUsed must include the burned 20,000 stipend.
			if got := sdb.GetState(callerContract, common.BigToHash(big.NewInt(1))); got != common.BigToHash(big.NewInt(0x10)) {
				t.Fatalf("op %s to 0x81a1 did not fail: slot 1 = %s, want 0x10", op, got.Hex())
			}
			if res.FrameReceipts[1].GasUsed < 20_000+20_000 { // 20,000 burned stipend + 20,000 SSTORE
				t.Fatalf("op %s to 0x81a1 did not consume 20,000 forwarded stipend: GasUsed=%d", op, res.FrameReceipts[1].GasUsed)
			}
			// Direct ModeSender frame targeting 0x81a1 fails and consumes all 40,000 frame gas.
			if r := res.FrameReceipts[2]; r.Status != FrameStatusFailed || r.GasUsed != 40_000 {
				t.Fatalf("direct ModeSender to 0x81a1 receipt = %+v, want status=0 gasUsed=40000", r)
			}
		}
	})

	// Gap (f): an account that exists as a state object in StateDB (Exist(addr) == true,
	// with zero balance, zero nonce, empty code so Empty(addr) == true) ALSO pays the
	// 25,000 CallNewAccountGas across value frames, APPROVE frames, and pre-payment SET_DELEGATE.
	t.Run("f_ExistingButEmptyAccountPays25000AcrossAllPaths", func(t *testing.T) {
		const senderKeyHex = "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d"
		priv, _ := crypto.HexToECDSA(senderKeyHex)
		existingEmptySender := crypto.PubkeyToAddress(priv.PublicKey)

		existingEmptyTarget := common.HexToAddress("0x0000000000000000000000000000000000050901")
		impl := common.HexToAddress("0x0000000000000000000000000000000000050902")
		paymaster := common.HexToAddress("0x0000000000000000000000000000000000050903")
		fundedSender := common.HexToAddress("0x0000000000000000000000000000000000050904")

		// 1. Value frame to existing-but-empty target (Exist == true && Empty == true):
		sdb1 := newR3StateDB(t)
		sdb1.CreateAccount(fundedSender)
		sdb1.SetCode(fundedSender, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
		sdb1.AddBalance(fundedSender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		sdb1.CreateAccount(existingEmptyTarget)
		if !sdb1.Exist(existingEmptyTarget) || !sdb1.Empty(existingEmptyTarget) {
			t.Fatalf("precondition failed: Exist=%v Empty=%v", sdb1.Exist(existingEmptyTarget), sdb1.Empty(existingEmptyTarget))
		}

		ftx1 := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  fundedSender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				{Mode: types.ModeSender, Target: &existingEmptyTarget, GasLimits: types.Limits{Execution: 50_000}, Value: uint256.NewInt(1)},
			},
		}
		evm1, rules := newR3EVM(cfg, sdb1, big.NewInt(1))
		res1, err := ExecuteFrameTx(evm1, ftx1, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("value frame to existing-empty failed: %v", err)
		}
		const wantValNew = params.ColdAccountAccessCostEIP2929 + params.CallNewAccountGas // 27,600
		if r := res1.FrameReceipts[1]; r.Status != FrameStatusSuccess || r.GasUsed != wantValNew {
			t.Fatalf("existing-empty value frame receipt = %+v, want status=1 gasUsed=%d", r, wantValNew)
		}

		// 2. APPROVE payment frame creating an existing-but-empty tx.sender:
		sdb2 := newR3StateDB(t)
		sdb2.CreateAccount(existingEmptySender)
		if !sdb2.Exist(existingEmptySender) || !sdb2.Empty(existingEmptySender) {
			t.Fatalf("precondition failed: Exist=%v Empty=%v", sdb2.Exist(existingEmptySender), sdb2.Empty(existingEmptySender))
		}
		sdb2.CreateAccount(paymaster)
		sdb2.SetCode(paymaster, makeApproveCode(nil, byte(types.ApprovePayment)), tracing.CodeChangeUnspecified)
		sdb2.AddBalance(paymaster, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		ftx2 := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  existingEmptySender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 1_000}, Value: new(uint256.Int)},
				{Mode: types.ModeVerify, Target: &paymaster, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			},
		}
		_, proof2 := signSecp256k1ProofFrame(t, ftx2, senderKeyHex)
		ftx2.Frames = append([]types.Frame{proof2}, ftx2.Frames...)

		evm2, _ := newR3EVM(cfg, sdb2, big.NewInt(1))
		res2, err := ExecuteFrameTx(evm2, ftx2, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("APPROVE for existing-empty sender failed: %v", err)
		}
		const wantApproveNew = params.ColdAccountAccessCostEIP2929 + 9 + params.CallNewAccountGas // 27,609
		if r := res2.FrameReceipts[2]; r.Status != FrameStatusSuccess || r.GasUsed != wantApproveNew {
			t.Fatalf("existing-empty APPROVE receipt = %+v, want status=1 gasUsed=%d", r, wantApproveNew)
		}

		// 3. Pre-payment SET_DELEGATE on an existing-but-empty tx.sender:
		sdb3 := newR3StateDB(t)
		sdb3.CreateAccount(existingEmptySender)
		if !sdb3.Exist(existingEmptySender) || !sdb3.Empty(existingEmptySender) {
			t.Fatalf("precondition failed: Exist=%v Empty=%v", sdb3.Exist(existingEmptySender), sdb3.Empty(existingEmptySender))
		}
		sdb3.CreateAccount(impl)
		sdb3.SetCode(impl, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
		sdb3.CreateAccount(paymaster)
		sdb3.SetCode(paymaster, makeApproveCode(nil, byte(types.ApprovePayment)), tracing.CodeChangeUnspecified)
		sdb3.AddBalance(paymaster, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		setDelData := append(bytes.Clone(types.FrameTxSetDelegateSelector), impl.Bytes()...)
		ftx3 := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  existingEmptySender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 1_000}, Value: new(uint256.Int)},
				{Mode: types.ModeSender, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int), Data: setDelData},
				{Mode: types.ModeDefault, Target: &paymaster, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			},
		}
		_, proof3 := signSecp256k1ProofFrame(t, ftx3, senderKeyHex)
		ftx3.Frames = append([]types.Frame{proof3}, ftx3.Frames...)

		evm3, _ := newR3EVM(cfg, sdb3, big.NewInt(1))
		res3, err := ExecuteFrameTx(evm3, ftx3, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("pre-payment SET_DELEGATE on existing-empty sender failed: %v", err)
		}
		const wantSetDelNew = params.WarmStorageReadCostEIP2929 + params.ColdAccountAccessCostEIP2929 + params.SetSelfDelegateWriteGas + params.CallNewAccountGas // 36,700
		if r := res3.FrameReceipts[2]; r.Status != FrameStatusSuccess || r.GasUsed != wantSetDelNew {
			t.Fatalf("existing-empty pre-payment SET_DELEGATE receipt = %+v, want status=1 gasUsed=%d", r, wantSetDelNew)
		}
	})
}
