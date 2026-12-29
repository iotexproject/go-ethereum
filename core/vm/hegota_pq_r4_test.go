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
	"math/rand"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// TestFrameEntryUnifiedEIP2929Gas verifies Item 1: frame-entry target access,
// 0xef0100/0xef0101 delegation lookup, and contract PROOF verifier lookup all
// charge EIP-2929 pricing (2,600 cold / 100 warm; contract PROOF always cold
// 2,600), while EIP-8151 ECRECOVER retains 5,900 cold / 3,000 warm / 2,800 bad.
func TestFrameEntryUnifiedEIP2929Gas(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()

	t.Run("ContractProofAlwaysCold2600", func(t *testing.T) {
		sender := common.HexToAddress("0x0000000000000000000000000000000000040101")
		verifier := common.HexToAddress("0x0000000000000000000000000000000000040102")
		claim := make([]byte, 64)
		claim[0] = 1

		// Budget 2,599 (< 2,600) must fail; budget 2,600 (== ColdAccountAccessCostEIP2929)
		// must succeed (and would fail if 3,000 were still charged).
		for _, tc := range []struct {
			name   string
			budget uint64
			wantOK bool
		}{
			{"2599_fails", params.ColdAccountAccessCostEIP2929 - 1, false},
			{"2600_succeeds", params.ColdAccountAccessCostEIP2929, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sdb := newR3StateDB(t)
				sdb.CreateAccount(verifier)
				sdb.SetCode(verifier, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
				sdb.CreateAccount(sender)
				sdb.SetCode(sender, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
				sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

				ftx := &types.FrameTx{
					ChainID: uint256.MustFromBig(cfg.ChainID),
					Sender:  sender,
					Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
					Frames: []types.Frame{
						{Mode: types.ModeProof, Target: &verifier, GasLimits: types.Limits{Execution: tc.budget}, Value: new(uint256.Int), Data: claim},
						{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
					},
				}
				evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
				_, preErr := ExecuteFramePrefix(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
				res, txErr := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
				if tc.wantOK {
					if preErr != nil || txErr != nil {
						t.Fatalf("budget %d expected success: preErr=%v txErr=%v", tc.budget, preErr, txErr)
					}
					if res.FrameReceipts[0].GasUsed != params.ColdAccountAccessCostEIP2929 {
						t.Fatalf("PROOF GasUsed = %d, want %d", res.FrameReceipts[0].GasUsed, params.ColdAccountAccessCostEIP2929)
					}
				} else {
					if !errors.Is(preErr, ErrFrameTxProofFailed) || !errors.Is(txErr, ErrFrameTxProofFailed) {
						t.Fatalf("budget %d expected ErrFrameTxProofFailed: preErr=%v txErr=%v", tc.budget, preErr, txErr)
					}
				}
			})
		}

		// Even when verifier == sender (pre-warmed by Prepare), contract PROOF is charged cold 2,600.
		sdb := newR3StateDB(t)
		// If CALLDATASIZE > 0 (PROOF frame), STOP; else (VERIFY frame), APPROVE(3, 0, 0).
		dualCode := []byte{
			byte(CALLDATASIZE), byte(PUSH1), 0x0b, byte(JUMPI),
			byte(PUSH1), 0x03, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(APPROVE),
			byte(JUMPDEST), byte(STOP),
		}
		sdb.CreateAccount(sender)
		sdb.SetCode(sender, dualCode, tracing.CodeChangeUnspecified)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		// CALLDATASIZE(2) + PUSH1(3) + JUMPI(10) + JUMPDEST(1) + STOP(0) = 16 gas
		const proofOpsGas = 16
		for _, budget := range []uint64{
			params.ColdAccountAccessCostEIP2929 + proofOpsGas - 1,
			params.ColdAccountAccessCostEIP2929 + proofOpsGas,
		} {
			ftx := &types.FrameTx{
				ChainID: uint256.MustFromBig(cfg.ChainID),
				Sender:  sender,
				Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
				Frames: []types.Frame{
					{Mode: types.ModeProof, Target: &sender, GasLimits: types.Limits{Execution: budget}, Value: new(uint256.Int), Data: claim},
					{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				},
			}
			evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
			_, err := ExecuteFramePrefix(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
			wantOK := budget == params.ColdAccountAccessCostEIP2929+proofOpsGas
			if wantOK && err != nil {
				t.Fatalf("warm-address PROOF at exact cold+ops budget %d failed: %v", budget, err)
			}
			if !wantOK && !errors.Is(err, ErrFrameTxProofFailed) {
				t.Fatalf("warm-address PROOF below cold+ops budget %d must fail: got %v", budget, err)
			}
		}
	})

	t.Run("NonProofFrameEntryAndDelegationExact2600And100", func(t *testing.T) {
		sender := common.HexToAddress("0x0000000000000000000000000000000000040201")
		senderImpl := common.HexToAddress("0x0000000000000000000000000000000000040202")
		coldStop := common.HexToAddress("0x0000000000000000000000000000000000040203")
		del7702 := common.HexToAddress("0x0000000000000000000000000000000000040204")
		del7702Impl := common.HexToAddress("0x0000000000000000000000000000000000040205")
		del7851 := common.HexToAddress("0x0000000000000000000000000000000000040206")
		del7851Impl := common.HexToAddress("0x0000000000000000000000000000000000040207")

		sdb := newR3StateDB(t)
		sdb.CreateAccount(senderImpl)
		// PUSH1 3 (3) + PUSH1 0 (3) + PUSH1 0 (3) + APPROVE (0) = 9 gas
		sdb.SetCode(senderImpl, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
		sdb.CreateAccount(sender)
		sdb.SetCode(sender, types.AddressToEIP7851Delegation(senderImpl), tracing.CodeChangeUnspecified)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		for _, a := range []common.Address{coldStop, del7702Impl, del7851Impl} {
			sdb.CreateAccount(a)
			sdb.SetCode(a, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
		}
		sdb.CreateAccount(del7702)
		sdb.SetCode(del7702, types.AddressToDelegation(del7702Impl), tracing.CodeChangeUnspecified)
		sdb.CreateAccount(del7851)
		sdb.SetCode(del7851, types.AddressToEIP7851Delegation(del7851Impl), tracing.CodeChangeUnspecified)

		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  sender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				// Frame 0: warm sender (100) + cold senderImpl (2,600) + 9 ops = 2,709
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 1: cold target coldStop (2,600) + STOP (0) = 2,600
				{Mode: types.ModeSender, Target: &coldStop, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 2: now-warm target coldStop (100) + STOP (0) = 100
				{Mode: types.ModeSender, Target: &coldStop, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 3: cold 0xef0100 del7702 (2,600) + cold del7702Impl (2,600) = 5,200
				{Mode: types.ModeSender, Target: &del7702, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 4: warm 0xef0100 del7702 (100) + warm del7702Impl (100) = 200
				{Mode: types.ModeSender, Target: &del7702, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 5: cold 0xef0101 del7851 (2,600) + cold del7851Impl (2,600) = 5,200
				{Mode: types.ModeDefault, Target: &del7851, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 6: warm 0xef0101 del7851 (100) + warm del7851Impl (100) = 200
				{Mode: types.ModeDefault, Target: &del7851, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			},
		}

		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		pres, err := ExecuteFramePrefix(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("ExecuteFramePrefix failed: %v", err)
		}
		if wantPrefix := uint64(100 + 2600 + 9); pres.PrefixGasUsed != wantPrefix {
			t.Fatalf("PrefixGasUsed = %d, want %d", pres.PrefixGasUsed, wantPrefix)
		}

		res, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("ExecuteFrameTx failed: %v", err)
		}
		wants := []uint64{
			100 + 2600 + 9, // Frame 0
			2600,           // Frame 1
			100,            // Frame 2
			2600 + 2600,    // Frame 3
			100 + 100,      // Frame 4
			2600 + 2600,    // Frame 5
			100 + 100,      // Frame 6
		}
		for i, want := range wants {
			if got := res.FrameReceipts[i].GasUsed; got != want {
				t.Fatalf("Frame %d GasUsed = %d, want %d", i, got, want)
			}
		}
	})
}

// TestNewAccountCreationGasInValueFramesAndApprove verifies Item 2: pre-EIP-8037
// charges CallNewAccountGas (25,000) when a value-bearing frame funds an empty
// target or when an APPROVE payment frame creates an empty sender account.
func TestNewAccountCreationGasInValueFramesAndApprove(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()

	t.Run("ValueFrameToEmptyVsNonEmptyTarget", func(t *testing.T) {
		sender := common.HexToAddress("0x0000000000000000000000000000000000040301")
		freshCold := common.HexToAddress("0x0000000000000000000000000000000000040302")
		freshWarm := common.HexToAddress("0x0000000000000000000000000000000000040303")
		existingFunded := common.HexToAddress("0x0000000000000000000000000000000000040304")
		tightTarget := common.HexToAddress("0x0000000000000000000000000000000000040305")

		sdb := newR3StateDB(t)
		sdb.CreateAccount(sender)
		sdb.SetCode(sender, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		sdb.AddBalance(existingFunded, uint256.NewInt(1), tracing.BalanceChangeUnspecified)

		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  sender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 1: cold empty recipient -> 2,600 + 25,000 = 27,600
				{Mode: types.ModeSender, Target: &freshCold, GasLimits: types.Limits{Execution: 50_000}, Value: uint256.NewInt(1)},
				// Frame 2: zero-value touch warms freshWarm without creating it -> 2,600
				{Mode: types.ModeSender, Target: &freshWarm, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 3: warm empty recipient -> 100 + 25,000 = 25,100
				{Mode: types.ModeSender, Target: &freshWarm, GasLimits: types.Limits{Execution: 50_000}, Value: uint256.NewInt(1)},
				// Frame 4: cold non-empty recipient -> 2,600 (no 25,000 surcharge)
				{Mode: types.ModeSender, Target: &existingFunded, GasLimits: types.Limits{Execution: 50_000}, Value: uint256.NewInt(1)},
				// Frame 5: cold empty recipient with 27,599 (< 27,600) -> OOG, recipient stays empty
				{Mode: types.ModeSender, Target: &tightTarget, GasLimits: types.Limits{Execution: params.ColdAccountAccessCostEIP2929 + params.CallNewAccountGas - 1}, Value: uint256.NewInt(1)},
			},
		}

		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		res, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("ExecuteFrameTx failed: %v", err)
		}
		if got, want := res.FrameReceipts[1].GasUsed, params.ColdAccountAccessCostEIP2929+params.CallNewAccountGas; got != want || res.FrameReceipts[1].Status != FrameStatusSuccess {
			t.Fatalf("Frame 1 cold empty value frame = %+v, want status=1 gas=%d", res.FrameReceipts[1], want)
		}
		if got, want := res.FrameReceipts[2].GasUsed, params.ColdAccountAccessCostEIP2929; got != want {
			t.Fatalf("Frame 2 zero-value touch gas = %d, want %d", got, want)
		}
		if got, want := res.FrameReceipts[3].GasUsed, params.WarmStorageReadCostEIP2929+params.CallNewAccountGas; got != want || res.FrameReceipts[3].Status != FrameStatusSuccess {
			t.Fatalf("Frame 3 warm empty value frame = %+v, want status=1 gas=%d", res.FrameReceipts[3], want)
		}
		if got, want := res.FrameReceipts[4].GasUsed, params.ColdAccountAccessCostEIP2929; got != want || res.FrameReceipts[4].Status != FrameStatusSuccess {
			t.Fatalf("Frame 4 non-empty value frame = %+v, want status=1 gas=%d", res.FrameReceipts[4], want)
		}
		if res.FrameReceipts[5].Status != FrameStatusFailed || res.FrameReceipts[5].GasUsed != params.ColdAccountAccessCostEIP2929+params.CallNewAccountGas-1 {
			t.Fatalf("Frame 5 under-budget value frame = %+v, want OOG failure", res.FrameReceipts[5])
		}
		if !sdb.Empty(tightTarget) {
			t.Fatalf("OOG value frame must not fund or create tightTarget")
		}
	})

	t.Run("ApproveCreatingEmptySenderContractAndCodelessSponsor", func(t *testing.T) {
		const senderKeyHex = "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d"
		const sponsorKeyHex = "6cbed15c793ce57650b9877cf6fa156fbef513c4e6134f022a85b1ffdd59b2a1"

		// 1. Contract Paymaster sponsoring an empty EOA sender (balance=0, nonce=0, code=empty).
		paymaster := common.HexToAddress("0x0000000000000000000000000000000000040310")
		// PUSH1 1 (3) + PUSH1 0 (3) + PUSH1 0 (3) + APPROVE (25,000 when sender is empty) = 25,009 + 2,600 cold entry = 27,609
		const exactContractSponsorGas = params.ColdAccountAccessCostEIP2929 + 9 + params.CallNewAccountGas

		for _, sponsorBudget := range []uint64{exactContractSponsorGas - 1, exactContractSponsorGas} {
			sdb := newR3StateDB(t)
			sdb.CreateAccount(paymaster)
			sdb.SetCode(paymaster, makeApproveCode(nil, byte(types.ApprovePayment)), tracing.CodeChangeUnspecified)
			sdb.AddBalance(paymaster, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

			priv, _ := crypto.HexToECDSA(senderKeyHex)
			emptySender := crypto.PubkeyToAddress(priv.PublicKey)
			if !sdb.Empty(emptySender) {
				t.Fatal("precondition: emptySender must be empty")
			}

			ftx := &types.FrameTx{
				ChainID: uint256.MustFromBig(cfg.ChainID),
				Sender:  emptySender,
				Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
				Frames: []types.Frame{
					{Mode: types.ModeVerify, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 1_000}, Value: new(uint256.Int)},
					{Mode: types.ModeVerify, Target: &paymaster, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: sponsorBudget}, Value: new(uint256.Int)},
				},
			}
			_, proof := signSecp256k1ProofFrame(t, ftx, senderKeyHex)
			ftx.Frames = append([]types.Frame{proof}, ftx.Frames...)

			evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
			pres, preErr := ExecuteFramePrefix(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
			res, txErr := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})

			if sponsorBudget < exactContractSponsorGas {
				if !errors.Is(preErr, ErrFrameTxVerifyFailed) || !errors.Is(txErr, ErrFrameTxVerifyFailed) {
					t.Fatalf("budget %d expected ErrFrameTxVerifyFailed: preErr=%v txErr=%v", sponsorBudget, preErr, txErr)
				}
			} else {
				if preErr != nil || txErr != nil {
					t.Fatalf("budget %d expected success: preErr=%v txErr=%v", sponsorBudget, preErr, txErr)
				}
				if res.FrameReceipts[2].GasUsed != exactContractSponsorGas {
					t.Fatalf("contract sponsor APPROVE GasUsed = %d, want %d", res.FrameReceipts[2].GasUsed, exactContractSponsorGas)
				}
				if pres.PrefixGasUsed != res.FrameReceipts[0].GasUsed+res.FrameReceipts[1].GasUsed+res.FrameReceipts[2].GasUsed {
					t.Fatalf("PrefixGasUsed %d != executed prefix sum", pres.PrefixGasUsed)
				}
				if !slices.Contains(pres.ReadAccounts, emptySender) {
					t.Fatalf("ReadAccounts %v must include emptySender %s", pres.ReadAccounts, emptySender.Hex())
				}
			}
		}

		// Queued future nonce (ExpectedNonce = 1 while stateNonce = 0) must NOT charge 25,000 again.
		sdbQ := newR3StateDB(t)
		sdbQ.CreateAccount(paymaster)
		sdbQ.SetCode(paymaster, makeApproveCode(nil, byte(types.ApprovePayment)), tracing.CodeChangeUnspecified)
		sdbQ.AddBalance(paymaster, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		priv, _ := crypto.HexToECDSA(senderKeyHex)
		emptySender := crypto.PubkeyToAddress(priv.PublicKey)
		queuedBudget := params.ColdAccountAccessCostEIP2929 + 9 // 2,609 (< 27,609)
		ftxQ := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Nonce:   1,
			Sender:  emptySender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 1_000}, Value: new(uint256.Int)},
				{Mode: types.ModeVerify, Target: &paymaster, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: queuedBudget}, Value: new(uint256.Int)},
			},
		}
		_, proofQ := signSecp256k1ProofFrame(t, ftxQ, senderKeyHex)
		ftxQ.Frames = append([]types.Frame{proofQ}, ftxQ.Frames...)
		expNonce := uint64(1)
		evmQ, rulesQ := newR3EVM(cfg, sdbQ, big.NewInt(1))
		if _, err := ExecuteFramePrefix(evmQ, ftxQ, ActivePrecompiles(rulesQ), FrameExecConfig{ExpectedNonce: &expNonce}); err != nil {
			t.Fatalf("queued nonce=1 prefix unexpectedly charged empty-sender surcharge: %v", err)
		}

		// 2. Codeless EOA sponsor approving payment for an empty EOA sender:
		//    2,600 (cold sponsor access) + 25,000 (CallNewAccountGas) = 27,600 exact.
		const exactEOASponsorGas = params.ColdAccountAccessCostEIP2929 + params.CallNewAccountGas
		sponsorPriv, _ := crypto.HexToECDSA(sponsorKeyHex)
		sponsorEOA := crypto.PubkeyToAddress(sponsorPriv.PublicKey)
		for _, budget := range []uint64{exactEOASponsorGas - 1, exactEOASponsorGas} {
			sdb := newR3StateDB(t)
			sdb.AddBalance(sponsorEOA, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

			// Build tx with 2 PROOF frames (sender + sponsorEOA) and 2 VERIFY frames.
			secp := params.Secp256k1VerifierAddress
			p0 := make([]byte, 64+65)
			copy(p0[12:32], emptySender.Bytes())
			p1 := make([]byte, 64+65)
			copy(p1[12:32], sponsorEOA.Bytes())
			ftx := &types.FrameTx{
				ChainID: uint256.MustFromBig(cfg.ChainID),
				Sender:  emptySender,
				Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
				Frames: []types.Frame{
					{Mode: types.ModeProof, Target: &secp, GasLimits: types.Limits{Execution: 10_000}, Value: new(uint256.Int), Data: p0},
					{Mode: types.ModeProof, Target: &secp, GasLimits: types.Limits{Execution: 10_000}, Value: new(uint256.Int), Data: p1},
					{Mode: types.ModeVerify, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 1_000}, Value: new(uint256.Int)},
					{Mode: types.ModeVerify, Target: &sponsorEOA, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: budget}, Value: new(uint256.Int)},
				},
			}
			sigHash := ftx.SigHash()
			sig0, _ := crypto.Sign(sigHash.Bytes(), priv)
			p0[64] = sig0[64]
			copy(p0[65:129], sig0[:64])
			sig1, _ := crypto.Sign(sigHash.Bytes(), sponsorPriv)
			p1[64] = sig1[64]
			copy(p1[65:129], sig1[:64])

			evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
			_, preErr := ExecuteFramePrefix(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
			res, txErr := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
			if budget < exactEOASponsorGas {
				if !errors.Is(preErr, ErrFrameTxVerifyFailed) || !errors.Is(txErr, ErrFrameTxVerifyFailed) {
					t.Fatalf("codeless sponsor budget %d expected ErrFrameTxVerifyFailed: pre=%v tx=%v", budget, preErr, txErr)
				}
			} else {
				if preErr != nil || txErr != nil {
					t.Fatalf("codeless sponsor budget %d expected success: pre=%v tx=%v", budget, preErr, txErr)
				}
				if res.FrameReceipts[3].GasUsed != exactEOASponsorGas {
					t.Fatalf("codeless sponsor GasUsed = %d, want %d", res.FrameReceipts[3].GasUsed, exactEOASponsorGas)
				}
			}
		}
	})
}

// TestFramePrefixAndFullExecAgreement runs 250 randomized scenarios across
// empty/funded senders, self-paid/sponsored prefixes, custom/protocol PROOF
// verifiers, and empty/non-empty value frames, asserting 100% agreement between
// ExecuteFramePrefix and ExecuteFrameTx on validity, Payer, MaxGas, MaxCost,
// and PrefixGasUsed.
func TestFramePrefixAndFullExecAgreement(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()
	rng := rand.New(rand.NewSource(0x8141_2026))

	const senderKeyHex = "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d"
	senderPriv, _ := crypto.HexToECDSA(senderKeyHex)
	eoaSender := crypto.PubkeyToAddress(senderPriv.PublicKey)

	contractSender := common.HexToAddress("0x0000000000000000000000000000000000040401")
	paymaster := common.HexToAddress("0x0000000000000000000000000000000000040402")
	customVerifier := common.HexToAddress("0x0000000000000000000000000000000000040403")
	reverter := common.HexToAddress("0x0000000000000000000000000000000000040404")

	for iter := 0; iter < 250; iter++ {
		sdb := newR3StateDB(t)
		sdb.CreateAccount(paymaster)
		sdb.SetCode(paymaster, makeApproveCode(nil, byte(types.ApprovePayment)), tracing.CodeChangeUnspecified)
		sdb.AddBalance(paymaster, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		sdb.CreateAccount(customVerifier)
		sdb.SetCode(customVerifier, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
		sdb.CreateAccount(reverter)
		sdb.SetCode(reverter, []byte{byte(PUSH1), 0, byte(PUSH1), 0, byte(REVERT)}, tracing.CodeChangeUnspecified)

		useEOASender := rng.Intn(2) == 0
		senderFunded := rng.Intn(2) == 0
		sponsored := !senderFunded || rng.Intn(2) == 0

		var sender common.Address
		var frames []types.Frame
		prefixCount := 0

		if useEOASender {
			sender = eoaSender
			if senderFunded {
				sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
			}
			if sponsored {
				sponsorGas := uint64(5_000 + rng.Intn(40_000)) // exercises both <27,609 OOG and >=27,609 pass
				frames = append(frames,
					types.Frame{Mode: types.ModeVerify, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 2_000}, Value: new(uint256.Int)},
					types.Frame{Mode: types.ModeVerify, Target: &paymaster, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: sponsorGas}, Value: new(uint256.Int)},
				)
				prefixCount = 3 // +1 for prepended 0x81a1 PROOF
			} else {
				verifyGas := uint64(50 + rng.Intn(500))
				frames = append(frames,
					types.Frame{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: verifyGas}, Value: new(uint256.Int)},
				)
				prefixCount = 2
			}
		} else {
			sender = contractSender
			sdb.CreateAccount(sender)
			if sponsored {
				sdb.SetCode(sender, makeApproveCode(nil, byte(types.ApproveExecution)), tracing.CodeChangeUnspecified)
				if senderFunded {
					sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
				}
				claim := make([]byte, 64+rng.Intn(128))
				claim[0] = 1
				proofGas := uint64(2_400 + rng.Intn(1_000)) // straddles 2,600 boundary
				frames = append(frames,
					types.Frame{Mode: types.ModeProof, Target: &customVerifier, GasLimits: types.Limits{Execution: proofGas}, Value: new(uint256.Int), Data: claim},
					types.Frame{Mode: types.ModeVerify, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 10_000}, Value: new(uint256.Int)},
					types.Frame{Mode: types.ModeVerify, Target: &paymaster, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				)
				prefixCount = 3
			} else {
				sdb.SetCode(sender, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
				sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
				frames = append(frames,
					types.Frame{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 10_000}, Value: new(uint256.Int)},
				)
				prefixCount = 1
			}
		}

		// Append 1-3 body frames (empty/funded value transfers, reverts).
		bodyCount := 1 + rng.Intn(3)
		for b := 0; b < bodyCount; b++ {
			recip := common.BigToAddress(big.NewInt(int64(0x900000 + iter*10 + b)))
			if rng.Intn(2) == 0 {
				sdb.AddBalance(recip, uint256.NewInt(5), tracing.BalanceChangeUnspecified)
			}
			val := new(uint256.Int)
			if rng.Intn(2) == 0 {
				val = uint256.NewInt(uint64(1 + rng.Intn(10)))
			}
			target := &recip
			if val.IsZero() && rng.Intn(3) == 0 {
				target = &reverter
			}
			frames = append(frames, types.Frame{
				Mode:      types.ModeSender,
				Target:    target,
				GasLimits: types.Limits{Execution: uint64(5_000 + rng.Intn(40_000))},
				Value:     val,
			})
		}

		baseFee := big.NewInt(int64(1 + rng.Intn(20)))
		tip := uint256.NewInt(uint64(rng.Intn(5)))
		maxFee := uint256.NewInt(1e15)

		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  sender,
			Fees:    types.Fees{MaxFee: maxFee, MaxPriorityFeePerGas: tip},
			Frames:  frames,
		}
		if useEOASender {
			_, proof := signSecp256k1ProofFrame(t, ftx, senderKeyHex)
			ftx.Frames = append([]types.Frame{proof}, ftx.Frames...)
		}

		sdbCopy := sdb.Copy()
		evmPre, rules := newR3EVM(cfg, sdb, baseFee)
		pres, preErr := ExecuteFramePrefix(evmPre, ftx, ActivePrecompiles(rules), FrameExecConfig{})

		evmFull, _ := newR3EVM(cfg, sdbCopy, baseFee)
		fres, fullErr := ExecuteFrameTx(evmFull, ftx, ActivePrecompiles(rules), FrameExecConfig{})

		if (preErr != nil) != (fullErr != nil) {
			t.Fatalf("iter %d: prefix/full validity mismatch: preErr=%v fullErr=%v", iter, preErr, fullErr)
		}
		if preErr != nil {
			continue
		}
		if pres.Payer != fres.Payer {
			t.Fatalf("iter %d: Payer mismatch: prefix=%s full=%s", iter, pres.Payer.Hex(), fres.Payer.Hex())
		}
		if pres.MaxGas != fres.MaxGas {
			t.Fatalf("iter %d: MaxGas mismatch: prefix=%d full=%d", iter, pres.MaxGas, fres.MaxGas)
		}
		// Compute expected MaxCost from Fees & BaseFee and compare with actual fee settlement.
		wantMaxCost, _, ok := types.FrameTxFeeBudget(maxFee, tip, fres.MaxGas, 0, uint256.MustFromBig(baseFee), uint256.NewInt(1))
		if !ok || pres.MaxCost.Cmp(wantMaxCost.ToBig()) != 0 {
			t.Fatalf("iter %d: MaxCost mismatch: prefix=%s want=%s", iter, pres.MaxCost, wantMaxCost.ToBig())
		}
		var execPrefixGas uint64
		for i := 0; i < prefixCount; i++ {
			execPrefixGas += fres.FrameReceipts[i].GasUsed
		}
		if pres.PrefixGasUsed != execPrefixGas {
			t.Fatalf("iter %d: PrefixGasUsed=%d != full prefix frames sum=%d", iter, pres.PrefixGasUsed, execPrefixGas)
		}
	}
}

// TestSetDelegateRevertsOnEveryRejectedTarget verifies Item 3 & P3-3: every
// rejected SET_DELEGATE target, bad calldata length, or missing secp256k1 claim
// reverts (preserving unused frame gas) with exact expected GasUsed.
func TestSetDelegateRevertsOnEveryRejectedTarget(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()
	const keyHex = "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d"
	priv, _ := crypto.HexToECDSA(keyHex)
	sender := crypto.PubkeyToAddress(priv.PublicKey)

	validImpl := common.HexToAddress("0x0000000000000000000000000000000000040501")
	codeless := common.HexToAddress("0x0000000000000000000000000000000000040502")
	del7702 := common.HexToAddress("0x0000000000000000000000000000000000040503")
	del7851 := common.HexToAddress("0x0000000000000000000000000000000000040504")
	policyBlocked := common.HexToAddress("0x0000000000000000000000000000000000040505")
	precompileSha := common.BytesToAddress([]byte{0x02})

	const frameGas = 50_000
	mkData := func(target common.Address) []byte {
		return append(bytes.Clone(types.FrameTxSetDelegateSelector), target.Bytes()...)
	}

	cases := []struct {
		name     string
		data     []byte
		wantGas  uint64
		denyHook bool
	}{
		{"bad_length_short_4B", bytes.Clone(types.FrameTxSetDelegateSelector), params.WarmStorageReadCostEIP2929, false},
		{"bad_length_long_25B", append(mkData(validImpl), 0xff), params.WarmStorageReadCostEIP2929, false},
		{"zero_address", mkData(common.Address{}), params.WarmStorageReadCostEIP2929, false},
		{"self_sender", mkData(sender), params.WarmStorageReadCostEIP2929 + params.WarmStorageReadCostEIP2929, false},
		{"precompile_0x02", mkData(precompileSha), params.WarmStorageReadCostEIP2929 + params.WarmStorageReadCostEIP2929, false},
		{"protocol_verifier_0x81a1", mkData(params.Secp256k1VerifierAddress), params.WarmStorageReadCostEIP2929 + params.ColdAccountAccessCostEIP2929, false},
		{"codeless_target", mkData(codeless), params.WarmStorageReadCostEIP2929 + params.ColdAccountAccessCostEIP2929, false},
		{"delegated_7702_target", mkData(del7702), params.WarmStorageReadCostEIP2929 + params.ColdAccountAccessCostEIP2929, false},
		{"delegated_7851_target", mkData(del7851), params.WarmStorageReadCostEIP2929 + params.ColdAccountAccessCostEIP2929, false},
		{"policy_hook_rejected", mkData(policyBlocked), params.WarmStorageReadCostEIP2929 + params.ColdAccountAccessCostEIP2929, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sdb := newR3StateDB(t)
			sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
			sdb.CreateAccount(validImpl)
			sdb.SetCode(validImpl, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
			sdb.CreateAccount(policyBlocked)
			sdb.SetCode(policyBlocked, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
			sdb.CreateAccount(del7702)
			sdb.SetCode(del7702, types.AddressToDelegation(validImpl), tracing.CodeChangeUnspecified)
			sdb.CreateAccount(del7851)
			sdb.SetCode(del7851, types.AddressToEIP7851Delegation(validImpl), tracing.CodeChangeUnspecified)

			ftx := &types.FrameTx{
				ChainID: uint256.MustFromBig(cfg.ChainID),
				Sender:  sender,
				Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
				Frames: []types.Frame{
					{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
					{Mode: types.ModeSender, GasLimits: types.Limits{Execution: frameGas}, Value: new(uint256.Int), Data: tc.data},
				},
			}
			_, proof := signSecp256k1ProofFrame(t, ftx, keyHex)
			ftx.Frames = append([]types.Frame{proof}, ftx.Frames...)

			evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
			if tc.denyHook {
				evm.Context.CanSetDelegation = func(StateDB, common.Address, common.Address, bool) error {
					return errors.New("non-canonical lock target")
				}
			}
			res, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
			if err != nil {
				t.Fatalf("%s: unexpected ExecuteFrameTx error: %v", tc.name, err)
			}
			r := res.FrameReceipts[2]
			if r.Status != FrameStatusFailed {
				t.Fatalf("%s: status = %d, want FrameStatusFailed", tc.name, r.Status)
			}
			if r.GasUsed != tc.wantGas {
				t.Fatalf("%s: GasUsed = %d, want %d (must revert preserving remaining gas of %d)", tc.name, r.GasUsed, tc.wantGas, frameGas)
			}
			if len(sdb.GetCode(sender)) != 0 {
				t.Fatalf("%s: sender code mutated to %x", tc.name, sdb.GetCode(sender))
			}
		})
	}

	// Direct check for missing secp256k1 claim in SET_DELEGATE: must wrap
	// ErrExecutionReverted (preserving unused gas) and ErrFrameTxMissingSecp256k1Claim.
	t.Run("missing_secp256k1_claim_reverts", func(t *testing.T) {
		sdb := newR3StateDB(t)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		sdb.CreateAccount(validImpl)
		sdb.SetCode(validImpl, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		precompiles := ActivePrecompiles(rules)
		sdb.Prepare(rules, sender, evm.Context.Coinbase, nil, precompiles, nil)

		frame := types.Frame{
			Mode:      types.ModeSender,
			GasLimits: types.Limits{Execution: frameGas},
			Value:     new(uint256.Int),
			Data:      mkData(validImpl),
		}
		fctx := &FrameContext{
			Sender:         sender,
			Frames:         []types.Frame{frame},
			SenderApproved: true,
		}
		evm.TxContext.FrameContext = fctx
		receipt, vmerr := executeNonProofFrame(evm, fctx, &fctx.Frames[0], sender, precompiles)
		if !errors.Is(vmerr, ErrExecutionReverted) || !errors.Is(vmerr, ErrFrameTxMissingSecp256k1Claim) {
			t.Fatalf("missing claim err = %v, want ErrExecutionReverted & ErrFrameTxMissingSecp256k1Claim", vmerr)
		}
		if receipt.Status != FrameStatusFailed || receipt.GasUsed != params.WarmStorageReadCostEIP2929 {
			t.Fatalf("missing claim receipt = %+v, want status=0 gasUsed=%d", receipt, params.WarmStorageReadCostEIP2929)
		}
	})
}

// TestApprovalRollbackThroughCallAndStaticCall verifies Item 4a: removing
// FrameContext.RestoreSnapshot(approvals) in EITHER EVM.Call (evm.go:347) OR
// EVM.StaticCall (evm.go:485) fails immediately when a re-entrant call into
// Sender approves and the intermediate callee then reverts.
func TestApprovalRollbackThroughCallAndStaticCall(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()
	sender := common.HexToAddress("0x0000000000000000000000000000000000040601")
	helper := common.HexToAddress("0x0000000000000000000000000000000000040602")

	buildCallTo := func(op OpCode, target common.Address, argByte byte) []byte {
		var code []byte
		if argByte != 0 {
			code = append(code, byte(PUSH1), argByte, byte(PUSH1), 0x00, byte(MSTORE8))
			// retSize=0, retOff=0, argSize=1, argOff=0
			code = append(code, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x01, byte(PUSH1), 0x00)
		} else {
			code = append(code, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00)
		}
		if op == CALL {
			code = append(code, byte(PUSH1), 0x00) // value = 0
		}
		code = append(code, byte(PUSH20))
		code = append(code, target.Bytes()...)
		code = append(code, byte(PUSH3), 0x03, 0x0d, 0x40, byte(op), byte(POP))
		return code
	}

	for _, tc := range []struct {
		name string
		op   OpCode
		mode uint64
	}{
		{"CALL_ModeDefault", CALL, types.ModeDefault},
		{"STATICCALL_ModeVerify", STATICCALL, types.ModeVerify},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sdb := newR3StateDB(t)
			const initBal = uint64(1_000_000_000)

			// Sender bytecode:
			//   if CALLDATASIZE != 0 (re-entrant call from helper) -> APPROVE(3, 0, 0)
			//   else -> CALL/STATICCALL(helper); STOP (swallowing helper's revert!)
			callHelper := append(buildCallTo(tc.op, helper, 0), byte(STOP))
			var senderCode []byte
			reentrantPC := byte(4 + len(callHelper))
			senderCode = append(senderCode, byte(CALLDATASIZE), byte(PUSH1), reentrantPC, byte(JUMPI))
			senderCode = append(senderCode, callHelper...)
			senderCode = append(senderCode,
				byte(JUMPDEST),
				byte(PUSH1), byte(types.ApproveExecutionAndPayment),
				byte(PUSH1), 0x00,
				byte(PUSH1), 0x00,
				byte(APPROVE),
			)

			// Helper bytecode: CALL/STATICCALL(sender, 1-byte calldata 0x01); REVERT(0, 0)
			helperCode := append(buildCallTo(tc.op, sender, 0x01), byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(REVERT))

			sdb.CreateAccount(sender)
			sdb.SetCode(sender, senderCode, tracing.CodeChangeUnspecified)
			sdb.AddBalance(sender, uint256.NewInt(initBal), tracing.BalanceChangeUnspecified)
			sdb.CreateAccount(helper)
			sdb.SetCode(helper, helperCode, tracing.CodeChangeUnspecified)

			ftx := &types.FrameTx{
				ChainID: uint256.MustFromBig(cfg.ChainID),
				Sender:  sender,
				Fees:    types.Fees{MaxFee: uint256.NewInt(10_000_000), MaxPriorityFeePerGas: uint256.NewInt(1)},
				Frames: []types.Frame{{
					Mode:      tc.mode,
					Flags:     types.ApproveExecutionAndPayment,
					GasLimits: types.Limits{Execution: 400_000},
					Value:     new(uint256.Int),
				}},
			}

			evm, rules := newR3EVM(cfg, sdb, big.NewInt(10))
			if tc.mode == types.ModeVerify {
				if _, err := ExecuteFramePrefix(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{}); !errors.Is(err, ErrFrameTxNotApproved) {
					t.Fatalf("%s ExecuteFramePrefix err = %v, want ErrFrameTxNotApproved", tc.name, err)
				}
			}
			if _, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{}); !errors.Is(err, ErrFrameTxNotApproved) {
				t.Fatalf("%s ExecuteFrameTx err = %v, want ErrFrameTxNotApproved", tc.name, err)
			}
			if got := sdb.GetNonce(sender); got != 0 {
				t.Fatalf("%s nonce mutated to %d, want 0", tc.name, got)
			}
			if got := sdb.GetBalance(sender).Uint64(); got != initBal {
				t.Fatalf("%s balance mutated to %d, want %d", tc.name, got, initBal)
			}
		})
	}
}

// TestApproveAddressTargetAndDoublePayment verifies Item 4b:
//  1. opApprove requires ADDRESS == fc.CurrentTarget() (rejecting subcalls to other contracts).
//  2. FrameApprove rejects paying twice (ApprovePayment when fc.Payer != nil).
func TestApproveAddressTargetAndDoublePayment(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()

	t.Run("ApproveFromNonTargetCalleeReverts", func(t *testing.T) {
		sender := common.HexToAddress("0x0000000000000000000000000000000000040701")
		callee := common.HexToAddress("0x0000000000000000000000000000000000040702")

		// Sender STATICCALLs callee (ADDRESS == callee != CurrentTarget(sender)) and STOP.
		senderCode := []byte{
			byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00,
			byte(PUSH20),
		}
		senderCode = append(senderCode, callee.Bytes()...)
		senderCode = append(senderCode, byte(PUSH2), 0x75, 0x30, byte(STATICCALL), byte(POP), byte(STOP))

		sdb := newR3StateDB(t)
		sdb.CreateAccount(sender)
		sdb.SetCode(sender, senderCode, tracing.CodeChangeUnspecified)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		sdb.CreateAccount(callee)
		sdb.SetCode(callee, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
		sdb.AddBalance(callee, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  sender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 100_000}, Value: new(uint256.Int)},
			},
		}
		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		if _, err := ExecuteFramePrefix(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{}); !errors.Is(err, ErrFrameTxNotApproved) {
			t.Fatalf("ExecuteFramePrefix err = %v, want ErrFrameTxNotApproved", err)
		}
		if _, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{}); !errors.Is(err, ErrFrameTxNotApproved) {
			t.Fatalf("ExecuteFrameTx err = %v, want ErrFrameTxNotApproved", err)
		}
	})

	t.Run("DoublePaymentRejected", func(t *testing.T) {
		sender := common.HexToAddress("0x0000000000000000000000000000000000040711")
		sponsor := common.HexToAddress("0x0000000000000000000000000000000000040712")

		sdb := newR3StateDB(t)
		sdb.CreateAccount(sender)
		sdb.SetCode(sender, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		sdb.CreateAccount(sponsor)
		sdb.SetCode(sponsor, makeApproveCode(nil, byte(types.ApprovePayment)), tracing.CodeChangeUnspecified)
		const sponsorInit = uint64(1e18)
		sdb.AddBalance(sponsor, uint256.NewInt(sponsorInit), tracing.BalanceChangeUnspecified)

		// 1. Second payment approval in VERIFY fails the whole tx with ErrFrameTxVerifyFailed.
		ftxVerifyDup := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  sender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				{Mode: types.ModeVerify, Target: &sponsor, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			},
		}
		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		if _, err := ExecuteFramePrefix(evm, ftxVerifyDup, ActivePrecompiles(rules), FrameExecConfig{}); !errors.Is(err, ErrFrameTxVerifyFailed) {
			t.Fatalf("duplicate VERIFY payment err = %v, want ErrFrameTxVerifyFailed", err)
		}
		if _, err := ExecuteFrameTx(evm, ftxVerifyDup, ActivePrecompiles(rules), FrameExecConfig{}); !errors.Is(err, ErrFrameTxVerifyFailed) {
			t.Fatalf("duplicate VERIFY payment full err = %v, want ErrFrameTxVerifyFailed", err)
		}

		// 2. Second payment approval in ModeDefault reverts that body frame cleanly, keeping original payer & sponsor balance.
		ftxBodyDup := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  sender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				{Mode: types.ModeDefault, Target: &sponsor, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			},
		}
		res, err := ExecuteFrameTx(evm, ftxBodyDup, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("duplicate DEFAULT payment unexpected tx err: %v", err)
		}
		if res.Payer != sender || res.FrameReceipts[1].Status != FrameStatusFailed || res.FrameReceipts[1].GasUsed >= 50_000 {
			t.Fatalf("unexpected duplicate DEFAULT payment outcome: payer=%s receipt=%+v", res.Payer.Hex(), res.FrameReceipts[1])
		}
		if sdb.GetBalance(sponsor).Uint64() != sponsorInit {
			t.Fatalf("sponsor balance changed despite rejected duplicate payment: %s", sdb.GetBalance(sponsor))
		}
	})
}

type spyNonceCallsStateDB struct {
	*state.StateDB
	setNonceCalls int
}

func (s *spyNonceCallsStateDB) SetNonce(addr common.Address, nonce uint64, reason tracing.NonceChangeReason) {
	s.setNonceCalls++
	s.StateDB.SetNonce(addr, nonce, reason)
}

// TestPrefixRequiresExecutionApprovalAndSkipNonceIncrement verifies Item 4c:
//  1. Prefix rejects a VERIFY frame that neither approves execution nor payment.
//  2. ExecuteFramePrefix increments nonce when ExpectedNonce matches stateNonce
//     (and rolls it back on return), and skips SetNonce when ExpectedNonce > stateNonce.
func TestPrefixRequiresExecutionApprovalAndSkipNonceIncrement(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()
	sender := common.HexToAddress("0x0000000000000000000000000000000000040801")

	// 1. VERIFY runs STOP without APPROVE -> ErrFrameTxNotApproved.
	sdb := newR3StateDB(t)
	sdb.CreateAccount(sender)
	sdb.SetCode(sender, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
	sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
	noApproveTx := &types.FrameTx{
		ChainID: uint256.MustFromBig(cfg.ChainID),
		Sender:  sender,
		Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
		Frames: []types.Frame{
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
		},
	}
	evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
	if _, err := ExecuteFramePrefix(evm, noApproveTx, ActivePrecompiles(rules), FrameExecConfig{}); !errors.Is(err, ErrFrameTxNotApproved) {
		t.Fatalf("no-approve prefix err = %v, want ErrFrameTxNotApproved", err)
	}

	// 2. SkipNonceIncrement behavior: false at current nonce (1 SetNonce call), true at future nonce (0 SetNonce calls).
	sdb2 := newR3StateDB(t)
	sdb2.CreateAccount(sender)
	sdb2.SetCode(sender, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
	sdb2.SetNonce(sender, 3, tracing.NonceChangeUnspecified)
	sdb2.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

	spy := &spyNonceCallsStateDB{StateDB: sdb2}
	evmCur, rulesCur := newR3EVM(cfg, spy, big.NewInt(1))
	curTx := &types.FrameTx{
		ChainID: uint256.MustFromBig(cfg.ChainID),
		Nonce:   3,
		Sender:  sender,
		Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
		Frames: []types.Frame{
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
		},
	}
	if _, err := ExecuteFramePrefix(evmCur, curTx, ActivePrecompiles(rulesCur), FrameExecConfig{}); err != nil {
		t.Fatalf("current-nonce prefix failed: %v", err)
	}
	if spy.setNonceCalls != 1 {
		t.Fatalf("current-nonce prefix SetNonce calls = %d, want 1", spy.setNonceCalls)
	}
	if got := sdb2.GetNonce(sender); got != 3 {
		t.Fatalf("prefix leaked nonce %d, want 3", got)
	}

	spy.setNonceCalls = 0
	futTx := *curTx
	futTx.Nonce = 5
	exp5 := uint64(5)
	if _, err := ExecuteFramePrefix(evmCur, &futTx, ActivePrecompiles(rulesCur), FrameExecConfig{ExpectedNonce: &exp5}); err != nil {
		t.Fatalf("future-nonce prefix failed: %v", err)
	}
	if spy.setNonceCalls != 0 {
		t.Fatalf("future-nonce prefix SetNonce calls = %d, want 0", spy.setNonceCalls)
	}
}

// TestReadSetDistinctAccounts verifies Item 4d: balance, code, codeSize,
// codeHash, storage, and every readTrackingStateDB hook are tested on distinct
// accounts so removing any single hook causes a test failure.
func TestReadSetDistinctAccounts(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()
	sender := common.HexToAddress("0x0000000000000000000000000000000000040901")
	acctBalance := common.HexToAddress("0x0000000000000000000000000000000000040911")
	acctCodeCopy := common.HexToAddress("0x0000000000000000000000000000000000040912")
	acctCodeSize := common.HexToAddress("0x0000000000000000000000000000000000040913")
	acctCodeHash := common.HexToAddress("0x0000000000000000000000000000000000040914")

	// Prefix executes BALANCE(acctBalance), EXTCODECOPY(acctCodeCopy),
	// EXTCODESIZE(acctCodeSize), EXTCODEHASH(acctCodeHash) on four separate accounts.
	var ops []byte
	// BALANCE(acctBalance); POP
	ops = append(ops, byte(PUSH20))
	ops = append(ops, acctBalance.Bytes()...)
	ops = append(ops, byte(BALANCE), byte(POP))
	// EXTCODECOPY(acctCodeCopy, mem=0, off=0, len=1)
	ops = append(ops, byte(PUSH1), 0x01, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH20))
	ops = append(ops, acctCodeCopy.Bytes()...)
	ops = append(ops, byte(EXTCODECOPY))
	// EXTCODESIZE(acctCodeSize); POP
	ops = append(ops, byte(PUSH20))
	ops = append(ops, acctCodeSize.Bytes()...)
	ops = append(ops, byte(EXTCODESIZE), byte(POP))
	// EXTCODEHASH(acctCodeHash); POP
	ops = append(ops, byte(PUSH20))
	ops = append(ops, acctCodeHash.Bytes()...)
	ops = append(ops, byte(EXTCODEHASH), byte(POP))

	sdb := newR3StateDB(t)
	sdb.CreateAccount(sender)
	sdb.SetCode(sender, makeApproveCode(ops, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
	sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
	for _, a := range []common.Address{acctBalance, acctCodeCopy, acctCodeSize, acctCodeHash} {
		sdb.CreateAccount(a)
		sdb.AddBalance(a, uint256.NewInt(42), tracing.BalanceChangeUnspecified)
		sdb.SetCode(a, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
	}

	ftx := &types.FrameTx{
		ChainID: uint256.MustFromBig(cfg.ChainID),
		Sender:  sender,
		Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
		Frames: []types.Frame{
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 100_000}, Value: new(uint256.Int)},
		},
	}
	evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
	res, err := ExecuteFramePrefix(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
	if err != nil {
		t.Fatalf("ExecuteFramePrefix failed: %v", err)
	}
	for _, want := range []common.Address{acctBalance, acctCodeCopy, acctCodeSize, acctCodeHash} {
		if !slices.Contains(res.ReadAccounts, want) {
			t.Fatalf("ReadAccounts %v missing distinct watched account %s", res.ReadAccounts, want.Hex())
		}
	}

	// Direct per-hook isolation check: each of the 10 readTrackingStateDB hooks
	// touches its own unique address so removing any single hook fails immediately.
	baseDB := newR3StateDB(t)
	tracker := newReadTrackingStateDB(baseDB)
	pTracker := &readTrackingPendingStateDB{readTrackingStateDB: tracker, pds: baseDB}

	aBal := common.HexToAddress("0x0000000000000000000000000000000000001101")
	aNonce := common.HexToAddress("0x0000000000000000000000000000000000001102")
	aCodeHash := common.HexToAddress("0x0000000000000000000000000000000000001103")
	aCode := common.HexToAddress("0x0000000000000000000000000000000000001104")
	aCodeSize := common.HexToAddress("0x0000000000000000000000000000000000001105")
	aExist := common.HexToAddress("0x0000000000000000000000000000000000001106")
	aEmpty := common.HexToAddress("0x0000000000000000000000000000000000001107")
	aState := common.HexToAddress("0x0000000000000000000000000000000000001108")
	aCommitted := common.HexToAddress("0x0000000000000000000000000000000000001109")
	aPending := common.HexToAddress("0x000000000000000000000000000000000000110a")

	_ = pTracker.GetBalance(aBal)
	_ = pTracker.GetNonce(aNonce)
	_ = pTracker.GetCodeHash(aCodeHash)
	_ = pTracker.GetCode(aCode)
	_ = pTracker.GetCodeSize(aCodeSize)
	_ = pTracker.Exist(aExist)
	_ = pTracker.Empty(aEmpty)
	_ = pTracker.GetState(aState, common.HexToHash("0x01"))
	_, _ = pTracker.GetStateAndCommittedState(aCommitted, common.HexToHash("0x02"))
	_ = pTracker.GetPendingDelegation(aPending)

	accts, slots := tracker.sortedReadSet()
	for _, want := range []common.Address{aBal, aNonce, aCodeHash, aCode, aCodeSize, aExist, aEmpty, aState, aCommitted, aPending} {
		if !slices.Contains(accts, want) {
			t.Fatalf("hook read set %v missing %s", accts, want.Hex())
		}
	}
	if !slices.Equal(slots[aState], []common.Hash{common.HexToHash("0x01")}) ||
		!slices.Equal(slots[aCommitted], []common.Hash{common.HexToHash("0x02")}) {
		t.Fatalf("unexpected tracked slots: %v", slots)
	}
}

// TestFrameIsolationTransientStorageAndPendingDelegationUndo verifies Item 4e:
//  1. EIP-1153 transient storage (TSTORE/TLOAD) is cleared between frames.
//  2. Pending EIP-7851 delegations are rolled back when either an inner CALL or
//     a frame reverts its journal snapshot.
func TestFrameIsolationTransientStorageAndPendingDelegationUndo(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()

	t.Run("TransientStorageClearedBetweenFrames", func(t *testing.T) {
		sender := common.HexToAddress("0x0000000000000000000000000000000000040a01")
		tContract := common.HexToAddress("0x0000000000000000000000000000000000040a02")

		// If calldata len > 0 (Frame 1): TSTORE(key=7, val=0x99); SSTORE(slot=1, TLOAD(7)); STOP
		// Else (Frame 2): SSTORE(slot=2, TLOAD(7)); STOP
		code := []byte{
			byte(CALLDATASIZE), byte(PUSH1), 0x0b, byte(JUMPI),
			byte(PUSH1), 0x07, byte(TLOAD), byte(PUSH1), 0x02, byte(SSTORE), byte(STOP),
			byte(JUMPDEST),
			byte(PUSH1), 0x99, byte(PUSH1), 0x07, byte(TSTORE),
			byte(PUSH1), 0x07, byte(TLOAD), byte(PUSH1), 0x01, byte(SSTORE), byte(STOP),
		}

		sdb := newR3StateDB(t)
		sdb.CreateAccount(sender)
		sdb.SetCode(sender, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		sdb.CreateAccount(tContract)
		sdb.SetCode(tContract, code, tracing.CodeChangeUnspecified)

		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  sender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				{Mode: types.ModeSender, Target: &tContract, GasLimits: types.Limits{Execution: 100_000}, Value: new(uint256.Int), Data: []byte{0x01}},
				{Mode: types.ModeSender, Target: &tContract, GasLimits: types.Limits{Execution: 100_000}, Value: new(uint256.Int)},
			},
		}
		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		res, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil || res.Status != 1 {
			t.Fatalf("ExecuteFrameTx failed: res=%+v err=%v", res, err)
		}
		if got := sdb.GetState(tContract, common.BigToHash(big.NewInt(1))); got != common.BigToHash(big.NewInt(0x99)) {
			t.Fatalf("Frame 1 TSTORE/TLOAD slot 1 = %s, want 0x99", got.Hex())
		}
		if got := sdb.GetState(tContract, common.BigToHash(big.NewInt(2))); got != (common.Hash{}) {
			t.Fatalf("Frame 2 TLOAD leaked across frames: slot 2 = %s, want 0x0", got.Hex())
		}
	})

	t.Run("PendingDelegationUndoneByInnerCallAndFrameRevert", func(t *testing.T) {
		sender := common.HexToAddress("0x0000000000000000000000000000000000040a11")
		wrapper := common.HexToAddress("0x0000000000000000000000000000000000040a12")
		acct := common.HexToAddress("0x0000000000000000000000000000000000040a13")
		impl1 := common.HexToAddress("0x0000000000000000000000000000000000040a14")
		impl2 := common.HexToAddress("0x0000000000000000000000000000000000040a15")

		// impl1 (delegated from acct): SETSELFDELEGATE(impl2) (returns cleanly via errStopToken)
		impl1Code := append([]byte{byte(PUSH20)}, impl2.Bytes()...)
		impl1Code = append(impl1Code, byte(SETSELFDELEGATE))

		// wrapper: CALL(acct) (schedules pending delegation on acct -> impl2), then REVERT(0, 0)!
		wrapperCode := []byte{
			byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00,
			byte(PUSH20),
		}
		wrapperCode = append(wrapperCode, acct.Bytes()...)
		wrapperCode = append(wrapperCode, byte(PUSH2), 0xc3, 0x50, byte(CALL), byte(POP), byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(REVERT))

		// outer: CALL(wrapper), ignore wrapper's revert (POP), STOP -> outer frame succeeds and triggers ApplyPendingDelegations()!
		outer := common.HexToAddress("0x0000000000000000000000000000000000040a16")
		outerCode := []byte{
			byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00,
			byte(PUSH20),
		}
		outerCode = append(outerCode, wrapper.Bytes()...)
		outerCode = append(outerCode, byte(PUSH3), 0x01, 0x86, 0xa0, byte(CALL), byte(POP), byte(STOP))

		sdb := newR3StateDB(t)
		sdb.CreateAccount(sender)
		sdb.SetCode(sender, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		sdb.CreateAccount(impl1)
		sdb.SetCode(impl1, impl1Code, tracing.CodeChangeUnspecified)
		sdb.CreateAccount(impl2)
		sdb.SetCode(impl2, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
		sdb.CreateAccount(acct)
		sdb.SetCode(acct, types.AddressToDelegation(impl1), tracing.CodeChangeUnspecified)
		sdb.CreateAccount(wrapper)
		sdb.SetCode(wrapper, wrapperCode, tracing.CodeChangeUnspecified)
		sdb.CreateAccount(outer)
		sdb.SetCode(outer, outerCode, tracing.CodeChangeUnspecified)

		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  sender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 1: outer succeeds, but inner wrapper reverted after acct ran SETSELFDELEGATE.
				{Mode: types.ModeSender, Target: &outer, GasLimits: types.Limits{Execution: 250_000}, Value: new(uint256.Int)},
				// Frame 2: direct call to wrapper fails at frame level too.
				{Mode: types.ModeSender, Target: &wrapper, GasLimits: types.Limits{Execution: 200_000}, Value: new(uint256.Int)},
			},
		}
		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		res, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("ExecuteFrameTx failed: %v", err)
		}
		if res.FrameReceipts[1].Status != FrameStatusSuccess || res.FrameReceipts[2].Status != FrameStatusFailed {
			t.Fatalf("unexpected frame statuses: %+v", res.FrameReceipts)
		}
		if got := sdb.GetPendingDelegation(acct); got != (common.Address{}) {
			t.Fatalf("pending delegation leaked: %s", got.Hex())
		}
		if !bytes.Equal(sdb.GetCode(acct), types.AddressToDelegation(impl1)) {
			t.Fatalf("reverted pending delegation was applied: got %x, want 0xef0100||impl1", sdb.GetCode(acct))
		}
	})
}

// TestFrameTxStaticRulesAndStatus verifies Item 4f: PROOF frames must lead,
// execution approval flag only on sender, no atomic batch flag on last frame,
// and FrameTxStatus derivation.
func TestFrameTxStaticRulesAndStatus(t *testing.T) {
	sender := common.HexToAddress("0x0000000000000000000000000000000000040b01")
	other := common.HexToAddress("0x0000000000000000000000000000000000040b02")
	secp := params.Secp256k1VerifierAddress
	claim := make([]byte, 64)
	claim[0] = 1

	mkTx := func(frames []types.Frame) *types.FrameTx {
		return &types.FrameTx{
			ChainID: uint256.NewInt(4689),
			Sender:  sender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames:  frames,
		}
	}

	// 1. PROOF frame after non-PROOF frame must fail ValidateStatic.
	txProofNotFirst := mkTx([]types.Frame{
		{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
		{Mode: types.ModeProof, Target: &secp, GasLimits: types.Limits{Execution: 10_000}, Value: new(uint256.Int), Data: claim},
	})
	if err := txProofNotFirst.ValidateStatic(); !errors.Is(err, types.ErrFrameTxInvalidFormat) {
		t.Fatalf("PROOF after VERIFY err = %v, want ErrFrameTxInvalidFormat", err)
	}

	// 2. ApproveExecution flag on target != sender must fail; nil or &sender must pass.
	txExecOnOther := mkTx([]types.Frame{
		{Mode: types.ModeVerify, Target: &other, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
	})
	if err := txExecOnOther.ValidateStatic(); !errors.Is(err, types.ErrFrameTxInvalidFormat) {
		t.Fatalf("ApproveExecution on non-sender err = %v, want ErrFrameTxInvalidFormat", err)
	}
	txExecOnExplicitSender := mkTx([]types.Frame{
		{Mode: types.ModeVerify, Target: &sender, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
	})
	if err := txExecOnExplicitSender.ValidateStatic(); err != nil {
		t.Fatalf("ApproveExecution on explicit sender failed: %v", err)
	}

	// 3. AtomicBatchFlag on the last frame must fail.
	txBatchOnLast := mkTx([]types.Frame{
		{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
		{Mode: types.ModeSender, Target: &other, Flags: types.AtomicBatchFlag, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
	})
	if err := txBatchOnLast.ValidateStatic(); !errors.Is(err, types.ErrFrameTxInvalidFormat) {
		t.Fatalf("AtomicBatchFlag on last frame err = %v, want ErrFrameTxInvalidFormat", err)
	}

	// 4. types.FrameTxStatus table.
	statusCases := []struct {
		name     string
		receipts []types.FrameReceipt
		want     uint64
	}{
		{"nil", nil, 0},
		{"empty", []types.FrameReceipt{}, 0},
		{"single_success", []types.FrameReceipt{{Status: FrameStatusSuccess}}, 1},
		{"all_success", []types.FrameReceipt{{Status: FrameStatusSuccess}, {Status: FrameStatusSuccess}}, 1},
		{"single_failed", []types.FrameReceipt{{Status: FrameStatusFailed}}, 0},
		{"later_failed", []types.FrameReceipt{{Status: FrameStatusSuccess}, {Status: FrameStatusFailed}}, 0},
		{"batch_failed_and_skipped", []types.FrameReceipt{{Status: FrameStatusSuccess}, {Status: FrameStatusFailed}, {Status: FrameStatusSkipped}}, 0},
		{"success_and_skipped_only", []types.FrameReceipt{{Status: FrameStatusSuccess}, {Status: FrameStatusSkipped}}, 1},
	}
	for _, tc := range statusCases {
		if got := types.FrameTxStatus(tc.receipts); got != tc.want {
			t.Fatalf("FrameTxStatus(%s) = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// bareStateDBOnly implements vm.StateDB without implementing PendingDelegationStateDB.
type bareStateDBOnly struct {
	StateDB
}

// TestTracedFrameTxLogsAndMissingPendingDelegationStateDB verifies P3-1 & P3-2:
//  1. Traced ExecuteFrameTx (with state.NewHookedState) populates FrameReceipts[i].Logs
//     identically to untraced ExecuteFrameTx.
//  2. ExecuteFrameTx and ExecuteFramePrefix reject a StateDB that does not
//     implement PendingDelegationStateDB with an error wrapping ErrFrameTxInvalid.
func TestTracedFrameTxLogsAndMissingPendingDelegationStateDB(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()
	sender := common.HexToAddress("0x0000000000000000000000000000000000040c01")
	logger := common.HexToAddress("0x0000000000000000000000000000000000040c02")

	// logger emits LOG1 with topic 0x77.
	logCode := []byte{byte(PUSH1), 0x77, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(LOG1), byte(STOP)}
	txHash := common.HexToHash("0xabcdef01")

	setupDB := func(t *testing.T) *state.StateDB {
		sdb := newR3StateDB(t)
		sdb.SetTxContext(txHash, 0, 0)
		sdb.CreateAccount(sender)
		sdb.SetCode(sender, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		sdb.CreateAccount(logger)
		sdb.SetCode(logger, logCode, tracing.CodeChangeUnspecified)
		return sdb
	}

	ftx := &types.FrameTx{
		ChainID: uint256.MustFromBig(cfg.ChainID),
		Sender:  sender,
		Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
		Frames: []types.Frame{
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			{Mode: types.ModeSender, Target: &logger, GasLimits: types.Limits{Execution: 100_000}, Value: new(uint256.Int)},
		},
	}

	untracedDB := setupDB(t)
	evmUntraced, rules := newR3EVM(cfg, untracedDB, big.NewInt(1))
	resUntraced, err := ExecuteFrameTx(evmUntraced, ftx, ActivePrecompiles(rules), FrameExecConfig{TxHash: txHash})
	if err != nil {
		t.Fatalf("untraced ExecuteFrameTx failed: %v", err)
	}

	tracedInner := setupDB(t)
	var hookedLogs int
	hooks := &tracing.Hooks{
		OnLog: func(*types.Log) { hookedLogs++ },
	}
	hookedDB := state.NewHookedState(tracedInner, hooks)
	evmTraced, _ := newR3EVM(cfg, hookedDB, big.NewInt(1))
	evmTraced.Config.Tracer = hooks
	resTraced, err := ExecuteFrameTx(evmTraced, ftx, ActivePrecompiles(rules), FrameExecConfig{TxHash: txHash})
	if err != nil {
		t.Fatalf("traced ExecuteFrameTx failed: %v", err)
	}
	if hookedLogs != 1 {
		t.Fatalf("OnLog hook count = %d, want 1", hookedLogs)
	}
	if len(resUntraced.FrameReceipts[1].Logs) != 1 || len(resTraced.FrameReceipts[1].Logs) != 1 {
		t.Fatalf("FrameReceipts[1].Logs count mismatch: untraced=%d traced=%d",
			len(resUntraced.FrameReceipts[1].Logs), len(resTraced.FrameReceipts[1].Logs))
	}
	if resTraced.FrameReceipts[1].Logs[0].Topics[0] != common.BigToHash(big.NewInt(0x77)) {
		t.Fatalf("unexpected traced log topic: %s", resTraced.FrameReceipts[1].Logs[0].Topics[0].Hex())
	}

	// Missing PendingDelegationStateDB must be rejected with ErrFrameTxInvalid.
	bareDB := &bareStateDBOnly{StateDB: setupDB(t)}
	evmBare, _ := newR3EVM(cfg, bareDB, big.NewInt(1))
	if _, err := ExecuteFramePrefix(evmBare, ftx, ActivePrecompiles(rules), FrameExecConfig{}); !errors.Is(err, ErrFrameTxInvalid) || !errors.Is(err, ErrFrameTxInvalidExecution) {
		t.Fatalf("ExecuteFramePrefix on bare StateDB err = %v, want ErrFrameTxInvalid & ErrFrameTxInvalidExecution", err)
	}
	if _, err := ExecuteFrameTx(evmBare, ftx, ActivePrecompiles(rules), FrameExecConfig{}); !errors.Is(err, ErrFrameTxInvalid) || !errors.Is(err, ErrFrameTxInvalidExecution) {
		t.Fatalf("ExecuteFrameTx on bare StateDB err = %v, want ErrFrameTxInvalid & ErrFrameTxInvalidExecution", err)
	}
}
