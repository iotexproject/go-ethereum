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
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// makeDeployInitcode returns minimal initcode that deploys runtime (<= 255 bytes).
func makeDeployInitcode(t *testing.T, runtime []byte) []byte {
	t.Helper()
	if len(runtime) > 255 {
		t.Fatalf("runtime bytecode too large for PUSH1 helper: %d", len(runtime))
	}
	initcode := []byte{
		byte(PUSH1), byte(len(runtime)), // size
		byte(DUP1),        // size, size
		byte(PUSH1), 0x0b, // offset = 11
		byte(PUSH1), 0x00, // destOffset = 0
		byte(CODECOPY),    // mem[0:size] = runtime
		byte(PUSH1), 0x00, // offset = 0
		byte(RETURN), // return mem[0:size]
	}
	return append(initcode, runtime...)
}

// makeCreate2FactoryCode returns factory bytecode that deploys calldata via
// CREATE2 with the given endowment and salt, reverting on deployment failure.
func makeCreate2FactoryCode(endowment uint64, salt common.Hash) []byte {
	var valBuf [8]byte
	binary.BigEndian.PutUint64(valBuf[:], endowment)

	code := []byte{
		byte(CALLDATASIZE),
		byte(PUSH1), 0x00,
		byte(PUSH1), 0x00,
		byte(CALLDATACOPY),
		byte(PUSH32),
	}
	code = append(code, salt.Bytes()...)
	code = append(code,
		byte(CALLDATASIZE),
		byte(PUSH1), 0x00,
		byte(PUSH8),
	)
	code = append(code, valBuf[:]...)
	code = append(code,
		byte(CREATE2),
		byte(DUP1),
		byte(PUSH1), 0x00,
		byte(MSTORE),
		byte(ISZERO),
		byte(PUSH1), 0x00, // placeholder for revert JUMPDEST
	)
	jumpDestIdx := len(code) - 1
	code = append(code,
		byte(JUMPI),
		byte(PUSH1), 0x20,
		byte(PUSH1), 0x00,
		byte(RETURN),
	)
	code[jumpDestIdx] = byte(len(code))
	code = append(code,
		byte(JUMPDEST),
		byte(PUSH1), 0x00,
		byte(PUSH1), 0x00,
		byte(REVERT),
	)
	return code
}

// makeApproveOrRunCode returns runtime bytecode that executes
// APPROVE(ApproveExecution, 0, 0) when calldata is empty, and runs actionOps
// otherwise.
func makeApproveOrRunCode(actionOps []byte) []byte {
	code := []byte{
		byte(CALLDATASIZE),
		byte(PUSH1), 0x0c,
		byte(JUMPI),
		byte(PUSH1), byte(types.ApproveExecution),
		byte(PUSH1), 0x00,
		byte(PUSH1), 0x00,
		byte(APPROVE),
		byte(STOP),
		byte(JUMPDEST), // pc = 12 (0x0c)
	}
	return append(code, actionOps...)
}

// makeStoreAndSelfdestructOps returns bytecode that stores val at slot and
// invokes SELFDESTRUCT targeting beneficiary (or ADDRESS when toSelf is true).
func makeStoreAndSelfdestructOps(slot, val byte, beneficiary common.Address, toSelf bool) []byte {
	ops := []byte{
		byte(PUSH1), val,
		byte(PUSH1), slot,
		byte(SSTORE),
	}
	if toSelf {
		ops = append(ops, byte(ADDRESS))
	} else {
		ops = append(ops, byte(PUSH20))
		ops = append(ops, beneficiary.Bytes()...)
	}
	ops = append(ops, byte(SELFDESTRUCT))
	return ops
}

// TestFrameTxSelfDestructPreservesSender verifies the EIP-8141 rule that inside
// a frame transaction, SELFDESTRUCT transfers balance to the beneficiary but
// does not delete or reset tx.sender even when tx.sender was created in the
// same transaction.
func TestFrameTxSelfDestructPreservesSender(t *testing.T) {
	const endowment = uint64(1_000)
	factory := common.HexToAddress("0x0000000000000000000000000000000000081401")
	paymaster := common.HexToAddress("0x0000000000000000000000000000000000081402")
	beneficiary := common.HexToAddress("0x0000000000000000000000000000000000081403")
	helper := common.HexToAddress("0x0000000000000000000000000000000000081404")
	salt := common.HexToHash("0x01")
	slot1 := common.BigToHash(big.NewInt(1))
	wantStorage := common.BigToHash(big.NewInt(0x42))

	runSenderScenario := func(t *testing.T, cfg *params.ChainConfig, execMode uint64, toSelf bool, viaDelegateCall bool, forceTableLoop bool) {
		t.Helper()

		var actionOps []byte
		if viaDelegateCall {
			// SSTORE(1, 0x42); DELEGATECALL(gas=50000, helper, 0, 0, 0, 0); STOP
			actionOps = []byte{
				byte(PUSH1), 0x42,
				byte(PUSH1), 0x01,
				byte(SSTORE),
				byte(PUSH1), 0x00, // retSize
				byte(PUSH1), 0x00, // retOffset
				byte(PUSH1), 0x00, // argSize
				byte(PUSH1), 0x00, // argOffset
			}
			actionOps = append(actionOps, byte(PUSH20))
			actionOps = append(actionOps, helper.Bytes()...)
			actionOps = append(actionOps,
				byte(PUSH2), 0xc3, 0x50, // gas = 50000
				byte(DELEGATECALL),
				byte(POP),
				byte(STOP),
			)
		} else {
			actionOps = makeStoreAndSelfdestructOps(0x01, 0x42, beneficiary, toSelf)
		}

		senderRuntime := makeApproveOrRunCode(actionOps)
		senderInitcode := makeDeployInitcode(t, senderRuntime)
		sender := crypto.CreateAddress2(factory, salt, crypto.Keccak256(senderInitcode))

		sdb := newR3StateDB(t)
		sdb.CreateAccount(factory)
		sdb.SetCode(factory, makeCreate2FactoryCode(endowment, salt), tracing.CodeChangeUnspecified)
		sdb.AddBalance(factory, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		sdb.CreateAccount(paymaster)
		sdb.SetCode(paymaster, makeApproveCode(nil, byte(types.ApprovePayment)), tracing.CodeChangeUnspecified)
		sdb.AddBalance(paymaster, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		if viaDelegateCall {
			helperCode := append([]byte{byte(PUSH20)}, beneficiary.Bytes()...)
			helperCode = append(helperCode, byte(SELFDESTRUCT))
			sdb.CreateAccount(helper)
			sdb.SetCode(helper, helperCode, tracing.CodeChangeUnspecified)
		}

		txHash := common.HexToHash("0x81410001")
		sdb.SetTxContext(txHash, 0, 1)

		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		evm.forceTableLoop = forceTableLoop
		precompiles := ActivePrecompiles(rules)

		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  sender,
			Nonce:   0,
			Fees: types.Fees{
				MaxFee:               uint256.NewInt(1e9),
				MaxPriorityFeePerGas: uint256.NewInt(0),
			},
			Frames: []types.Frame{
				// Frame 0: deploy tx.sender in this transaction via CREATE2 with endowment.
				{Mode: types.ModeDefault, Target: &factory, GasLimits: types.Limits{Execution: 200_000}, Value: new(uint256.Int), Data: senderInitcode},
				// Frame 1: tx.sender approves execution.
				{Mode: types.ModeVerify, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 2: paymaster approves payment (increments tx.sender nonce 1 -> 2).
				{Mode: types.ModeVerify, Target: &paymaster, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 3: tx.sender writes storage and executes SELFDESTRUCT.
				{Mode: execMode, Target: &sender, GasLimits: types.Limits{Execution: 200_000}, Value: new(uint256.Int), Data: []byte{0x01}},
			},
		}

		res, err := ExecuteFrameTx(evm, ftx, precompiles, FrameExecConfig{TxHash: txHash})
		if err != nil {
			t.Fatalf("ExecuteFrameTx failed: %v", err)
		}
		if res.Status != FrameStatusSuccess {
			t.Fatalf("FrameTx status = %d, want %d (receipts: %+v)", res.Status, FrameStatusSuccess, res.FrameReceipts)
		}
		for i, r := range res.FrameReceipts {
			if r.Status != FrameStatusSuccess {
				t.Fatalf("frame %d failed: %+v", i, r)
			}
		}

		// Pre-finalise checks: sender must not be marked self-destructed and
		// balance must have moved to beneficiary (or stayed if self).
		if sdb.HasSelfDestructed(sender) {
			t.Fatalf("HasSelfDestructed(sender) = true, want false")
		}
		if !sdb.IsNewContract(sender) {
			t.Fatalf("precondition failed: expected sender to be newly created in this tx")
		}
		if toSelf {
			if got := sdb.GetBalance(sender).Uint64(); got != endowment {
				t.Fatalf("pre-finalise sender balance = %d, want %d", got, endowment)
			}
		} else {
			if got := sdb.GetBalance(sender).Uint64(); got != 0 {
				t.Fatalf("pre-finalise sender balance = %d, want 0", got)
			}
			if got := sdb.GetBalance(beneficiary).Uint64(); got != endowment {
				t.Fatalf("pre-finalise beneficiary balance = %d, want %d", got, endowment)
			}
		}

		if cfg.IsAmsterdam(evm.Context.BlockNumber, evm.Context.Time) && !toSelf {
			logs := res.FrameReceipts[3].Logs
			if len(logs) != 1 {
				t.Fatalf("Amsterdam SELFDESTRUCT transfer logs = %d, want 1", len(logs))
			}
			wantLog := types.EthTransferLog(sender, beneficiary, uint256.NewInt(endowment))
			if logs[0].Address != wantLog.Address || !bytes.Equal(logs[0].Data, wantLog.Data) {
				t.Fatalf("Amsterdam transfer log mismatch: got %+v, want %+v", logs[0], wantLog)
			}
		}

		// Finalise transaction and verify sender survives with incremented nonce, code, and storage.
		sdb.Finalise(rules)

		if !sdb.Exist(sender) {
			t.Fatalf("sender was deleted on Finalise; expected sender to be preserved")
		}
		if got := sdb.GetNonce(sender); got != 2 {
			t.Fatalf("post-finalise sender nonce = %d, want 2 (CREATE2 + payment APPROVE)", got)
		}
		if got := sdb.GetCode(sender); !bytes.Equal(got, senderRuntime) {
			t.Fatalf("post-finalise sender code = %x, want %x", got, senderRuntime)
		}
		if got := sdb.GetState(sender, slot1); got != wantStorage {
			t.Fatalf("post-finalise sender storage[1] = %s, want %s", got.Hex(), wantStorage.Hex())
		}
		if toSelf {
			if got := sdb.GetBalance(sender).Uint64(); got != endowment {
				t.Fatalf("post-finalise sender balance = %d, want %d", got, endowment)
			}
		} else {
			if got := sdb.GetBalance(sender).Uint64(); got != 0 {
				t.Fatalf("post-finalise sender balance = %d, want 0", got)
			}
			if got := sdb.GetBalance(beneficiary).Uint64(); got != endowment {
				t.Fatalf("post-finalise beneficiary balance = %d, want %d", got, endowment)
			}
		}
	}

	bogotaPrague := newR3BogotaOnlyConfig()
	bogotaAmsterdam := newR3BogotaOnlyConfig()
	zero := uint64(0)
	bogotaAmsterdam.OsakaTime = &zero
	bogotaAmsterdam.AmsterdamTime = &zero

	t.Run("SenderMode_BeneficiaryOther_Untraced", func(t *testing.T) {
		runSenderScenario(t, bogotaPrague, types.ModeSender, false, false, false)
	})
	t.Run("SenderMode_BeneficiaryOther_TableLoop", func(t *testing.T) {
		runSenderScenario(t, bogotaPrague, types.ModeSender, false, false, true)
	})
	t.Run("DefaultMode_BeneficiaryOther", func(t *testing.T) {
		// In ModeDefault, evm.TxContext.Origin is FrameTxEntryPoint != tx.sender;
		// tx.sender must still be preserved per EIP-8141.
		runSenderScenario(t, bogotaPrague, types.ModeDefault, false, false, false)
	})
	t.Run("SenderMode_BeneficiarySelf_NoBurn", func(t *testing.T) {
		runSenderScenario(t, bogotaPrague, types.ModeSender, true, false, false)
	})
	t.Run("SenderMode_ViaDelegateCall", func(t *testing.T) {
		runSenderScenario(t, bogotaPrague, types.ModeSender, false, true, false)
	})
	t.Run("BogotaAmsterdam_EIP8246_PreservesSender", func(t *testing.T) {
		runSenderScenario(t, bogotaAmsterdam, types.ModeSender, false, false, false)
	})
	t.Run("SelfPayer_SenderCreatedAndSelfDestructs", func(t *testing.T) {
		actionOps := makeStoreAndSelfdestructOps(0x01, 0x42, beneficiary, false)
		senderRuntime := []byte{
			byte(CALLDATASIZE),
			byte(PUSH1), 0x0c,
			byte(JUMPI),
			byte(PUSH1), byte(types.ApproveExecution | types.ApprovePayment),
			byte(PUSH1), 0x00,
			byte(PUSH1), 0x00,
			byte(APPROVE),
			byte(STOP),
			byte(JUMPDEST), // pc = 12 (0x0c)
		}
		senderRuntime = append(senderRuntime, actionOps...)
		senderInitcode := makeDeployInitcode(t, senderRuntime)
		sender := crypto.CreateAddress2(factory, salt, crypto.Keccak256(senderInitcode))

		sdb := newR3StateDB(t)
		sdb.CreateAccount(factory)
		sdb.SetCode(factory, makeCreate2FactoryCode(0, salt), tracing.CodeChangeUnspecified)
		sdb.AddBalance(factory, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		// Pre-fund sender (nonce=0, no code) so it can act as its own payer.
		const initialBalance = uint64(1e15)
		sdb.AddBalance(sender, uint256.NewInt(initialBalance), tracing.BalanceChangeUnspecified)

		evm, rules := newR3EVM(bogotaPrague, sdb, big.NewInt(1))
		precompiles := ActivePrecompiles(rules)

		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(bogotaPrague.ChainID),
			Sender:  sender,
			Nonce:   0,
			Fees: types.Fees{
				MaxFee:               uint256.NewInt(1e9),
				MaxPriorityFeePerGas: uint256.NewInt(0),
			},
			Frames: []types.Frame{
				{Mode: types.ModeDefault, Target: &factory, GasLimits: types.Limits{Execution: 200_000}, Value: new(uint256.Int), Data: senderInitcode},
				{Mode: types.ModeVerify, Flags: types.ApproveExecution | types.ApprovePayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				{Mode: types.ModeSender, Target: &sender, GasLimits: types.Limits{Execution: 200_000}, Value: new(uint256.Int), Data: []byte{0x01}},
			},
		}

		res, err := ExecuteFrameTx(evm, ftx, precompiles, FrameExecConfig{})
		if err != nil {
			t.Fatalf("ExecuteFrameTx failed: %v", err)
		}
		if res.Status != FrameStatusSuccess || res.Payer != sender {
			t.Fatalf("status=%d payer=%s, want status=1 payer=%s", res.Status, res.Payer.Hex(), sender.Hex())
		}
		if sdb.HasSelfDestructed(sender) {
			t.Fatalf("HasSelfDestructed(sender) = true, want false")
		}

		sdb.Finalise(rules)

		if !sdb.Exist(sender) {
			t.Fatalf("self-payer sender was deleted on Finalise")
		}
		if got := sdb.GetNonce(sender); got != 2 {
			t.Fatalf("self-payer sender nonce = %d, want 2", got)
		}
		if got := sdb.GetCode(sender); !bytes.Equal(got, senderRuntime) {
			t.Fatalf("self-payer sender code mismatch")
		}
		if got := sdb.GetState(sender, slot1); got != wantStorage {
			t.Fatalf("self-payer sender storage[1] = %s, want %s", got.Hex(), wantStorage.Hex())
		}
		// Total balance across beneficiary + sender + burned fee equals initialBalance.
		total := new(big.Int).Add(sdb.GetBalance(beneficiary).ToBig(), sdb.GetBalance(sender).ToBig())
		total.Add(total, res.BurnedFee)
		total.Add(total, res.PriorityFee)
		if total.Uint64() != initialBalance {
			t.Fatalf("balance accounting mismatch: total=%s want=%d", total, initialBalance)
		}
		if sdb.GetBalance(beneficiary).Sign() <= 0 {
			t.Fatalf("expected beneficiary to receive sender's non-escrowed balance, got 0")
		}
	})
	t.Run("InitcodeSelfDestructPreservesSender", func(t *testing.T) {
		// Direct CREATE2 of tx.sender whose initcode invokes SELFDESTRUCT.
		initcode := makeStoreAndSelfdestructOps(0x01, 0x77, beneficiary, false)
		sender := crypto.CreateAddress2(factory, salt, crypto.Keccak256(initcode))

		sdb := newR3StateDB(t)
		sdb.CreateAccount(factory)
		sdb.AddBalance(factory, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		evm, rules := newR3EVM(bogotaPrague, sdb, big.NewInt(1))
		sdb.Prepare(rules, sender, evm.Context.Coinbase, nil, ActivePrecompiles(rules), nil)
		evm.TxContext.Origin = params.FrameTxEntryPoint
		evm.TxContext.FrameContext = &FrameContext{Sender: sender}

		_, created, _, err := evm.Create2(factory, initcode, GasBudget{ExecutionGas: 200_000}, uint256.NewInt(endowment), uint256.MustFromBig(salt.Big()))
		if err != nil {
			t.Fatalf("Create2 failed: %v", err)
		}
		if created != sender {
			t.Fatalf("created = %s, want %s", created.Hex(), sender.Hex())
		}
		if sdb.HasSelfDestructed(sender) {
			t.Fatalf("HasSelfDestructed(sender) = true, want false")
		}
		if got := sdb.GetBalance(beneficiary).Uint64(); got != endowment {
			t.Fatalf("beneficiary balance = %d, want %d", got, endowment)
		}

		sdb.Finalise(rules)
		if !sdb.Exist(sender) {
			t.Fatalf("sender was deleted on Finalise")
		}
		if got := sdb.GetNonce(sender); got != 1 {
			t.Fatalf("sender nonce = %d, want 1", got)
		}
		if got := sdb.GetState(sender, slot1); got != common.BigToHash(big.NewInt(0x77)) {
			t.Fatalf("sender storage[1] = %s, want 0x77", got.Hex())
		}
	})
}

// TestFrameTxSelfDestructDeletesNonSenderNewContract verifies that inside a
// frame transaction, newly-created contracts other than tx.sender still
// self-destruct normally per EIP-6780 and EIP-8246.
func TestFrameTxSelfDestructDeletesNonSenderNewContract(t *testing.T) {
	const endowment = uint64(500)
	sender := common.HexToAddress("0x0000000000000000000000000000000000081501")
	factory := common.HexToAddress("0x0000000000000000000000000000000000081502")
	beneficiary := common.HexToAddress("0x0000000000000000000000000000000000081503")
	saltOther := common.HexToHash("0x11")
	saltSelf := common.HexToHash("0x22")
	slot1 := common.BigToHash(big.NewInt(1))

	runNonSenderCase := func(t *testing.T, cfg *params.ChainConfig, toSelf bool, salt common.Hash) {
		t.Helper()
		otherRuntime := makeStoreAndSelfdestructOps(0x01, 0x99, beneficiary, toSelf)
		otherInitcode := makeDeployInitcode(t, otherRuntime)
		otherAddr := crypto.CreateAddress2(factory, salt, crypto.Keccak256(otherInitcode))

		sdb := newR3StateDB(t)
		sdb.CreateAccount(sender)
		sdb.SetCode(sender, makeApproveCode(nil, byte(types.ApproveExecution|types.ApprovePayment)), tracing.CodeChangeUnspecified)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		sdb.CreateAccount(factory)
		sdb.SetCode(factory, makeCreate2FactoryCode(endowment, salt), tracing.CodeChangeUnspecified)
		sdb.AddBalance(factory, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		precompiles := ActivePrecompiles(rules)

		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  sender,
			Nonce:   0,
			Fees: types.Fees{
				MaxFee:               uint256.NewInt(1e9),
				MaxPriorityFeePerGas: uint256.NewInt(0),
			},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecution | types.ApprovePayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				// Frame 1: deploy separate non-sender contract via CREATE2.
				{Mode: types.ModeSender, Target: &factory, GasLimits: types.Limits{Execution: 200_000}, Value: new(uint256.Int), Data: otherInitcode},
				// Frame 2: invoke the newly created contract so it self-destructs.
				{Mode: types.ModeSender, Target: &otherAddr, GasLimits: types.Limits{Execution: 200_000}, Value: new(uint256.Int)},
			},
		}

		res, err := ExecuteFrameTx(evm, ftx, precompiles, FrameExecConfig{})
		if err != nil {
			t.Fatalf("ExecuteFrameTx failed: %v", err)
		}
		if res.Status != FrameStatusSuccess {
			t.Fatalf("FrameTx status = %d, want %d (receipts: %+v)", res.Status, FrameStatusSuccess, res.FrameReceipts)
		}
		if !sdb.HasSelfDestructed(otherAddr) {
			t.Fatalf("HasSelfDestructed(other) = false, want true")
		}
		if sdb.HasSelfDestructed(sender) {
			t.Fatalf("HasSelfDestructed(sender) = true, want false")
		}

		sdb.Finalise(rules)

		isAmsterdam := cfg.IsAmsterdam(evm.Context.BlockNumber, evm.Context.Time)
		if toSelf && isAmsterdam {
			// EIP-8246: self-destruct to self keeps balance, resets nonce/code/storage.
			if got := sdb.GetBalance(otherAddr).Uint64(); got != endowment {
				t.Fatalf("Amsterdam self-destruct-to-self balance = %d, want %d", got, endowment)
			}
			if got := sdb.GetNonce(otherAddr); got != 0 {
				t.Fatalf("Amsterdam self-destruct-to-self nonce = %d, want 0", got)
			}
			if got := len(sdb.GetCode(otherAddr)); got != 0 {
				t.Fatalf("Amsterdam self-destruct-to-self code len = %d, want 0", got)
			}
			if got := sdb.GetState(otherAddr, slot1); got != (common.Hash{}) {
				t.Fatalf("Amsterdam self-destruct-to-self storage[1] = %s, want zero", got.Hex())
			}
		} else {
			if sdb.Exist(otherAddr) {
				t.Fatalf("non-sender contract %s still exists after Finalise", otherAddr.Hex())
			}
			if got := sdb.GetNonce(otherAddr); got != 0 {
				t.Fatalf("non-sender contract nonce = %d, want 0", got)
			}
			if got := len(sdb.GetCode(otherAddr)); got != 0 {
				t.Fatalf("non-sender contract code len = %d, want 0", got)
			}
			if got := sdb.GetState(otherAddr, slot1); got != (common.Hash{}) {
				t.Fatalf("non-sender contract storage[1] = %s, want zero", got.Hex())
			}
			if !toSelf {
				if got := sdb.GetBalance(beneficiary).Uint64(); got != endowment {
					t.Fatalf("beneficiary balance = %d, want %d", got, endowment)
				}
			}
		}
	}

	bogotaPrague := newR3BogotaOnlyConfig()
	bogotaAmsterdam := newR3BogotaOnlyConfig()
	zero := uint64(0)
	bogotaAmsterdam.OsakaTime = &zero
	bogotaAmsterdam.AmsterdamTime = &zero

	t.Run("BogotaPrague_BeneficiaryOther", func(t *testing.T) {
		runNonSenderCase(t, bogotaPrague, false, saltOther)
	})
	t.Run("BogotaPrague_BeneficiarySelf", func(t *testing.T) {
		runNonSenderCase(t, bogotaPrague, true, saltSelf)
	})
	t.Run("BogotaAmsterdam_BeneficiaryOther", func(t *testing.T) {
		runNonSenderCase(t, bogotaAmsterdam, false, saltOther)
	})
	t.Run("BogotaAmsterdam_BeneficiarySelf", func(t *testing.T) {
		runNonSenderCase(t, bogotaAmsterdam, true, saltSelf)
	})
}
