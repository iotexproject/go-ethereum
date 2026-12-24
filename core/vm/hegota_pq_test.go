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

package vm_test

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

func newTestBogotaStateDB(t *testing.T) *state.StateDB {
	t.Helper()
	db := state.NewDatabaseForTesting()
	sdb, err := state.New(types.EmptyRootHash, db)
	if err != nil {
		t.Fatal(err)
	}
	return sdb
}

func newTestBogotaEVM(sdb *state.StateDB, bogota bool) (*vm.EVM, params.Rules) {
	cfg := *params.AllDevChainProtocolChanges
	zero := uint64(0)
	cfg.PragueTime = &zero
	cfg.OsakaTime = nil
	cfg.AmsterdamTime = nil
	if bogota {
		cfg.BogotaTime = &zero
	} else {
		cfg.BogotaTime = nil
	}
	bctx := vm.BlockContext{
		CanTransfer: func(db vm.StateDB, addr common.Address, amount *uint256.Int) bool {
			return db.GetBalance(addr).Cmp(amount) >= 0
		},
		Transfer: func(db vm.StateDB, sender, recipient common.Address, amount *uint256.Int, _ *params.Rules) {
			db.SubBalance(sender, amount, tracing.BalanceChangeTransfer)
			db.AddBalance(recipient, amount, tracing.BalanceChangeTransfer)
		},
		BlockNumber: big.NewInt(1),
		Time:        100,
		Random:      &common.Hash{},
		BaseFee:     big.NewInt(10),
		BlobBaseFee: big.NewInt(1),
		Coinbase:    common.HexToAddress("0xbeef"),
		GasLimit:    30_000_000,
	}
	evm := vm.NewEVM(bctx, sdb, &cfg, vm.Config{})
	rules := cfg.Rules(bctx.BlockNumber, true, bctx.Time)
	return evm, rules
}

func makeECRecoverInput(t *testing.T) (common.Address, []byte) {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	addr := crypto.PubkeyToAddress(key.PublicKey)
	msgHash := crypto.Keccak256Hash([]byte("eip-8151-test-digest"))
	sig, err := crypto.Sign(msgHash.Bytes(), key)
	if err != nil {
		t.Fatal(err)
	}
	in := make([]byte, 128)
	copy(in[0:32], msgHash.Bytes())
	in[63] = sig[64] + 27
	copy(in[64:96], sig[0:32])
	copy(in[96:128], sig[32:64])
	return addr, in
}

func TestEIP8151AccountCodeRestrictionAndVouching(t *testing.T) {
	signer, input := makeECRecoverInput(t)
	ecrec := common.BytesToAddress([]byte{0x01})
	caller := common.HexToAddress("0x1111")
	target := common.HexToAddress("0x2222")

	// Pre-Bogota: contract code does not block ECRECOVER (costs 3000 gas).
	preDB := newTestBogotaStateDB(t)
	preDB.SetCode(signer, []byte{byte(vm.STOP)}, tracing.CodeChangeUnspecified)
	preEVM, preRules := newTestBogotaEVM(preDB, false)
	preDB.Prepare(preRules, caller, preEVM.Context.Coinbase, &ecrec, vm.ActivePrecompiles(preRules), nil)
	ret, rem, err := preEVM.StaticCall(caller, ecrec, input, vm.GasBudget{ExecutionGas: 3000})
	if err != nil || rem.ExecutionGas != 0 || common.BytesToAddress(ret) != signer {
		t.Fatalf("pre-Bogota ecrecover failed: ret=%x rem=%+v err=%v", ret, rem, err)
	}

	// Post-Bogota:
	// 1) Codeless EOA succeeds (5900 cold, 3000 warm).
	db := newTestBogotaStateDB(t)
	evm, rules := newTestBogotaEVM(db, true)
	db.Prepare(rules, caller, evm.Context.Coinbase, &ecrec, vm.ActivePrecompiles(rules), nil)

	// Cold OOG at 5899 must NOT warm signer.
	_, _, err = evm.StaticCall(caller, ecrec, input, vm.GasBudget{ExecutionGas: 5899})
	if err != vm.ErrOutOfGas {
		t.Fatalf("expected ErrOutOfGas at 5899, got %v", err)
	}
	if db.AddressInAccessList(signer) {
		t.Fatal("failed cold ecrecover must not warm signer")
	}

	ret, rem, err = evm.StaticCall(caller, ecrec, input, vm.GasBudget{ExecutionGas: 5900})
	if err != nil || rem.ExecutionGas != 0 || common.BytesToAddress(ret) != signer {
		t.Fatalf("cold EOA ecrecover failed: ret=%x rem=%+v err=%v", ret, rem, err)
	}
	ret, rem, err = evm.StaticCall(caller, ecrec, input, vm.GasBudget{ExecutionGas: 3000})
	if err != nil || rem.ExecutionGas != 0 || common.BytesToAddress(ret) != signer {
		t.Fatalf("warm EOA ecrecover failed: ret=%x rem=%+v err=%v", ret, rem, err)
	}

	// 2) EIP-7702 delegation (0xef0100) still permits ECRECOVER.
	db.SetCode(signer, types.AddressToEIP7702Delegation(target), tracing.CodeChangeUnspecified)
	ret, rem, err = evm.StaticCall(caller, ecrec, input, vm.GasBudget{ExecutionGas: 3000})
	if err != nil || rem.ExecutionGas != 0 || common.BytesToAddress(ret) != signer {
		t.Fatalf("EIP-7702 delegated ecrecover failed: ret=%x rem=%+v err=%v", ret, rem, err)
	}

	// 3) EIP-7851 permanent delegation (0xef0101) blocks ECRECOVER -> empty output, nil err!
	db.SetCode(signer, types.AddressToEIP7851Delegation(target), tracing.CodeChangeUnspecified)
	ret, rem, err = evm.StaticCall(caller, ecrec, input, vm.GasBudget{ExecutionGas: 3000})
	if err != nil || rem.ExecutionGas != 0 || len(ret) != 0 {
		t.Fatalf("EIP-7851 delegated ecrecover must return empty output: ret=%x rem=%+v err=%v", ret, rem, err)
	}

	// 4) EIP-1153 transient vouch under signer allows exact input; caller vouch does not.
	prefix := crypto.Keccak256Hash([]byte("EIP-8151 vouch"))
	slot := crypto.Keccak256Hash(prefix[:], input)
	db.SetTransientState(caller, slot, common.Hash{1})
	ret, _, err = evm.StaticCall(caller, ecrec, input, vm.GasBudget{ExecutionGas: 3000})
	if err != nil || len(ret) != 0 {
		t.Fatalf("foreign transient vouch must not unlock ecrecover: ret=%x err=%v", ret, err)
	}

	db.SetTransientState(signer, slot, common.Hash{1})
	ret, _, err = evm.StaticCall(caller, ecrec, input, vm.GasBudget{ExecutionGas: 3000})
	if err != nil || common.BytesToAddress(ret) != signer {
		t.Fatalf("signer transient vouch must unlock ecrecover: ret=%x err=%v", ret, err)
	}

	// Clearing transient storage revokes the vouch.
	db.ClearTransientStorage()
	ret, _, err = evm.StaticCall(caller, ecrec, input, vm.GasBudget{ExecutionGas: 3000})
	if err != nil || len(ret) != 0 {
		t.Fatalf("cleared transient vouch must block ecrecover again: ret=%x err=%v", ret, err)
	}
}

func TestEIP7851SetSelfDelegate(t *testing.T) {
	db := newTestBogotaStateDB(t)
	evm, rules := newTestBogotaEVM(db, true)
	caller := common.HexToAddress("0x1111")
	acct := common.HexToAddress("0xaaaa")
	impl1 := common.HexToAddress("0xbbbb")
	impl2 := common.HexToAddress("0xcccc")

	// impl1: PUSH1 0, CALLDATALOAD, SETSELFDELEGATE (0xa7)
	setDelegateCode := []byte{byte(vm.PUSH1), 0x00, byte(vm.CALLDATALOAD), byte(vm.SETSELFDELEGATE)}
	db.SetCode(impl1, setDelegateCode, tracing.CodeChangeUnspecified)
	db.SetCode(impl2, []byte{byte(vm.STOP)}, tracing.CodeChangeUnspecified)
	db.SetCode(acct, types.AddressToEIP7702Delegation(impl1), tracing.CodeChangeUnspecified)
	db.Prepare(rules, caller, evm.Context.Coinbase, &acct, vm.ActivePrecompiles(rules), nil)

	// StaticCall must reject SETSELFDELEGATE with ErrWriteProtection.
	_, _, err := evm.StaticCall(caller, acct, common.LeftPadBytes(impl2.Bytes(), 32), vm.GasBudget{ExecutionGas: 100_000})
	if !errors.Is(err, vm.ErrWriteProtection) {
		t.Fatalf("expected ErrWriteProtection in staticcall, got %v", err)
	}

	// Zero target must halt with ErrSelfDelegateZeroTarget.
	_, _, err = evm.Call(caller, acct, make([]byte, 32), vm.GasBudget{ExecutionGas: 100_000}, new(uint256.Int))
	if err != vm.ErrSelfDelegateZeroTarget {
		t.Fatalf("expected ErrSelfDelegateZeroTarget, got %v", err)
	}

	// Valid Call schedules pending delegation; code unchanged until ApplyPendingDelegations.
	_, _, err = evm.Call(caller, acct, common.LeftPadBytes(impl2.Bytes(), 32), vm.GasBudget{ExecutionGas: 100_000}, new(uint256.Int))
	if err != nil {
		t.Fatalf("SETSELFDELEGATE failed: %v", err)
	}
	if got := db.GetPendingDelegation(acct); got != impl2 {
		t.Fatalf("pending delegation = %s, want %s", got, impl2)
	}
	if !types.IsEIP7702Delegation(db.GetCode(acct)) {
		t.Fatal("code must remain unchanged until ApplyPendingDelegations")
	}

	db.ApplyPendingDelegations()
	if !bytes.Equal(db.GetCode(acct), types.AddressToEIP7851Delegation(impl2)) {
		t.Fatalf("unexpected code after apply: %x", db.GetCode(acct))
	}
}

func TestEIP8141FrameTxAtomicEOAUpgradeAndPureVerifier(t *testing.T) {
	db := newTestBogotaStateDB(t)
	evm, rules := newTestBogotaEVM(db, true)
	precompiles := vm.ActivePrecompiles(rules)

	// 1. Atomic EOA upgrade via FrameTx:
	//    Frame 0: PROOF to Secp256k1VerifierAddress (0x81a1)
	//    Frame 1: VERIFY to codeless EOA (default code -> APPROVE exec+pay)
	//    Frame 2: SENDER to codeless EOA (0xca5eb5e1 || impl -> installs 0xef0101 || impl)
	//    Frame 3: SENDER to EOA (executes impl -> stores 0x42 in slot 0!)
	eoaKey, _ := crypto.GenerateKey()
	eoaAddr := crypto.PubkeyToAddress(eoaKey.PublicKey)
	implAddr := common.HexToAddress("0xdead01")
	// impl: PUSH1 0x42, PUSH1 0x00, SSTORE, STOP
	db.SetCode(implAddr, []byte{byte(vm.PUSH1), 0x42, byte(vm.PUSH1), 0x00, byte(vm.SSTORE), byte(vm.STOP)}, tracing.CodeChangeUnspecified)
	db.AddBalance(eoaAddr, uint256.NewInt(1_000_000_000), tracing.BalanceChangeUnspecified)

	setDelegateData := append(bytes.Clone(types.FrameTxSetDelegateSelector), implAddr.Bytes()...)
	secpVerifier := params.Secp256k1VerifierAddress
	placeholderProof := make([]byte, 64+65)
	copy(placeholderProof[:32], types.AddressClaimKey(eoaAddr).Bytes())

	ftx := &types.FrameTx{
		ChainID: uint256.NewInt(1337),
		Nonce:   0,
		Sender:  eoaAddr,
		Fees: types.Fees{
			MaxFee:               uint256.NewInt(50_000_000),
			MaxPriorityFeePerGas: uint256.NewInt(2),
		},
		Frames: []types.Frame{
			{Mode: types.ModeProof, Target: &secpVerifier, GasLimits: types.Limits{Execution: 10_000}, Value: new(uint256.Int), Data: placeholderProof},
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			{Mode: types.ModeSender, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int), Data: setDelegateData},
			{Mode: types.ModeSender, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
		},
	}
	sigHash := ftx.SigHash()
	sig, err := crypto.Sign(sigHash.Bytes(), eoaKey)
	if err != nil {
		t.Fatal(err)
	}
	// Format: key(32) || msg=0(32) || v(1) || r(32) || s(32)
	proofData := make([]byte, 64+65)
	copy(proofData[0:32], types.AddressClaimKey(eoaAddr).Bytes())
	proofData[64] = sig[64]
	copy(proofData[65:129], sig[0:64])
	ftx.Frames[0].Data = proofData
	// Verify SigHash non-circularity (proof bytes changed, same length -> identical SigHash!).
	if ftx.SigHash() != sigHash {
		t.Fatal("FrameTx SigHash changed when proof bytes of identical length were filled")
	}

	// Verify RLP round-trip through types.Transaction.
	ethTx := types.NewTx(ftx)
	raw, err := ethTx.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	var decoded types.Transaction
	if err := decoded.UnmarshalBinary(raw); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}
	if decoded.Type() != types.FrameTxType || decoded.FrameSender() != eoaAddr || decoded.Hash() != ethTx.Hash() {
		t.Fatalf("decoded FrameTx mismatch: type=%d sender=%s", decoded.Type(), decoded.FrameSender())
	}

	res, err := vm.ExecuteFrameTx(evm, ftx, precompiles, vm.FrameExecConfig{})
	if err != nil {
		t.Fatalf("ExecuteFrameTx atomic EOA upgrade failed: %v", err)
	}
	if res.Status != 1 || res.Payer != eoaAddr {
		t.Fatalf("unexpected FrameExecResult: %+v", res)
	}
	if !bytes.Equal(db.GetCode(eoaAddr), types.AddressToEIP7851Delegation(implAddr)) {
		t.Fatalf("EOA was not permanently delegated via EIP-7851: %x", db.GetCode(eoaAddr))
	}
	if got := db.GetState(eoaAddr, common.Hash{}); got != common.BigToHash(big.NewInt(0x42)) {
		t.Fatalf("Frame 3 did not execute newly installed impl: slot0=%x", got)
	}
	if db.GetNonce(eoaAddr) != 1 {
		t.Fatalf("expected nonce 1, got %d", db.GetNonce(eoaAddr))
	}

	// 2. Contract verifier in Pure Context + HASCLAIM + APPROVE + SENDER transfer:
	//    verifier contract: checks proof byte == 0xab, else reverts.
	verifierAddr := common.HexToAddress("0xbeef01")
	// 0:PUSH1 64, 2:CALLDATALOAD, 3:PUSH1 248, 5:SHR, 6:PUSH1 0xab, 8:EQ, 9:PUSH1 17, 11:JUMPI,
	// 12:PUSH1 0, 14:PUSH1 0, 16:REVERT, 17:JUMPDEST, 18:STOP
	verifierCode := []byte{
		byte(vm.PUSH1), 64, byte(vm.CALLDATALOAD), byte(vm.PUSH1), 248, byte(vm.SHR),
		byte(vm.PUSH1), 0xab, byte(vm.EQ), byte(vm.PUSH1), 17, byte(vm.JUMPI),
		byte(vm.PUSH1), 0, byte(vm.PUSH1), 0, byte(vm.REVERT),
		byte(vm.JUMPDEST), byte(vm.STOP),
	}
	db.SetCode(verifierAddr, verifierCode, tracing.CodeChangeUnspecified)

	// Smart account: calls HASCLAIM(verifierAddr, key, TXPARAM(0x08)), if 1 -> APPROVE(0, 0, 3), else REVERT.
	pqAcct := common.HexToAddress("0xcafe01")
	claimKey := crypto.Keccak256Hash([]byte("pq-pubkey-1"))
	var acctCode []byte
	// Stack for HASCLAIM(verifier, key, msg): push msg (TXPARAM 0x08), push key, push verifier -> HASCLAIM
	acctCode = append(acctCode, byte(vm.PUSH1), 0x08, byte(vm.TXPARAM))
	acctCode = append(acctCode, byte(vm.PUSH32))
	acctCode = append(acctCode, claimKey.Bytes()...)
	acctCode = append(acctCode, byte(vm.PUSH20))
	acctCode = append(acctCode, verifierAddr.Bytes()...)
	acctCode = append(acctCode, byte(vm.HASCLAIM))
	// ISZERO, PUSH1 revertPC, JUMPI, PUSH1 3, PUSH1 0, PUSH1 0, APPROVE
	// Offsets: 3 + 33 + 21 + 1 = 58 bytes before ISZERO.
	// ISZERO(1) + PUSH1(2) + JUMPI(1) + PUSH1 3(2) + PUSH1 0(2) + PUSH1 0(2) + APPROVE(1) = 11 -> revertPC = 69
	acctCode = append(acctCode,
		byte(vm.ISZERO), byte(vm.PUSH1), 69, byte(vm.JUMPI),
		byte(vm.PUSH1), 3, byte(vm.PUSH1), 0, byte(vm.PUSH1), 0, byte(vm.APPROVE),
		byte(vm.JUMPDEST), byte(vm.PUSH1), 0, byte(vm.PUSH1), 0, byte(vm.REVERT),
	)
	db.SetCode(pqAcct, acctCode, tracing.CodeChangeUnspecified)
	db.AddBalance(pqAcct, uint256.NewInt(1_000_000_000), tracing.BalanceChangeUnspecified)
	recipient := common.HexToAddress("0xfeed01")

	goodProof := make([]byte, 65)
	copy(goodProof[:32], claimKey.Bytes())
	goodProof[64] = 0xab

	pqTx := &types.FrameTx{
		ChainID: uint256.NewInt(1337),
		Nonce:   0,
		Sender:  pqAcct,
		Fees: types.Fees{
			MaxFee:               uint256.NewInt(50_000_000),
			MaxPriorityFeePerGas: uint256.NewInt(2),
		},
		Frames: []types.Frame{
			{Mode: types.ModeProof, Target: &verifierAddr, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int), Data: goodProof},
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			{Mode: types.ModeSender, Target: &recipient, GasLimits: types.Limits{Execution: 30_000}, Value: uint256.NewInt(12345)},
		},
	}
	res, err = vm.ExecuteFrameTx(evm, pqTx, precompiles, vm.FrameExecConfig{})
	if err != nil || res.Status != 1 {
		t.Fatalf("PQ FrameTx failed: res=%+v err=%v", res, err)
	}
	if db.GetBalance(recipient).Uint64() != 12345 {
		t.Fatalf("recipient balance = %d, want 12345", db.GetBalance(recipient).Uint64())
	}

	// 3. Pure-context violation: verifier reading SLOAD must fail the PROOF frame!
	impureVerifier := common.HexToAddress("0xbeef02")
	db.SetCode(impureVerifier, []byte{byte(vm.PUSH1), 0, byte(vm.SLOAD), byte(vm.POP), byte(vm.STOP)}, tracing.CodeChangeUnspecified)
	impureTx := &types.FrameTx{
		ChainID: uint256.NewInt(1337),
		Nonce:   1,
		Sender:  pqAcct,
		Fees:    pqTx.Fees,
		Frames: []types.Frame{
			{Mode: types.ModeProof, Target: &impureVerifier, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int), Data: goodProof},
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
		},
	}
	if _, err := vm.ExecuteFrameTx(evm, impureTx, precompiles, vm.FrameExecConfig{}); err == nil {
		t.Fatal("impure PROOF verifier executing SLOAD must fail")
	}

	// 4. JSON round-trip of FrameTx through types.Transaction.
	wrapped := types.NewTx(pqTx)
	jsonBytes, err := wrapped.MarshalJSON()
	if err != nil {
		t.Fatalf("FrameTx MarshalJSON failed: %v", err)
	}
	var decodedJSON types.Transaction
	if err := decodedJSON.UnmarshalJSON(jsonBytes); err != nil {
		t.Fatalf("FrameTx UnmarshalJSON failed: %v", err)
	}
	if decodedJSON.Type() != types.FrameTxType || decodedJSON.Hash() != wrapped.Hash() || decodedJSON.FrameSender() != pqAcct {
		t.Fatalf("FrameTx JSON round-trip mismatch: type=%d hash=%s sender=%s", decodedJSON.Type(), decodedJSON.Hash(), decodedJSON.FrameSender())
	}

	_ = rawdb.NewMemoryDatabase()
}

// TestEIP8141NestedApprovalRollback verifies that an APPROVE executed inside a
// nested CALLCODE or DELEGATECALL that subsequently reverts is rolled back in
// FrameContext along with StateDB (preventing nonce/escrow desynchronization).
func TestEIP8141NestedApprovalRollback(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   vm.OpCode
	}{
		{name: "CALLCODE", op: vm.CALLCODE},
		{name: "DELEGATECALL", op: vm.DELEGATECALL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newTestBogotaStateDB(t)
			evm, rules := newTestBogotaEVM(db, true)
			a := common.HexToAddress("0xa001")
			b := common.HexToAddress("0xb001")
			c := common.HexToAddress("0xc001")

			makeCall := func(target common.Address) []byte {
				if tc.op == vm.DELEGATECALL {
					// DELEGATECALL(gas, addr, argOffset, argSize, retOffset, retSize)
					code := []byte{byte(vm.PUSH0), byte(vm.PUSH0), byte(vm.PUSH0), byte(vm.PUSH0), byte(vm.PUSH20)}
					code = append(code, target.Bytes()...)
					return append(code, byte(vm.PUSH3), 0x03, 0x0d, 0x40, byte(vm.DELEGATECALL), byte(vm.POP))
				}
				// CALLCODE(gas, addr, value, argOffset, argSize, retOffset, retSize)
				code := []byte{byte(vm.PUSH0), byte(vm.PUSH0), byte(vm.PUSH0), byte(vm.PUSH0), byte(vm.PUSH0), byte(vm.PUSH20)}
				code = append(code, target.Bytes()...)
				return append(code, byte(vm.PUSH3), 0x03, 0x0d, 0x40, byte(vm.CALLCODE), byte(vm.POP))
			}

			db.SetCode(a, append(makeCall(b), byte(vm.STOP)), tracing.CodeChangeUnspecified)
			db.SetCode(b, append(makeCall(c), byte(vm.PUSH0), byte(vm.PUSH0), byte(vm.REVERT)), tracing.CodeChangeUnspecified)
			db.SetCode(c, []byte{byte(vm.PUSH1), 3, byte(vm.PUSH0), byte(vm.PUSH0), byte(vm.APPROVE)}, tracing.CodeChangeUnspecified)
			db.AddBalance(a, uint256.NewInt(1_000_000_000), tracing.BalanceChangeUnspecified)

			tx := &types.FrameTx{
				ChainID: uint256.NewInt(1337),
				Sender:  a,
				Fees: types.Fees{
					MaxFee:               uint256.NewInt(10_000_000),
					MaxPriorityFeePerGas: uint256.NewInt(2),
				},
				Frames: []types.Frame{{
					Mode:      types.ModeDefault,
					Flags:     types.ApproveExecutionAndPayment,
					Value:     new(uint256.Int),
					GasLimits: types.Limits{Execution: 500_000},
				}},
			}
			_, err := vm.ExecuteFrameTx(evm, tx, vm.ActivePrecompiles(rules), vm.FrameExecConfig{})
			if err == nil {
				t.Fatalf("expected error after rolled-back approval; nonce=%d balance=%s", db.GetNonce(a), db.GetBalance(a))
			}
			if db.GetNonce(a) != 0 {
				t.Fatalf("nonce mutated despite rollback: %d", db.GetNonce(a))
			}
			if db.GetBalance(a).Uint64() != 1_000_000_000 {
				t.Fatalf("balance mutated despite rollback: %s", db.GetBalance(a))
			}
		})
	}
}
