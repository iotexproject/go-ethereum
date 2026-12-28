package vm_test

import (
	"bytes"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/holiman/uint256"
)

func makeHasClaimAccountCode(verifierAddr common.Address, claimKey common.Hash, scope byte) []byte {
	var acctCode []byte
	acctCode = append(acctCode, byte(vm.PUSH1), 0x08, byte(vm.TXPARAM))
	acctCode = append(acctCode, byte(vm.PUSH32))
	acctCode = append(acctCode, claimKey.Bytes()...)
	acctCode = append(acctCode, byte(vm.PUSH20))
	acctCode = append(acctCode, verifierAddr.Bytes()...)
	acctCode = append(acctCode, byte(vm.HASCLAIM))
	acctCode = append(acctCode,
		byte(vm.ISZERO), byte(vm.PUSH1), 69, byte(vm.JUMPI),
		byte(vm.PUSH1), scope, byte(vm.PUSH1), 0, byte(vm.PUSH1), 0, byte(vm.APPROVE),
		byte(vm.JUMPDEST), byte(vm.PUSH1), 0, byte(vm.PUSH1), 0, byte(vm.REVERT),
	)
	return acctCode
}

func TestEIP8141NegativeAuthFeesForkGateAndRevert(t *testing.T) {
	privA, _ := crypto.GenerateKey()
	privB, _ := crypto.GenerateKey()
	addrA := crypto.PubkeyToAddress(privA.PublicKey)
	addrB := crypto.PubkeyToAddress(privB.PublicKey)
	secpV := params.Secp256k1VerifierAddress
	recipient := common.HexToAddress("0xfeed09")

	signFrameTxFor := func(ftx *types.FrameTx, claimAddr common.Address, keyBytes []byte) []byte {
		priv, err := crypto.ToECDSA(keyBytes)
		if err != nil {
			t.Fatal(err)
		}
		proof := make([]byte, 64+65)
		copy(proof[0:32], types.AddressClaimKey(claimAddr).Bytes())
		ftx.Frames[0].Data = proof
		sig, err := crypto.Sign(ftx.SigHash().Bytes(), priv)
		if err != nil {
			t.Fatal(err)
		}
		proof[64] = sig[64]
		copy(proof[65:129], sig[0:64])
		return proof
	}

	makeBasicEOATx := func(nonce, chainID uint64) *types.FrameTx {
		ftx := &types.FrameTx{
			ChainID: uint256.NewInt(chainID),
			Nonce:   nonce,
			Sender:  addrA,
			Fees: types.Fees{
				MaxFee:               uint256.NewInt(50_000_000),
				MaxPriorityFeePerGas: uint256.NewInt(2),
			},
			Frames: []types.Frame{
				{Mode: types.ModeProof, Target: &secpV, GasLimits: types.Limits{Execution: 10_000}, Value: new(uint256.Int), Data: make([]byte, 64+65)},
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				{Mode: types.ModeSender, Target: &recipient, GasLimits: types.Limits{Execution: 30_000}, Value: uint256.NewInt(500)},
			},
		}
		ftx.Frames[0].Data = signFrameTxFor(ftx, addrA, crypto.FromECDSA(privA))
		return ftx
	}

	t.Run("bad_secp256k1_sig_rejected_with_proof_sentinel", func(t *testing.T) {
		db := newTestBogotaStateDB(t)
		db.AddBalance(addrA, uint256.NewInt(1_000_000_000), tracing.BalanceChangeUnspecified)
		evm, rules := newTestBogotaEVM(db, true)
		ftx := makeBasicEOATx(0, 1337)
		ftx.Frames[0].Data[80] ^= 0xff
		if _, err := vm.ExecuteFrameTx(evm, ftx, vm.ActivePrecompiles(rules), vm.FrameExecConfig{}); !errors.Is(err, vm.ErrFrameTxProofFailed) {
			t.Fatalf("expected ErrFrameTxProofFailed, got %v", err)
		}
		if _, err := vm.ExecuteFramePrefix(evm, ftx, vm.ActivePrecompiles(rules), vm.FrameExecConfig{}); !errors.Is(err, vm.ErrFrameTxProofFailed) {
			t.Fatalf("prefix expected ErrFrameTxProofFailed, got %v", err)
		}
		if db.GetNonce(addrA) != 0 || db.GetBalance(recipient).Uint64() != 0 {
			t.Fatal("state mutated after bad signature")
		}
	})

	t.Run("wrong_signer_valid_proof_rejected_with_verify_sentinel", func(t *testing.T) {
		db := newTestBogotaStateDB(t)
		db.AddBalance(addrA, uint256.NewInt(1_000_000_000), tracing.BalanceChangeUnspecified)
		evm, rules := newTestBogotaEVM(db, true)
		ftx := makeBasicEOATx(0, 1337)
		// Valid secp256k1 proof for addrB (so PROOF passes), but sender is addrA (so VERIFY must fail).
		ftx.Frames[0].Data = signFrameTxFor(ftx, addrB, crypto.FromECDSA(privB))
		if _, err := vm.ExecuteFrameTx(evm, ftx, vm.ActivePrecompiles(rules), vm.FrameExecConfig{}); !errors.Is(err, vm.ErrFrameTxVerifyFailed) {
			t.Fatalf("expected ErrFrameTxVerifyFailed, got %v", err)
		}
		if _, err := vm.ExecuteFramePrefix(evm, ftx, vm.ActivePrecompiles(rules), vm.FrameExecConfig{}); !errors.Is(err, vm.ErrFrameTxVerifyFailed) {
			t.Fatalf("prefix expected ErrFrameTxVerifyFailed, got %v", err)
		}
	})

	t.Run("default_verify_without_proof_rejected_with_verify_sentinel", func(t *testing.T) {
		db := newTestBogotaStateDB(t)
		db.AddBalance(addrA, uint256.NewInt(1_000_000_000), tracing.BalanceChangeUnspecified)
		evm, rules := newTestBogotaEVM(db, true)
		ftx := &types.FrameTx{
			ChainID: uint256.NewInt(1337),
			Nonce:   0,
			Sender:  addrA,
			Fees: types.Fees{
				MaxFee:               uint256.NewInt(50_000_000),
				MaxPriorityFeePerGas: uint256.NewInt(2),
			},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			},
		}
		if _, err := vm.ExecuteFrameTx(evm, ftx, vm.ActivePrecompiles(rules), vm.FrameExecConfig{}); !errors.Is(err, vm.ErrFrameTxVerifyFailed) {
			t.Fatalf("expected ErrFrameTxVerifyFailed, got %v", err)
		}
	})

	t.Run("default_set_delegate_valid_and_invalid_targets", func(t *testing.T) {
		db := newTestBogotaStateDB(t)
		db.AddBalance(addrA, uint256.NewInt(1_000_000_000), tracing.BalanceChangeUnspecified)
		evm, rules := newTestBogotaEVM(db, true)
		codeless := common.HexToAddress("0x000000000000000000000000000000000000dEaD")
		for _, badTarget := range []common.Address{codeless, params.Secp256k1VerifierAddress, addrA, common.BytesToAddress([]byte{0x02})} {
			setDelData := append(bytes.Clone(types.FrameTxSetDelegateSelector), badTarget.Bytes()...)
			ftx := makeBasicEOATx(db.GetNonce(addrA), 1337)
			ftx.Frames[2] = types.Frame{Mode: types.ModeSender, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int), Data: setDelData}
			ftx.Frames[0].Data = signFrameTxFor(ftx, addrA, crypto.FromECDSA(privA))
			res, err := vm.ExecuteFrameTx(evm, ftx, vm.ActivePrecompiles(rules), vm.FrameExecConfig{})
			if err != nil {
				t.Fatalf("target %s: tx should settle with failed SENDER frame, got err=%v", badTarget, err)
			}
			if res.FrameReceipts[2].Status != vm.FrameStatusFailed {
				t.Fatalf("target %s: expected failed SET_DELEGATE frame, got status=%d", badTarget, res.FrameReceipts[2].Status)
			}
			if len(db.GetCode(addrA)) != 0 {
				t.Fatalf("target %s: code must remain empty after rejected SET_DELEGATE", badTarget)
			}
		}
	})

	t.Run("exact_payer_debit_and_insufficient_balance", func(t *testing.T) {
		db := newTestBogotaStateDB(t)
		initBal := uint64(10_000_000)
		db.AddBalance(addrA, uint256.NewInt(initBal), tracing.BalanceChangeUnspecified)
		evm, rules := newTestBogotaEVM(db, true)
		ftx := makeBasicEOATx(0, 1337)
		res, err := vm.ExecuteFrameTx(evm, ftx, vm.ActivePrecompiles(rules), vm.FrameExecConfig{})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		totalFee := new(big.Int).Add(res.BurnedFee, res.PriorityFee)
		if totalFee.Sign() <= 0 {
			t.Fatalf("expected positive total fee, got %s", totalFee)
		}
		wantBal := new(big.Int).Sub(big.NewInt(int64(initBal-500)), totalFee)
		if got := db.GetBalance(addrA).ToBig(); got.Cmp(wantBal) != 0 {
			t.Fatalf("payer balance = %s, want %s (burned=%s tip=%s)", got, wantBal, res.BurnedFee, res.PriorityFee)
		}
		if got := db.GetBalance(evm.Context.Coinbase).ToBig(); got.Cmp(res.PriorityFee) != 0 {
			t.Fatalf("coinbase balance = %s, want %s", got, res.PriorityFee)
		}

		// Insufficient payer balance for MaxCost must fail cleanly with ErrFrameTxVerifyFailed.
		db2 := newTestBogotaStateDB(t)
		db2.AddBalance(addrA, uint256.NewInt(100), tracing.BalanceChangeUnspecified)
		evm2, rules2 := newTestBogotaEVM(db2, true)
		if _, err := vm.ExecuteFrameTx(evm2, ftx, vm.ActivePrecompiles(rules2), vm.FrameExecConfig{}); !errors.Is(err, vm.ErrFrameTxVerifyFailed) {
			t.Fatalf("expected ErrFrameTxVerifyFailed on insufficient balance, got %v", err)
		}
		if db2.GetNonce(addrA) != 0 || db2.GetBalance(addrA).Uint64() != 100 {
			t.Fatal("state mutated on insufficient payer balance")
		}
	})

	t.Run("nonce_and_chainid_mismatch", func(t *testing.T) {
		db := newTestBogotaStateDB(t)
		db.AddBalance(addrA, uint256.NewInt(1_000_000_000), tracing.BalanceChangeUnspecified)
		evm, rules := newTestBogotaEVM(db, true)
		badNonce := makeBasicEOATx(1, 1337)
		if _, err := vm.ExecuteFrameTx(evm, badNonce, vm.ActivePrecompiles(rules), vm.FrameExecConfig{}); !errors.Is(err, vm.ErrFrameTxNonceMismatch) {
			t.Fatalf("expected ErrFrameTxNonceMismatch, got %v", err)
		}
		badChain := makeBasicEOATx(0, 9999)
		if _, err := vm.ExecuteFrameTx(evm, badChain, vm.ActivePrecompiles(rules), vm.FrameExecConfig{}); !errors.Is(err, vm.ErrFrameTxInvalidExecution) {
			t.Fatalf("expected ErrFrameTxInvalidExecution on chain ID mismatch, got %v", err)
		}
	})

	t.Run("pre_bogota_jump_table_fork_gate", func(t *testing.T) {
		db := newTestBogotaStateDB(t)
		evm, rules := newTestBogotaEVM(db, false)
		caller := common.HexToAddress("0x1111")
		for _, op := range []vm.OpCode{
			vm.SETSELFDELEGATE, vm.APPROVE, vm.TXPARAM,
			vm.FRAMEDATALOAD, vm.FRAMEDATACOPY, vm.FRAMEPARAM, vm.HASCLAIM,
		} {
			contract := common.HexToAddress("0x3333")
			db.SetCode(contract, []byte{byte(op)}, tracing.CodeChangeUnspecified)
			db.Prepare(rules, caller, evm.Context.Coinbase, &contract, vm.ActivePrecompiles(rules), nil)
			_, _, err := evm.Call(caller, contract, nil, vm.GasBudget{ExecutionGas: 100_000}, new(uint256.Int))
			if err == nil || !strings.Contains(err.Error(), "invalid opcode") {
				t.Fatalf("pre-Bogota opcode 0x%x must be invalid, got err=%v", byte(op), err)
			}
		}
		if _, err := vm.ExecuteFrameTx(evm, makeBasicEOATx(0, 1337), vm.ActivePrecompiles(rules), vm.FrameExecConfig{}); !errors.Is(err, vm.ErrFrameTxInvalidExecution) {
			t.Fatalf("pre-Bogota ExecuteFrameTx must fail with ErrFrameTxInvalidExecution, got %v", err)
		}
	})

	t.Run("impure_proof_verifier_same_address", func(t *testing.T) {
		db := newTestBogotaStateDB(t)
		evm, rules := newTestBogotaEVM(db, true)
		verifierAddr := common.HexToAddress("0xbeef99")
		pqAcct := common.HexToAddress("0xcafe99")
		claimKey := crypto.Keccak256Hash([]byte("same-addr-key"))
		db.SetCode(pqAcct, makeHasClaimAccountCode(verifierAddr, claimKey, 3), tracing.CodeChangeUnspecified)
		db.AddBalance(pqAcct, uint256.NewInt(1_000_000_000), tracing.BalanceChangeUnspecified)

		proof := make([]byte, 65)
		copy(proof[:32], claimKey.Bytes())
		tx := &types.FrameTx{
			ChainID: uint256.NewInt(1337),
			Nonce:   0,
			Sender:  pqAcct,
			Fees: types.Fees{
				MaxFee:               uint256.NewInt(50_000_000),
				MaxPriorityFeePerGas: uint256.NewInt(2),
			},
			Frames: []types.Frame{
				{Mode: types.ModeProof, Target: &verifierAddr, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int), Data: proof},
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			},
		}
		db.SetCode(verifierAddr, []byte{byte(vm.STOP)}, tracing.CodeChangeUnspecified)
		if _, err := vm.ExecuteFrameTx(evm, tx, vm.ActivePrecompiles(rules), vm.FrameExecConfig{}); err != nil {
			t.Fatalf("pure verifier control failed: %v", err)
		}
		db.SetCode(verifierAddr, []byte{byte(vm.PUSH1), 0, byte(vm.SLOAD), byte(vm.POP), byte(vm.STOP)}, tracing.CodeChangeUnspecified)
		tx.Nonce = 1
		if _, err := vm.ExecuteFrameTx(evm, tx, vm.ActivePrecompiles(rules), vm.FrameExecConfig{}); !errors.Is(err, vm.ErrFrameTxProofFailed) {
			t.Fatalf("expected ErrFrameTxProofFailed for impure verifier, got %v", err)
		}
		if db.GetNonce(pqAcct) != 1 {
			t.Fatalf("nonce mutated after failed impure PROOF: %d", db.GetNonce(pqAcct))
		}
	})

	t.Run("execute_frame_tx_reverts_all_state_on_late_verify_failure", func(t *testing.T) {
		db := newTestBogotaStateDB(t)
		initBal := uint64(1_000_000_000)
		db.AddBalance(addrA, uint256.NewInt(initBal), tracing.BalanceChangeUnspecified)
		reverter := common.HexToAddress("0xdead77")
		db.SetCode(reverter, []byte{byte(vm.PUSH0), byte(vm.PUSH0), byte(vm.REVERT)}, tracing.CodeChangeUnspecified)
		evm, rules := newTestBogotaEVM(db, true)

		ftx := &types.FrameTx{
			ChainID: uint256.NewInt(1337),
			Nonce:   0,
			Sender:  addrA,
			Fees: types.Fees{
				MaxFee:               uint256.NewInt(50_000_000),
				MaxPriorityFeePerGas: uint256.NewInt(2),
			},
			Frames: []types.Frame{
				{Mode: types.ModeProof, Target: &secpV, GasLimits: types.Limits{Execution: 10_000}, Value: new(uint256.Int), Data: make([]byte, 64+65)},
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				{Mode: types.ModeSender, Target: &recipient, GasLimits: types.Limits{Execution: 30_000}, Value: uint256.NewInt(12345)},
				{Mode: types.ModeVerify, Target: &reverter, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			},
		}
		ftx.Frames[0].Data = signFrameTxFor(ftx, addrA, crypto.FromECDSA(privA))

		if _, err := vm.ExecuteFrameTx(evm, ftx, vm.ActivePrecompiles(rules), vm.FrameExecConfig{}); !errors.Is(err, vm.ErrFrameTxVerifyFailed) {
			t.Fatalf("expected ErrFrameTxVerifyFailed, got %v", err)
		}
		if db.GetNonce(addrA) != 0 {
			t.Fatalf("nonce leaked on error: %d", db.GetNonce(addrA))
		}
		if db.GetBalance(addrA).Uint64() != initBal {
			t.Fatalf("payer balance leaked on error: %s", db.GetBalance(addrA))
		}
		if db.GetBalance(recipient).Uint64() != 0 {
			t.Fatalf("recipient transfer leaked on error: %s", db.GetBalance(recipient))
		}
	})

	t.Run("execute_frame_tx_cancelled_returns_distinct_sentinel", func(t *testing.T) {
		db := newTestBogotaStateDB(t)
		db.AddBalance(addrA, uint256.NewInt(1_000_000_000), tracing.BalanceChangeUnspecified)
		evm, rules := newTestBogotaEVM(db, true)
		evm.Cancel()
		ftx := makeBasicEOATx(0, 1337)
		if _, err := vm.ExecuteFrameTx(evm, ftx, vm.ActivePrecompiles(rules), vm.FrameExecConfig{}); !errors.Is(err, vm.ErrFrameTxCancelled) {
			t.Fatalf("expected ErrFrameTxCancelled, got %v", err)
		}
	})

	t.Run("approve_inside_staticcall_in_non_verify_frame_rejected", func(t *testing.T) {
		db := newTestBogotaStateDB(t)
		evm, rules := newTestBogotaEVM(db, true)
		acct := common.HexToAddress("0xa501")
		acctCode := []byte{
			byte(vm.CALLDATASIZE), byte(vm.ISZERO), byte(vm.PUSH1), 11, byte(vm.JUMPI),
			byte(vm.PUSH1), 3, byte(vm.PUSH0), byte(vm.PUSH0), byte(vm.APPROVE), byte(vm.STOP),
			byte(vm.JUMPDEST),
			byte(vm.PUSH1), 1, byte(vm.PUSH0), byte(vm.MSTORE8),
			byte(vm.PUSH0), byte(vm.PUSH0), byte(vm.PUSH1), 1, byte(vm.PUSH0), byte(vm.ADDRESS),
			byte(vm.PUSH3), 0x01, 0x86, 0xa0, byte(vm.STATICCALL), byte(vm.POP), byte(vm.STOP),
		}
		db.SetCode(acct, acctCode, tracing.CodeChangeUnspecified)
		db.AddBalance(acct, uint256.NewInt(1_000_000_000), tracing.BalanceChangeUnspecified)
		tx := &types.FrameTx{
			ChainID: uint256.NewInt(1337),
			Sender:  acct,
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
		if _, err := vm.ExecuteFrameTx(evm, tx, vm.ActivePrecompiles(rules), vm.FrameExecConfig{}); !errors.Is(err, vm.ErrFrameTxNotApproved) {
			t.Fatalf("expected ErrFrameTxNotApproved after STATICCALL APPROVE, got %v", err)
		}
		if db.GetNonce(acct) != 0 {
			t.Fatalf("nonce mutated by STATICCALL APPROVE: %d", db.GetNonce(acct))
		}
	})

	t.Run("can_set_delegation_single_call_first_lock_vs_update_and_target_validation", func(t *testing.T) {
		db := newTestBogotaStateDB(t)
		db.AddBalance(addrA, uint256.NewInt(1_000_000_000), tracing.BalanceChangeUnspecified)
		evm, rules := newTestBogotaEVM(db, true)
		impl := common.HexToAddress("0xdead88")
		db.SetCode(impl, []byte{byte(vm.STOP)}, tracing.CodeChangeUnspecified)

		var calls int
		var lastFirstLock bool
		hookErr := errors.New("policy rejected lock")
		evm.Context.CanSetDelegation = func(_ vm.StateDB, sender, target common.Address, isFirstLock bool) error {
			calls++
			lastFirstLock = isFirstLock
			return hookErr
		}

		// 1. Default SET_DELEGATE calls CanSetDelegation ONCE with isFirstLock=true.
		setDelData := append(bytes.Clone(types.FrameTxSetDelegateSelector), impl.Bytes()...)
		ftx := makeBasicEOATx(0, 1337)
		ftx.Frames[2] = types.Frame{Mode: types.ModeSender, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int), Data: setDelData}
		ftx.Frames[0].Data = signFrameTxFor(ftx, addrA, crypto.FromECDSA(privA))

		res, err := vm.ExecuteFrameTx(evm, ftx, vm.ActivePrecompiles(rules), vm.FrameExecConfig{})
		if err != nil {
			t.Fatalf("tx itself should settle with failed SENDER frame, got err=%v", err)
		}
		if res.FrameReceipts[2].Status != vm.FrameStatusFailed || len(db.GetCode(addrA)) != 0 {
			t.Fatalf("CanSetDelegation must block default SET_DELEGATE: receipt=%+v code=%x", res.FrameReceipts[2], db.GetCode(addrA))
		}
		if calls != 1 || !lastFirstLock {
			t.Fatalf("default SET_DELEGATE calls=%d isFirstLock=%v, want 1, true", calls, lastFirstLock)
		}

		// 2. SETSELFDELEGATE opcode:
		//    - rejects codeless, 0x81a1, self, precompile BEFORE invoking hook!
		acct := common.HexToAddress("0xaa88")
		impl1 := common.HexToAddress("0xbb88")
		impl2 := common.HexToAddress("0xcc88")
		setDelOp := []byte{byte(vm.PUSH1), 0x00, byte(vm.CALLDATALOAD), byte(vm.SETSELFDELEGATE)}
		db.SetCode(impl1, setDelOp, tracing.CodeChangeUnspecified)
		db.SetCode(impl2, setDelOp, tracing.CodeChangeUnspecified)
		db.SetCode(acct, types.AddressToEIP7702Delegation(impl1), tracing.CodeChangeUnspecified)
		db.Prepare(rules, addrA, evm.Context.Coinbase, &acct, vm.ActivePrecompiles(rules), nil)

		calls = 0
		for _, badTarget := range []common.Address{
			common.HexToAddress("0x000000000000000000000000000000000000dEaD"),
			params.Secp256k1VerifierAddress,
			acct,
			common.BytesToAddress([]byte{0x02}),
		} {
			_, _, err := evm.Call(addrA, acct, common.LeftPadBytes(badTarget.Bytes(), 32), vm.GasBudget{ExecutionGas: 100_000}, new(uint256.Int))
			if !errors.Is(err, vm.ErrSelfDelegateInvalidTarget) {
				t.Fatalf("target %s: expected ErrSelfDelegateInvalidTarget, got %v", badTarget, err)
			}
		}
		if calls != 0 {
			t.Fatalf("invalid targets must be rejected before hook; calls=%d", calls)
		}

		// 3. Valid target on EIP-7702 account calls hook ONCE with isFirstLock=true.
		_, _, err = evm.Call(addrA, acct, common.LeftPadBytes(impl2.Bytes(), 32), vm.GasBudget{ExecutionGas: 100_000}, new(uint256.Int))
		if !errors.Is(err, hookErr) {
			t.Fatalf("expected hookErr from SETSELFDELEGATE, got %v", err)
		}
		if calls != 1 || !lastFirstLock {
			t.Fatalf("first lock hook calls=%d isFirstLock=%v, want 1, true", calls, lastFirstLock)
		}

		// 4. Allow first lock -> apply -> update already-locked EIP-7851 account calls hook ONCE with isFirstLock=false.
		var observed []bool
		evm.Context.CanSetDelegation = func(_ vm.StateDB, sender, target common.Address, isFirstLock bool) error {
			observed = append(observed, isFirstLock)
			return nil
		}
		if _, _, err := evm.Call(addrA, acct, common.LeftPadBytes(impl2.Bytes(), 32), vm.GasBudget{ExecutionGas: 100_000}, new(uint256.Int)); err != nil {
			t.Fatalf("first lock failed: %v", err)
		}
		db.ApplyPendingDelegations()
		if _, _, err := evm.Call(addrA, acct, common.LeftPadBytes(impl.Bytes(), 32), vm.GasBudget{ExecutionGas: 100_000}, new(uint256.Int)); err != nil {
			t.Fatalf("update lock failed: %v", err)
		}
		if len(observed) != 2 || !observed[0] || observed[1] {
			t.Fatalf("observed isFirstLock = %v, want [true false]", observed)
		}
	})
}

type strictNonceStateDB struct {
	vm.StateDB
	pds vm.PendingDelegationStateDB
	t   *testing.T
}

func (s *strictNonceStateDB) GetPendingDelegation(addr common.Address) common.Address {
	return s.pds.GetPendingDelegation(addr)
}
func (s *strictNonceStateDB) SetPendingDelegation(addr, target common.Address) {
	s.pds.SetPendingDelegation(addr, target)
}
func (s *strictNonceStateDB) ApplyPendingDelegations() { s.pds.ApplyPendingDelegations() }
func (s *strictNonceStateDB) ClearTransientStorage()   { s.pds.ClearTransientStorage() }

func (s *strictNonceStateDB) SetNonce(addr common.Address, nonce uint64, reason tracing.NonceChangeReason) {
	if cur := s.StateDB.GetNonce(addr); nonce != cur+1 {
		s.t.Fatalf("strictNonceStateDB: SetNonce(%s, %d) with current nonce %d", addr, nonce, cur)
	}
	s.StateDB.SetNonce(addr, nonce, reason)
}

func TestEIP8141ExecuteFramePrefix(t *testing.T) {
	db := newTestBogotaStateDB(t)
	evm, rules := newTestBogotaEVM(db, true)
	precompiles := vm.ActivePrecompiles(rules)

	verifierAddr := common.HexToAddress("0xbeef11")
	db.SetCode(verifierAddr, []byte{byte(vm.STOP)}, tracing.CodeChangeUnspecified)
	pqAcct := common.HexToAddress("0xcafe11")
	paymaster := common.HexToAddress("0x999911")
	oracle := common.HexToAddress("0x777711")
	looper := common.HexToAddress("0x100911")
	db.SetCode(looper, []byte{byte(vm.JUMPDEST), byte(vm.PUSH1), 0, byte(vm.JUMP)}, tracing.CodeChangeUnspecified)
	// oracle: PUSH1 0x05, SLOAD, STOP (reads slot 5 on oracle)
	oracleSlot := common.BigToHash(big.NewInt(5))
	db.SetCode(oracle, []byte{byte(vm.PUSH1), 0x05, byte(vm.SLOAD), byte(vm.POP), byte(vm.STOP)}, tracing.CodeChangeUnspecified)
	db.SetState(oracle, oracleSlot, common.BigToHash(big.NewInt(1)))

	claimKey := crypto.Keccak256Hash([]byte("prefix-key"))
	db.SetCode(pqAcct, makeHasClaimAccountCode(verifierAddr, claimKey, byte(types.ApproveExecution)), tracing.CodeChangeUnspecified)
	// Paymaster STATICCALLs oracle (cross-contract storage read), then APPROVEs payment.
	paymasterCode := []byte{
		byte(vm.PUSH0), byte(vm.PUSH0), byte(vm.PUSH0), byte(vm.PUSH0),
		byte(vm.PUSH20),
	}
	paymasterCode = append(paymasterCode, oracle.Bytes()...)
	paymasterCode = append(paymasterCode,
		byte(vm.PUSH2), 0x75, 0x30, // 30000 gas
		byte(vm.STATICCALL), byte(vm.POP),
		byte(vm.PUSH1), byte(types.ApprovePayment), byte(vm.PUSH0), byte(vm.PUSH0), byte(vm.APPROVE),
	)
	db.SetCode(paymaster, paymasterCode, tracing.CodeChangeUnspecified)
	db.AddBalance(paymaster, uint256.NewInt(1_000_000_000), tracing.BalanceChangeUnspecified)

	proof := make([]byte, 65)
	copy(proof[:32], claimKey.Bytes())

	ftx := &types.FrameTx{
		ChainID: uint256.NewInt(1337),
		Nonce:   0,
		Sender:  pqAcct,
		Fees: types.Fees{
			MaxFee:               uint256.NewInt(500_000_000),
			MaxPriorityFeePerGas: uint256.NewInt(2),
		},
		Frames: []types.Frame{
			{Mode: types.ModeProof, Target: &verifierAddr, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int), Data: proof},
			{Mode: types.ModeVerify, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			{Mode: types.ModeVerify, Target: &paymaster, Flags: types.ApprovePayment, GasLimits: types.Limits{Execution: 80_000}, Value: new(uint256.Int)},
			{Mode: types.ModeSender, Target: &looper, GasLimits: types.Limits{Execution: 15_000_000}, Value: new(uint256.Int)},
		},
	}

	// 1. Happy path skips 15M-gas SENDER loop, identifies paymaster, and records exact read set (oracle + slot 5)!
	pres, err := vm.ExecuteFramePrefix(evm, ftx, precompiles, vm.FrameExecConfig{MaxPrefixGas: 500_000})
	if err != nil {
		t.Fatalf("ExecuteFramePrefix failed: %v", err)
	}
	if pres.Payer != paymaster {
		t.Fatalf("prefix payer = %s, want %s", pres.Payer, paymaster)
	}
	if pres.MaxCost.Sign() <= 0 || pres.PrefixGasUsed > 180_000 {
		t.Fatalf("unexpected prefix result: %+v", pres)
	}
	if !slices.Contains(pres.ReadAccounts, oracle) {
		t.Fatalf("ReadAccounts missing cross-contract oracle %s: %v", oracle, pres.ReadAccounts)
	}
	if !slices.Contains(pres.ReadSlots[oracle], oracleSlot) {
		t.Fatalf("ReadSlots[%s] missing slot 5: %v", oracle, pres.ReadSlots[oracle])
	}
	if db.GetNonce(pqAcct) != 0 || db.GetBalance(paymaster).Uint64() != 1_000_000_000 {
		t.Fatalf("ExecuteFramePrefix leaked state: nonce=%d paymasterBal=%s", db.GetNonce(pqAcct), db.GetBalance(paymaster))
	}

	// 2. Queued future nonce gap >= 2 with ExpectedNonce skips SetNonce (never panics on strict sequential StateDB!).
	futureTx := *ftx
	futureTx.Nonce = 2
	exp := uint64(2)
	strictEVM := vm.NewEVM(evm.Context, &strictNonceStateDB{StateDB: db, pds: db, t: t}, evm.ChainConfig(), vm.Config{})
	if _, err := vm.ExecuteFramePrefix(strictEVM, &futureTx, precompiles, vm.FrameExecConfig{
		MaxPrefixGas:  500_000,
		ExpectedNonce: &exp,
	}); err != nil {
		t.Fatalf("ExecuteFramePrefix with ExpectedNonce=2 failed: %v", err)
	}

	// 3. Prefix gas cap enforced
	if _, err := vm.ExecuteFramePrefix(evm, ftx, precompiles, vm.FrameExecConfig{MaxPrefixGas: 100_000}); !errors.Is(err, vm.ErrFrameTxInvalidExecution) {
		t.Fatalf("expected ErrFrameTxInvalidExecution on prefix gas cap, got %v", err)
	}

	// 4. VERIFY placed after SENDER rejected with ErrFrameTxInvalidOrdering
	badOrder := *ftx
	badOrder.Frames = append(slices.Clone(ftx.Frames), types.Frame{
		Mode: types.ModeVerify, Target: &paymaster, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int),
	})
	if _, err := vm.ExecuteFramePrefix(evm, &badOrder, precompiles, vm.FrameExecConfig{}); !errors.Is(err, vm.ErrFrameTxInvalidOrdering) {
		t.Fatalf("expected ErrFrameTxInvalidOrdering, got %v", err)
	}

	// 5. Prefix missing payment approval rejected with ErrFrameTxNotApproved
	noPay := *ftx
	noPay.Frames = []types.Frame{ftx.Frames[0], ftx.Frames[1]}
	if _, err := vm.ExecuteFramePrefix(evm, &noPay, precompiles, vm.FrameExecConfig{}); !errors.Is(err, vm.ErrFrameTxNotApproved) {
		t.Fatalf("expected ErrFrameTxNotApproved, got %v", err)
	}

	// 6. Cancelled EVM fails with distinct ErrFrameTxCancelled
	evm.Cancel()
	if _, err := vm.ExecuteFramePrefix(evm, ftx, precompiles, vm.FrameExecConfig{}); !errors.Is(err, vm.ErrFrameTxCancelled) {
		t.Fatalf("expected ErrFrameTxCancelled, got %v", err)
	}
}

func TestFrameTxWirePricingLimitsAndSafety(t *testing.T) {
	// 1. State-aware floor gas (IIP-64 §8.1 / Round 2 P2-1):
	//    64 gas/B ONLY for 0x81a1 and CanonicalPQProofVerifierAdapterCodeHash;
	//    250 gas/B for arbitrary user PROOF verifiers and all non-PROOF frames!
	data := bytes.Repeat([]byte{0xaa}, 1000)
	secpV := params.Secp256k1VerifierAddress
	adapterAddr := common.HexToAddress("0xAD01")
	customAddr := common.HexToAddress("0xBEEF01")
	getCodeHash := func(a common.Address) common.Hash {
		if a == adapterAddr {
			return types.CanonicalPQProofVerifierAdapterCodeHash
		}
		return crypto.Keccak256Hash([]byte{byte(vm.STOP)})
	}

	pfSecp := types.Frame{Mode: types.ModeProof, Target: &secpV, Value: new(uint256.Int), Data: data}
	pfAdapter := types.Frame{Mode: types.ModeProof, Target: &adapterAddr, Value: new(uint256.Int), Data: data}
	pfCustom := types.Frame{Mode: types.ModeProof, Target: &customAddr, Value: new(uint256.Int), Data: data}
	sf := types.Frame{Mode: types.ModeSender, Value: new(uint256.Int), Data: data}

	pfSecpBytes, _ := rlp.EncodeToBytes(&pfSecp)
	pfAdapterBytes, _ := rlp.EncodeToBytes(&pfAdapter)
	pfCustomBytes, _ := rlp.EncodeToBytes(&pfCustom)
	sfBytes, _ := rlp.EncodeToBytes(&sf)

	wantSecp := params.FrameTxIntrinsicGas + uint64(len(pfSecpBytes))*params.FrameTxFloorGasPerByte
	wantAdapter := params.FrameTxIntrinsicGas + uint64(len(pfAdapterBytes))*params.FrameTxFloorGasPerByte
	wantCustom := params.FrameTxIntrinsicGas + uint64(len(pfCustomBytes))*params.FrameTxNonProofFloorGasPerByte
	wantSender := params.FrameTxIntrinsicGas + uint64(len(sfBytes))*params.FrameTxNonProofFloorGasPerByte

	if got, err := types.FrameTxFloorGasForState([]types.Frame{pfSecp}, common.Address{}, getCodeHash); err != nil || got != wantSecp {
		t.Fatalf("0x81a1 PROOF floor = %d (err=%v), want %d", got, err, wantSecp)
	}
	if got, err := types.FrameTxFloorGasForState([]types.Frame{pfAdapter}, common.Address{}, getCodeHash); err != nil || got != wantAdapter {
		t.Fatalf("canonical adapter PROOF floor = %d (err=%v), want %d", got, err, wantAdapter)
	}
	if got, err := types.FrameTxFloorGasForState([]types.Frame{pfCustom}, common.Address{}, getCodeHash); err != nil || got != wantCustom {
		t.Fatalf("custom STOP verifier PROOF floor = %d (err=%v), want %d (250 gas/B)", got, err, wantCustom)
	}
	if got, err := types.FrameTxFloorGasForState([]types.Frame{sf}, common.Address{}, getCodeHash); err != nil || got != wantSender {
		t.Fatalf("ModeSender floor = %d (err=%v), want %d", got, err, wantSender)
	}

	// End-to-end ExecuteFrameTx verification: STOP verifier pays 250 gas/B (and 70 KB payload exceeds MaxTxGas!).
	db := newTestBogotaStateDB(t)
	evm, rules := newTestBogotaEVM(db, true)
	db.SetCode(customAddr, []byte{byte(vm.STOP)}, tracing.CodeChangeUnspecified)
	pqAcct := common.HexToAddress("0xcafe77")
	claimKey := crypto.Keccak256Hash([]byte("floor-key"))
	db.SetCode(pqAcct, makeHasClaimAccountCode(customAddr, claimKey, 3), tracing.CodeChangeUnspecified)
	db.AddBalance(pqAcct, uint256.NewInt(1_000_000_000_000), tracing.BalanceChangeUnspecified)

	smallProof := make([]byte, 2000)
	copy(smallProof[:32], claimKey.Bytes())
	smallTx := &types.FrameTx{
		ChainID: uint256.NewInt(1337),
		Nonce:   0,
		Sender:  pqAcct,
		Fees:    types.Fees{MaxFee: uint256.NewInt(100_000_000), MaxPriorityFeePerGas: uint256.NewInt(1)},
		Frames: []types.Frame{
			{Mode: types.ModeProof, Target: &customAddr, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int), Data: smallProof},
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
		},
	}
	res, err := vm.ExecuteFrameTx(evm, smallTx, vm.ActivePrecompiles(rules), vm.FrameExecConfig{})
	if err != nil {
		t.Fatalf("STOP verifier 2KB tx failed: %v", err)
	}
	if res.UsedGas < 2000*params.FrameTxNonProofFloorGasPerByte {
		t.Fatalf("STOP verifier UsedGas = %d, must be >= 250 gas/B (%d)", res.UsedGas, 2000*params.FrameTxNonProofFloorGasPerByte)
	}
	hugeProof := make([]byte, 70_000)
	copy(hugeProof[:32], claimKey.Bytes())
	hugeTx := &types.FrameTx{
		ChainID: uint256.NewInt(1337),
		Nonce:   1,
		Sender:  pqAcct,
		Fees:    types.Fees{MaxFee: uint256.NewInt(1_000_000_000), MaxPriorityFeePerGas: uint256.NewInt(1)},
		Frames: []types.Frame{
			{Mode: types.ModeProof, Target: &customAddr, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int), Data: hugeProof},
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
		},
	}
	if _, err := vm.ExecuteFrameTx(evm, hugeTx, vm.ActivePrecompiles(rules), vm.FrameExecConfig{}); !errors.Is(err, types.ErrFrameTxInvalidFormat) {
		t.Fatalf("70KB STOP verifier tx must exceed MaxTxGas at 250 gas/B; got %v", err)
	}

	// 2. ValidateStatic rejects zero sender and non-zero state gas
	zeroSender := &types.FrameTx{
		ChainID: uint256.NewInt(1337),
		Fees:    types.Fees{MaxFee: uint256.NewInt(100), MaxPriorityFeePerGas: new(uint256.Int)},
		Frames:  []types.Frame{{Mode: types.ModeDefault, Value: new(uint256.Int)}},
	}
	if err := zeroSender.ValidateStatic(); err == nil {
		t.Fatal("zero-address sender must be rejected")
	}
	nonzeroState := &types.FrameTx{
		ChainID: uint256.NewInt(1337),
		Sender:  common.HexToAddress("0x1234"),
		Fees:    types.Fees{MaxFee: uint256.NewInt(100), MaxPriorityFeePerGas: new(uint256.Int)},
		Frames:  []types.Frame{{Mode: types.ModeDefault, GasLimits: types.Limits{State: 1}, Value: new(uint256.Int)}},
	}
	if err := nonzeroState.ValidateStatic(); err == nil {
		t.Fatal("non-zero frame state gas must be rejected before EIP-8037")
	}

	// 3. Streaming DecodeRLP rejects >64 frames
	tooMany := &types.FrameTx{
		ChainID: uint256.NewInt(1337),
		Sender:  common.HexToAddress("0x1234"),
		Fees:    types.Fees{MaxFee: uint256.NewInt(100), MaxPriorityFeePerGas: new(uint256.Int)},
		Frames:  make([]types.Frame, params.FrameTxMaxFrames+1),
	}
	for i := range tooMany.Frames {
		tooMany.Frames[i].Value = new(uint256.Int)
	}
	raw, err := rlp.EncodeToBytes(tooMany)
	if err != nil {
		t.Fatalf("encode 65 frames: %v", err)
	}
	var decoded types.Transaction
	if err := decoded.UnmarshalBinary(append([]byte{types.FrameTxType}, raw...)); err == nil {
		t.Fatal("DecodeRLP must reject >64 frames")
	}

	// 4. types.Sender returns ErrTxTypeNotSupported pre-Bogota and ErrFrameTxNoOuterSender post-Bogota
	ftx := types.NewTx(&types.FrameTx{
		ChainID: uint256.NewInt(1337),
		Sender:  common.HexToAddress("0x1234"),
		Fees:    types.Fees{MaxFee: uint256.NewInt(100), MaxPriorityFeePerGas: new(uint256.Int)},
		Frames:  []types.Frame{{Mode: types.ModeDefault, Value: new(uint256.Int)}},
	})
	if _, err := types.Sender(types.NewPragueSigner(big.NewInt(1337)), ftx); !errors.Is(err, types.ErrTxTypeNotSupported) {
		t.Fatalf("types.Sender(Prague, FrameTx) = %v, want ErrTxTypeNotSupported", err)
	}
	if _, err := types.Sender(types.NewBogotaSigner(big.NewInt(1337)), ftx); !errors.Is(err, types.ErrFrameTxNoOuterSender) {
		t.Fatalf("types.Sender(Bogota, FrameTx) = %v, want ErrFrameTxNoOuterSender", err)
	}

	// 5. 0x81a1 Secp256k1VerifierAddress must NOT be in ActivePrecompiles(Bogota)
	if slices.Contains(vm.ActivePrecompiles(rules), params.Secp256k1VerifierAddress) {
		t.Fatal("0x81a1 must not be pre-warmed in ActivePrecompiles(Bogota)")
	}
}
