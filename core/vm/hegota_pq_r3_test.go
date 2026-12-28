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
	"reflect"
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

func newR3StateDB(t *testing.T) *state.StateDB {
	t.Helper()
	db := state.NewDatabaseForTesting()
	sdb, err := state.New(types.EmptyRootHash, db)
	if err != nil {
		t.Fatal(err)
	}
	return sdb
}

func newR3BogotaOnlyConfig() *params.ChainConfig {
	cfg := *params.AllDevChainProtocolChanges
	zero := uint64(0)
	cfg.PragueTime = &zero
	cfg.OsakaTime = nil
	cfg.AmsterdamTime = nil
	cfg.BogotaTime = &zero
	return &cfg
}

func newR3EVM(cfg *params.ChainConfig, sdb StateDB, baseFee *big.Int) (*EVM, params.Rules) {
	if baseFee == nil {
		baseFee = big.NewInt(10)
	}
	bctx := BlockContext{
		CanTransfer: func(db StateDB, addr common.Address, amount *uint256.Int) bool {
			return db.GetBalance(addr).Cmp(amount) >= 0
		},
		Transfer: func(db StateDB, sender, recipient common.Address, amount *uint256.Int, _ *params.Rules) {
			db.SubBalance(sender, amount, tracing.BalanceChangeTransfer)
			db.AddBalance(recipient, amount, tracing.BalanceChangeTransfer)
		},
		GetHash:     func(n uint64) common.Hash { return common.BigToHash(new(big.Int).SetUint64(n)) },
		BlockNumber: big.NewInt(100),
		Time:        1_700_000_000,
		Difficulty:  big.NewInt(1),
		Random:      &common.Hash{0xaa},
		BaseFee:     baseFee,
		BlobBaseFee: big.NewInt(1),
		Coinbase:    common.HexToAddress("0xbeef"),
		GasLimit:    30_000_000,
	}
	evm := NewEVM(bctx, sdb, cfg, Config{})
	rules := cfg.Rules(bctx.BlockNumber, true, bctx.Time)
	return evm, rules
}

// makeApproveCode returns bytecode that runs prefixOps, then APPROVE(scope, 0, 0).
func makeApproveCode(prefixOps []byte, scope byte) []byte {
	code := append([]byte(nil), prefixOps...)
	code = append(code,
		byte(PUSH1), scope,
		byte(PUSH1), 0x00,
		byte(PUSH1), 0x00,
		byte(APPROVE),
	)
	return code
}

func signSecp256k1ProofFrame(t *testing.T, tx *types.FrameTx, keyHex string) (common.Address, types.Frame) {
	t.Helper()
	priv, err := crypto.HexToECDSA(keyHex)
	if err != nil {
		t.Fatal(err)
	}
	addr := crypto.PubkeyToAddress(priv.PublicKey)
	verifier := params.Secp256k1VerifierAddress
	// Build placeholder proof frame first so SigHash commits to the elided claim + proof length (65).
	claim := make([]byte, 64+65)
	copy(claim[12:32], addr.Bytes())
	// msg = zero -> Substituted with SigHash.
	frame := types.Frame{
		Mode:      types.ModeProof,
		Target:    &verifier,
		GasLimits: types.Limits{Execution: 10_000},
		Value:     new(uint256.Int),
		Data:      claim,
	}
	txCopy := *tx
	txCopy.Frames = append([]types.Frame{frame}, tx.Frames...)
	sigHash := txCopy.SigHash()
	sig, err := crypto.Sign(sigHash.Bytes(), priv)
	if err != nil {
		t.Fatal(err)
	}
	// Protocol secp256k1 verifier expects [v(1) || r(32) || s(32)] or [r(32) || s(32) || v(1)] — check protocol verifier!
	// Wait: let's match verifySecp256k1 in core/vm/protocol_verifiers.go: yParity(1) || r(32) || s(32) or r||s||v?
	// We check in helper below via LookupProtocolVerifier.
	data := make([]byte, 64+65)
	copy(data[12:32], addr.Bytes())
	copy(data[64:129], sig)
	frame.Data = data
	// Verify format matches protocol verifier; if not, swap v to front.
	proto, ok := LookupProtocolVerifier(params.Rules{IsBogota: true}, verifier)
	if !ok {
		t.Fatal("missing secp256k1 protocol verifier")
	}
	if !proto.Verify(frame.VerifierInput(sigHash)) {
		data2 := make([]byte, 64+65)
		copy(data2[12:32], addr.Bytes())
		data2[64] = sig[64]
		copy(data2[65:97], sig[0:32])
		copy(data2[97:129], sig[32:64])
		frame.Data = data2
		if !proto.Verify(frame.VerifierInput(sigHash)) {
			t.Fatal("failed to construct valid secp256k1 proof frame")
		}
	}
	return addr, frame
}

// TestBogotaOnlyRuleParityFromPrague asserts the EXACT opcode and precompile
// delta between Prague and Bogota-only (Prague+Bogota without Osaka/Amsterdam),
// guaranteeing no Osaka or Amsterdam opcodes, gas repricings, or precompiles leak.
func TestBogotaOnlyRuleParityFromPrague(t *testing.T) {
	pragueCfg := *params.AllDevChainProtocolChanges
	zero := uint64(0)
	pragueCfg.PragueTime = &zero
	pragueCfg.OsakaTime = nil
	pragueCfg.AmsterdamTime = nil
	pragueCfg.BogotaTime = nil

	bogotaOnlyCfg := newR3BogotaOnlyConfig()

	sdb := newR3StateDB(t)
	pragueEVM, pragueRules := newR3EVM(&pragueCfg, sdb, big.NewInt(1))
	bogotaEVM, bogotaRules := newR3EVM(bogotaOnlyCfg, sdb, big.NewInt(1))

	if !bogotaRules.IsPrague || !bogotaRules.IsBogota || bogotaRules.IsOsaka || bogotaRules.IsAmsterdam {
		t.Fatalf("unexpected Bogota-only rules: Prague=%v Bogota=%v Osaka=%v Amsterdam=%v",
			bogotaRules.IsPrague, bogotaRules.IsBogota, bogotaRules.IsOsaka, bogotaRules.IsAmsterdam)
	}

	// 1. Exact opcode delta: ONLY EIP-7851 + EIP-8141 opcodes may differ from Prague.
	expectedChanged := map[OpCode]bool{
		SETSELFDELEGATE: true,
		APPROVE:         true,
		TXPARAM:         true,
		FRAMEDATALOAD:   true,
		FRAMEDATACOPY:   true,
		FRAMEPARAM:      true,
		HASCLAIM:        true,
	}
	for i := 0; i < 256; i++ {
		op := OpCode(i)
		pOp := pragueEVM.table[op]
		bOp := bogotaEVM.table[op]

		sameExec := reflect.ValueOf(pOp.execute).Pointer() == reflect.ValueOf(bOp.execute).Pointer()
		sameConst := pOp.constantGas == bOp.constantGas
		sameDyn := (pOp.dynamicGas == nil && bOp.dynamicGas == nil) ||
			(pOp.dynamicGas != nil && bOp.dynamicGas != nil &&
				reflect.ValueOf(pOp.dynamicGas).Pointer() == reflect.ValueOf(bOp.dynamicGas).Pointer())
		sameStack := pOp.minStack == bOp.minStack && pOp.maxStack == bOp.maxStack
		sameMem := (pOp.memorySize == nil && bOp.memorySize == nil) ||
			(pOp.memorySize != nil && bOp.memorySize != nil &&
				reflect.ValueOf(pOp.memorySize).Pointer() == reflect.ValueOf(bOp.memorySize).Pointer())
		identical := sameExec && sameConst && sameDyn && sameStack && sameMem

		if expectedChanged[op] {
			if identical {
				t.Errorf("opcode %s (%#x) expected to differ from Prague in Bogota-only", op, i)
			}
			if bOp.undefined {
				t.Errorf("opcode %s (%#x) must be defined in Bogota-only", op, i)
			}
		} else if !identical {
			t.Errorf("opcode %s (%#x) unexpectedly diverged from Prague in Bogota-only (exec=%v const=%d/%d dyn=%v stack=%v mem=%v)",
				op, i, sameExec, pOp.constantGas, bOp.constantGas, sameDyn, sameStack, sameMem)
		}
	}
	// Explicitly assert Osaka/Amsterdam opcodes remain undefined in Bogota-only.
	for _, forbidden := range []OpCode{CLZ, SLOTNUM, DUPN, SWAPN, EXCHANGE} {
		if !bogotaEVM.table[forbidden].undefined {
			t.Errorf("Osaka/Amsterdam opcode %s (%#x) leaked into Bogota-only", forbidden, byte(forbidden))
		}
	}

	// 2. Exact precompile delta: ONLY 0x01 (replaced with ecrecover8151) and
	// 0x81a1 (added as claimOnly) may differ from Prague. Osaka 0x100 must NOT leak.
	praguePre := ActivePrecompiledContracts(pragueRules)
	bogotaPre := ActivePrecompiledContracts(bogotaRules)

	if len(bogotaPre) != len(praguePre)+1 {
		t.Fatalf("Bogota-only precompile count = %d, want %d (Prague + 0x81a1)", len(bogotaPre), len(praguePre)+1)
	}
	osakaP256 := common.BytesToAddress([]byte{0x01, 0x00})
	if _, leaked := bogotaPre[osakaP256]; leaked {
		t.Fatalf("Osaka P256 precompile (0x100) leaked into Bogota-only")
	}
	for addr, p := range bogotaPre {
		switch addr {
		case common.BytesToAddress([]byte{0x01}):
			if _, ok := p.(*ecrecover8151); !ok {
				t.Fatalf("0x01 in Bogota-only is %T, want *ecrecover8151", p)
			}
		case params.Secp256k1VerifierAddress:
			if _, ok := p.(claimOnly); !ok {
				t.Fatalf("0x81a1 in Bogota-only is %T, want claimOnly", p)
			}
		default:
			orig, exists := praguePre[addr]
			if !exists {
				t.Fatalf("unexpected extra precompile %s in Bogota-only", addr.Hex())
			}
			if reflect.TypeOf(p) != reflect.TypeOf(orig) {
				t.Fatalf("precompile %s changed type %T -> %T in Bogota-only", addr.Hex(), orig, p)
			}
		}
	}
	// ActivePrecompiles address list parity: 0x81a1 is a protocol PROOF verifier
	// (not a pre-warmed EIP-2929 precompile), so ActivePrecompiles(BogotaOnly)
	// must match ActivePrecompiles(Prague) exactly and exclude Osaka 0x100.
	pragueAddrs := ActivePrecompiles(pragueRules)
	bogotaAddrs := ActivePrecompiles(bogotaRules)
	if len(bogotaAddrs) != len(pragueAddrs) {
		t.Fatalf("ActivePrecompiles(BogotaOnly) mismatch: len=%d, want Prague len=%d", len(bogotaAddrs), len(pragueAddrs))
	}
	for _, a := range pragueAddrs {
		if !slices.Contains(bogotaAddrs, a) {
			t.Fatalf("ActivePrecompiles(BogotaOnly) missing Prague precompile %s", a.Hex())
		}
	}
	if slices.Contains(bogotaAddrs, params.Secp256k1VerifierAddress) {
		t.Fatalf("ActivePrecompiles(BogotaOnly) must not pre-warm protocol verifier 0x81a1")
	}
	if slices.Contains(bogotaAddrs, osakaP256) {
		t.Fatalf("ActivePrecompiles(BogotaOnly) unexpectedly contains Osaka 0x100")
	}
}

// TestRejectDelegatedLockTargets verifies P2-1: both SETSELFDELEGATE and
// SET_DELEGATE reject targets whose code is an EIP-7702 (0xef0100) or EIP-7851
// (0xef0101) delegation indicator.
func TestRejectDelegatedLockTargets(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()
	realImpl := common.HexToAddress("0x0000000000000000000000000000000000001001")
	del7702 := common.HexToAddress("0x0000000000000000000000000000000000002001")
	del7851 := common.HexToAddress("0x0000000000000000000000000000000000002002")

	// Path 1: SETSELFDELEGATE opcode
	setDelOp := []byte{byte(PUSH1), 0x00, byte(CALLDATALOAD), byte(SETSELFDELEGATE)}
	for _, tc := range []struct {
		name   string
		target common.Address
		code   []byte
	}{
		{"7702_delegated_target", del7702, types.AddressToDelegation(realImpl)},
		{"7851_delegated_target", del7851, types.AddressToEIP7851Delegation(realImpl)},
	} {
		t.Run("SETSELFDELEGATE/"+tc.name, func(t *testing.T) {
			sdb := newR3StateDB(t)
			acct := common.HexToAddress("0x000000000000000000000000000000000000a001")
			sdb.CreateAccount(realImpl)
			sdb.SetCode(realImpl, setDelOp, tracing.CodeChangeUnspecified)
			sdb.CreateAccount(acct)
			sdb.SetCode(acct, types.AddressToDelegation(realImpl), tracing.CodeChangeUnspecified)
			sdb.CreateAccount(tc.target)
			sdb.SetCode(tc.target, tc.code, tracing.CodeChangeUnspecified)

			evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
			sdb.Prepare(rules, acct, evm.Context.Coinbase, &acct, ActivePrecompiles(rules), nil)
			_, _, err := evm.Call(common.HexToAddress("0x9999"), acct, common.LeftPadBytes(tc.target.Bytes(), 32), NewGasBudget(100_000, 0), uint256.NewInt(0))
			if !errors.Is(err, ErrSelfDelegateInvalidTarget) {
				t.Fatalf("SETSELFDELEGATE to %s: err = %v, want ErrSelfDelegateInvalidTarget", tc.name, err)
			}
		})
	}

	// Path 2: SET_DELEGATE default code frame
	const keyHex = "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d"
	for _, tc := range []struct {
		name   string
		target common.Address
		code   []byte
	}{
		{"7702_delegated_target", del7702, types.AddressToDelegation(realImpl)},
		{"7851_delegated_target", del7851, types.AddressToEIP7851Delegation(realImpl)},
	} {
		t.Run("SET_DELEGATE/"+tc.name, func(t *testing.T) {
			sdb := newR3StateDB(t)
			sdb.CreateAccount(realImpl)
			sdb.SetCode(realImpl, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
			sdb.CreateAccount(tc.target)
			sdb.SetCode(tc.target, tc.code, tracing.CodeChangeUnspecified)

			data := append(bytes.Clone(types.FrameTxSetDelegateSelector), tc.target.Bytes()...)
			baseTx := &types.FrameTx{
				ChainID: uint256.MustFromBig(cfg.ChainID),
				Fees: types.Fees{
					MaxFee:               uint256.NewInt(1e15),
					MaxPriorityFeePerGas: uint256.NewInt(0),
				},
				Frames: []types.Frame{
					{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
					{Mode: types.ModeSender, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int), Data: data},
				},
			}
			sender, proofFrame := signSecp256k1ProofFrame(t, baseTx, keyHex)
			baseTx.Sender = sender
			baseTx.Frames = append([]types.Frame{proofFrame}, baseTx.Frames...)
			// Re-sign with exact Sender populated!
			sender, proofFrame = signSecp256k1ProofFrame(t, &types.FrameTx{
				ChainID: baseTx.ChainID,
				Sender:  sender,
				Fees:    baseTx.Fees,
				Frames:  baseTx.Frames[1:],
			}, keyHex)
			baseTx.Frames[0] = proofFrame

			sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
			evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
			res, err := ExecuteFrameTx(evm, baseTx, ActivePrecompiles(rules), FrameExecConfig{})
			if err != nil {
				t.Fatalf("ExecuteFrameTx unexpected error: %v", err)
			}
			if res.FrameReceipts[2].Status != FrameStatusFailed {
				t.Fatalf("SET_DELEGATE to %s succeeded; expected FrameStatusFailed", tc.name)
			}
			if len(sdb.GetCode(sender)) != 0 {
				t.Fatalf("sender code mutated despite delegated target rejection")
			}
		})
	}
}

// TestUnifiedLockGasAndSetDelegateZeroRevert verifies P2-3: unified EIP-2929
// cold/warm target access gas (2,600 cold / 100 warm) + 9,000 write gas on both
// lock paths, and SET_DELEGATE zero-address revert (not halt).
func TestUnifiedLockGasAndSetDelegateZeroRevert(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()
	impl1 := common.HexToAddress("0x0000000000000000000000000000000000001010")
	impl2 := common.HexToAddress("0x0000000000000000000000000000000000001020")

	// 1. SETSELFDELEGATE exact gas:
	// Bytecode: PUSH20 target (3 gas); SETSELFDELEGATE (100 + 2500 cold + 9000 write = 11,600 cold / 9,100 warm).
	t.Run("SETSELFDELEGATE_ColdAndWarmGas", func(t *testing.T) {
		code := append([]byte{byte(PUSH20)}, impl2.Bytes()...)
		code = append(code, byte(SETSELFDELEGATE))

		// Cold target
		sdb := newR3StateDB(t)
		acct := common.HexToAddress("0x000000000000000000000000000000000000a101")
		sdb.CreateAccount(impl1)
		sdb.SetCode(impl1, code, tracing.CodeChangeUnspecified)
		sdb.CreateAccount(impl2)
		sdb.SetCode(impl2, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
		sdb.CreateAccount(acct)
		sdb.SetCode(acct, types.AddressToDelegation(impl1), tracing.CodeChangeUnspecified)

		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		sdb.Prepare(rules, acct, evm.Context.Coinbase, &acct, ActivePrecompiles(rules), nil)
		const startGas = 100_000
		_, remCold, err := evm.Call(common.HexToAddress("0x9999"), acct, nil, NewGasBudget(startGas, 0), uint256.NewInt(0))
		if err != nil {
			t.Fatalf("cold SETSELFDELEGATE failed: %v", err)
		}
		usedCold := startGas - remCold.ExecutionGas
		// PUSH20 (3) + WarmStorageReadCostEIP2929 (100) + Cold-Warm (2500) + SetSelfDelegateWriteGas (9000) = 11603
		if usedCold != 3+params.ColdAccountAccessCostEIP2929+params.SetSelfDelegateWriteGas {
			t.Fatalf("cold SETSELFDELEGATE gas = %d, want %d", usedCold, 3+params.ColdAccountAccessCostEIP2929+params.SetSelfDelegateWriteGas)
		}

		// Warm target
		sdb2 := newR3StateDB(t)
		sdb2.CreateAccount(impl1)
		sdb2.SetCode(impl1, code, tracing.CodeChangeUnspecified)
		sdb2.CreateAccount(impl2)
		sdb2.SetCode(impl2, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
		sdb2.CreateAccount(acct)
		sdb2.SetCode(acct, types.AddressToDelegation(impl1), tracing.CodeChangeUnspecified)

		evm2, rules2 := newR3EVM(cfg, sdb2, big.NewInt(1))
		sdb2.Prepare(rules2, acct, evm2.Context.Coinbase, &acct, ActivePrecompiles(rules2), nil)
		sdb2.AddAddressToAccessList(impl2)
		_, remWarm, err := evm2.Call(common.HexToAddress("0x9999"), acct, nil, NewGasBudget(startGas, 0), uint256.NewInt(0))
		if err != nil {
			t.Fatalf("warm SETSELFDELEGATE failed: %v", err)
		}
		usedWarm := startGas - remWarm.ExecutionGas
		// PUSH20 (3) + WarmStorageReadCostEIP2929 (100) + SetSelfDelegateWriteGas (9000) = 9103
		if usedWarm != 3+params.WarmStorageReadCostEIP2929+params.SetSelfDelegateWriteGas {
			t.Fatalf("warm SETSELFDELEGATE gas = %d, want %d", usedWarm, 3+params.WarmStorageReadCostEIP2929+params.SetSelfDelegateWriteGas)
		}
		if usedCold-usedWarm != params.ColdAccountAccessCostEIP2929-params.WarmStorageReadCostEIP2929 {
			t.Fatalf("cold-warm delta = %d, want %d", usedCold-usedWarm, params.ColdAccountAccessCostEIP2929-params.WarmStorageReadCostEIP2929)
		}
	})

	// 2. SET_DELEGATE exact gas (cold vs warm) + zero address revert (preserving gas)
	const keyHex = "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d"
	buildSetDelegateTx := func(t *testing.T, extraPreFrame *types.Frame, delegate common.Address, frameGas uint64) (*types.FrameTx, common.Address) {
		t.Helper()
		priv, _ := crypto.HexToECDSA(keyHex)
		sender := crypto.PubkeyToAddress(priv.PublicKey)
		data := append(bytes.Clone(types.FrameTxSetDelegateSelector), delegate.Bytes()...)
		frames := []types.Frame{
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
		}
		if extraPreFrame != nil {
			frames = append(frames, *extraPreFrame)
		}
		frames = append(frames, types.Frame{
			Mode:      types.ModeSender,
			GasLimits: types.Limits{Execution: frameGas},
			Value:     new(uint256.Int),
			Data:      data,
		})
		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  sender,
			Fees: types.Fees{
				MaxFee:               uint256.NewInt(1e15),
				MaxPriorityFeePerGas: uint256.NewInt(0),
			},
			Frames: frames,
		}
		_, proof := signSecp256k1ProofFrame(t, ftx, keyHex)
		ftx.Frames = append([]types.Frame{proof}, ftx.Frames...)
		return ftx, sender
	}

	t.Run("SET_DELEGATE_ColdAndWarmGas", func(t *testing.T) {
		// Cold target: 100 (warm sender) + 2600 (cold target) + 9000 (write) = 11,700
		sdb := newR3StateDB(t)
		sdb.CreateAccount(impl2)
		sdb.SetCode(impl2, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
		ftx, sender := buildSetDelegateTx(t, nil, impl2, 50_000)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		res, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("cold SET_DELEGATE failed: %v", err)
		}
		wantCold := params.WarmAccountAccessBogota + params.ColdAccountAccessCostEIP2929 + params.SetSelfDelegateWriteGas
		if res.FrameReceipts[2].Status != FrameStatusSuccess || res.FrameReceipts[2].GasUsed != wantCold {
			t.Fatalf("cold SET_DELEGATE receipt = %+v, want status=1 gasUsed=%d", res.FrameReceipts[2], wantCold)
		}

		// Warm target: preceding DEFAULT frame touches impl2 so it is warm in access list.
		// 100 (warm sender) + 100 (warm target) + 9000 (write) = 9,200
		sdb2 := newR3StateDB(t)
		sdb2.CreateAccount(impl2)
		sdb2.SetCode(impl2, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
		warmFrame := types.Frame{
			Mode:      types.ModeDefault,
			Target:    &impl2,
			GasLimits: types.Limits{Execution: 10_000},
			Value:     new(uint256.Int),
		}
		ftx2, sender2 := buildSetDelegateTx(t, &warmFrame, impl2, 50_000)
		sdb2.AddBalance(sender2, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		evm2, rules2 := newR3EVM(cfg, sdb2, big.NewInt(1))
		res2, err := ExecuteFrameTx(evm2, ftx2, ActivePrecompiles(rules2), FrameExecConfig{})
		if err != nil {
			t.Fatalf("warm SET_DELEGATE failed: %v", err)
		}
		wantWarm := params.WarmAccountAccessBogota + params.WarmStorageReadCostEIP2929 + params.SetSelfDelegateWriteGas
		if res2.FrameReceipts[3].Status != FrameStatusSuccess || res2.FrameReceipts[3].GasUsed != wantWarm {
			t.Fatalf("warm SET_DELEGATE receipt = %+v, want status=1 gasUsed=%d", res2.FrameReceipts[3], wantWarm)
		}
	})

	t.Run("SET_DELEGATE_ZeroAddressRevertsNotHalts", func(t *testing.T) {
		sdb := newR3StateDB(t)
		const frameGas = 50_000
		ftx, sender := buildSetDelegateTx(t, nil, common.Address{}, frameGas)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		res, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("SET_DELEGATE zero address unexpected tx err: %v", err)
		}
		r := res.FrameReceipts[2]
		if r.Status != FrameStatusFailed {
			t.Fatalf("expected FrameStatusFailed, got %d", r.Status)
		}
		if r.GasUsed != params.WarmAccountAccessBogota {
			t.Fatalf("SET_DELEGATE zero address GasUsed = %d, want %d (revert must preserve unused gas, not burn all %d)",
				r.GasUsed, params.WarmAccountAccessBogota, frameGas)
		}
	})
}

// TestFramePrefixReadsBlockEnvAndReadSets verifies P2-2 and P2-4 prefix checks:
// ReadsBlockEnv for all 9 block-env/GASPRICE opcodes (traced & untraced),
// ExpectedNonce validation (including P3-3 < stateNonce), state-dependent floor
// & MaxTxGas check, and balance/code read-set recording.
func TestFramePrefixReadsBlockEnvAndReadSets(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()
	sender := common.HexToAddress("0x000000000000000000000000000000000000b001")
	impl := common.HexToAddress("0x000000000000000000000000000000000000b002")
	watched := common.HexToAddress("0x000000000000000000000000000000000000b003")

	opCases := []struct {
		name string
		ops  []byte
		want bool
	}{
		{"none", []byte{byte(PUSH1), 0x01, byte(POP)}, false},
		{"TIMESTAMP", []byte{byte(TIMESTAMP), byte(POP)}, true},
		{"NUMBER", []byte{byte(NUMBER), byte(POP)}, true},
		{"BLOCKHASH", []byte{byte(PUSH1), 0x01, byte(BLOCKHASH), byte(POP)}, true},
		{"COINBASE", []byte{byte(COINBASE), byte(POP)}, true},
		{"PREVRANDAO", []byte{byte(PREVRANDAO), byte(POP)}, true},
		{"GASLIMIT", []byte{byte(GASLIMIT), byte(POP)}, true},
		{"BASEFEE", []byte{byte(BASEFEE), byte(POP)}, true},
		{"BLOBBASEFEE", []byte{byte(BLOBBASEFEE), byte(POP)}, true},
		{"GASPRICE", []byte{byte(GASPRICE), byte(POP)}, true},
	}

	for _, tc := range opCases {
		for _, forceTable := range []bool{false, true} {
			mode := "untraced"
			if forceTable {
				mode = "tableLoop"
			}
			t.Run("ReadsBlockEnv/"+tc.name+"/"+mode, func(t *testing.T) {
				sdb := newR3StateDB(t)
				sdb.CreateAccount(impl)
				sdb.SetCode(impl, makeApproveCode(tc.ops, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
				sdb.CreateAccount(sender)
				sdb.SetCode(sender, types.AddressToEIP7851Delegation(impl), tracing.CodeChangeUnspecified)
				sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

				ftx := &types.FrameTx{
					ChainID: uint256.MustFromBig(cfg.ChainID),
					Sender:  sender,
					Fees: types.Fees{
						MaxFee:               uint256.NewInt(1e15),
						MaxPriorityFeePerGas: uint256.NewInt(1),
					},
					Frames: []types.Frame{
						{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
					},
				}
				evm, rules := newR3EVM(cfg, sdb, big.NewInt(10))
				evm.forceTableLoop = forceTable
				res, err := ExecuteFramePrefix(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
				if err != nil {
					t.Fatalf("ExecuteFramePrefix failed: %v", err)
				}
				if res.ReadsBlockEnv != tc.want {
					t.Fatalf("%s (%s): ReadsBlockEnv = %v, want %v", tc.name, mode, res.ReadsBlockEnv, tc.want)
				}
			})
		}
	}

	// Balance and code read-set recording
	t.Run("ReadSetRecordsBalanceAndCode", func(t *testing.T) {
		ops := append([]byte{byte(PUSH20)}, watched.Bytes()...)
		ops = append(ops, byte(DUP1), byte(BALANCE), byte(POP), byte(EXTCODESIZE), byte(POP))
		sdb := newR3StateDB(t)
		sdb.CreateAccount(impl)
		sdb.SetCode(impl, makeApproveCode(ops, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
		sdb.CreateAccount(sender)
		sdb.SetCode(sender, types.AddressToEIP7851Delegation(impl), tracing.CodeChangeUnspecified)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		sdb.CreateAccount(watched)
		sdb.AddBalance(watched, uint256.NewInt(777), tracing.BalanceChangeUnspecified)
		sdb.SetCode(watched, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)

		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  sender,
			Fees: types.Fees{
				MaxFee:               uint256.NewInt(1e15),
				MaxPriorityFeePerGas: uint256.NewInt(0),
			},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			},
		}
		evm, rules := newR3EVM(cfg, sdb, big.NewInt(10))
		res, err := ExecuteFramePrefix(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("ExecuteFramePrefix failed: %v", err)
		}
		if !slices.Contains(res.ReadAccounts, watched) {
			t.Fatalf("ReadAccounts %v missing watched account %s", res.ReadAccounts, watched.Hex())
		}
	})

	// Nonce checks (mismatch & ExpectedNonce < stateNonce)
	t.Run("NonceChecks", func(t *testing.T) {
		sdb := newR3StateDB(t)
		sdb.CreateAccount(impl)
		sdb.SetCode(impl, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
		sdb.CreateAccount(sender)
		sdb.SetCode(sender, types.AddressToEIP7851Delegation(impl), tracing.CodeChangeUnspecified)
		sdb.SetNonce(sender, 5, tracing.NonceChangeUnspecified)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		ftx := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Nonce:   4,
			Sender:  sender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			},
		}
		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		// Mismatch against stateNonce=5
		if _, err := ExecuteFramePrefix(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{}); !errors.Is(err, ErrFrameTxNonceMismatch) || !errors.Is(err, ErrFrameTxInvalid) {
			t.Fatalf("nonce mismatch err = %v, want ErrFrameTxNonceMismatch & ErrFrameTxInvalid", err)
		}
		// P3-3: ExpectedNonce (4) < stateNonce (5) MUST be rejected!
		expLow := uint64(4)
		if _, err := ExecuteFramePrefix(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{ExpectedNonce: &expLow}); !errors.Is(err, ErrFrameTxNonceMismatch) || !errors.Is(err, ErrFrameTxInvalid) {
			t.Fatalf("ExpectedNonce < stateNonce err = %v, want ErrFrameTxNonceMismatch & ErrFrameTxInvalid", err)
		}
		// ExpectedNonce (7) > stateNonce (5) succeeds without mutating state nonce
		ftx.Nonce = 7
		expHigh := uint64(7)
		if _, err := ExecuteFramePrefix(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{ExpectedNonce: &expHigh}); err != nil {
			t.Fatalf("ExpectedNonce > stateNonce failed: %v", err)
		}
		if got := sdb.GetNonce(sender); got != 5 {
			t.Fatalf("state nonce mutated to %d, want 5", got)
		}
	})

	// State-dependent floor (250 gas/B vs 64 gas/B) and state-dependent MaxTxGas rejection
	t.Run("StateDependentFloorAndMaxTxGas", func(t *testing.T) {
		customVerifier := common.HexToAddress("0x000000000000000000000000000000000000c001")
		sdb := newR3StateDB(t)
		sdb.CreateAccount(customVerifier)
		sdb.SetCode(customVerifier, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)
		sdb.CreateAccount(impl)
		sdb.SetCode(impl, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
		sdb.CreateAccount(sender)
		sdb.SetCode(sender, types.AddressToEIP7851Delegation(impl), tracing.CodeChangeUnspecified)
		sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		// 1. Small payload: verify prefix MaxGas uses 250 gas/B (state-dependent), higher than stateless tx.Gas() (64 gas/B).
		smallData := make([]byte, 2048)
		smallData[0] = 1
		ftxSmall := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  sender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeProof, Target: &customVerifier, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int), Data: smallData},
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			},
		}
		evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
		res, err := ExecuteFramePrefix(evm, ftxSmall, ActivePrecompiles(rules), FrameExecConfig{})
		if err != nil {
			t.Fatalf("ExecuteFramePrefix small custom verifier failed: %v", err)
		}
		statelessGas := types.NewTx(ftxSmall).Gas()
		wantStateGas, _ := types.FrameTxMaxGasForState(ftxSmall.Frames, sender, sdb.GetCodeHash)
		if res.MaxGas != wantStateGas || res.MaxGas <= statelessGas {
			t.Fatalf("prefix MaxGas = %d, wantStateGas = %d, statelessGas = %d", res.MaxGas, wantStateGas, statelessGas)
		}

		// 2. Large payload (~70KB): passes stateless ValidateStatic at 64 gas/B (~4.5M < 16.77M),
		// but exceeds params.MaxTxGas (16,777,216) at 250 gas/B (~17.5M)!
		bigData := make([]byte, 70_000)
		bigData[0] = 1
		ftxBig := &types.FrameTx{
			ChainID: uint256.MustFromBig(cfg.ChainID),
			Sender:  sender,
			Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
			Frames: []types.Frame{
				{Mode: types.ModeProof, Target: &customVerifier, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int), Data: bigData},
				{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			},
		}
		if err := ftxBig.ValidateStatic(); err != nil {
			t.Fatalf("expected ftxBig to pass stateless ValidateStatic, got %v", err)
		}
		if _, err := ExecuteFramePrefix(evm, ftxBig, ActivePrecompiles(rules), FrameExecConfig{}); !errors.Is(err, ErrFrameTxInvalid) || !errors.Is(err, types.ErrFrameTxInvalidFormat) {
			t.Fatalf("ExecuteFramePrefix over state-dependent MaxTxGas err = %v, want ErrFrameTxInvalid & ErrFrameTxInvalidFormat", err)
		}
		if _, err := ExecuteFrameTx(evm, ftxBig, ActivePrecompiles(rules), FrameExecConfig{}); !errors.Is(err, ErrFrameTxInvalid) || !errors.Is(err, types.ErrFrameTxInvalidFormat) {
			t.Fatalf("ExecuteFrameTx over state-dependent MaxTxGas err = %v, want ErrFrameTxInvalid & ErrFrameTxInvalidFormat", err)
		}
	})
}

// TestAtomicBatchRollbackAndLogClearing verifies P2-4: a failed atomic batch
// reverts state mutations AND clears logs emitted by earlier frames in the batch,
// and skips any remaining frames in the batch.
func TestAtomicBatchRollbackAndLogClearing(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()
	sender := common.HexToAddress("0x000000000000000000000000000000000000d001")
	impl := common.HexToAddress("0x000000000000000000000000000000000000d002")
	writer := common.HexToAddress("0x000000000000000000000000000000000000d003")
	reverter := common.HexToAddress("0x000000000000000000000000000000000000d004")

	// writer: SSTORE(slot 1, 0x42); LOG1(topic 0xaa, 0, 0); STOP
	writerCode := []byte{
		byte(PUSH1), 0x42, byte(PUSH1), 0x01, byte(SSTORE),
		byte(PUSH1), 0xaa, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(LOG1),
		byte(STOP),
	}
	reverterCode := []byte{byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(REVERT)}

	sdb := newR3StateDB(t)
	txHash := common.HexToHash("0x123456")
	sdb.SetTxContext(txHash, 0, 0)
	sdb.CreateAccount(impl)
	sdb.SetCode(impl, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
	sdb.CreateAccount(sender)
	sdb.SetCode(sender, types.AddressToEIP7851Delegation(impl), tracing.CodeChangeUnspecified)
	sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
	sdb.CreateAccount(writer)
	sdb.SetCode(writer, writerCode, tracing.CodeChangeUnspecified)
	sdb.CreateAccount(reverter)
	sdb.SetCode(reverter, reverterCode, tracing.CodeChangeUnspecified)

	ftx := &types.FrameTx{
		ChainID: uint256.MustFromBig(cfg.ChainID),
		Sender:  sender,
		Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
		Frames: []types.Frame{
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			// Frame 1 (AtomicBatchFlag): writes storage + emits LOG1
			{Mode: types.ModeSender, Flags: types.AtomicBatchFlag, Target: &writer, GasLimits: types.Limits{Execution: 100_000}, Value: new(uint256.Int)},
			// Frame 2 (AtomicBatchFlag): reverts -> rolls back Frame 1 & skips Frame 3
			{Mode: types.ModeSender, Flags: types.AtomicBatchFlag, Target: &reverter, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			// Frame 3 (tail of batch): skipped
			{Mode: types.ModeSender, Target: &writer, GasLimits: types.Limits{Execution: 100_000}, Value: new(uint256.Int)},
		},
	}

	evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
	res, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{TxHash: txHash})
	if err != nil {
		t.Fatalf("ExecuteFrameTx failed: %v", err)
	}
	// Storage written by Frame 1 MUST be rolled back!
	if got := sdb.GetState(writer, common.BigToHash(big.NewInt(1))); got != (common.Hash{}) {
		t.Fatalf("atomic batch did not roll back storage: got %s, want 0x0", got.Hex())
	}
	// Logs emitted by Frame 1 MUST be cleared in both StateDB and FrameReceipts!
	if logs := sdb.GetLogs(txHash, 0, common.Hash{}, 0); len(logs) != 0 {
		t.Fatalf("atomic batch did not clear StateDB logs: got %d logs", len(logs))
	}
	if len(res.FrameReceipts[1].Logs) != 0 {
		t.Fatalf("atomic batch did not clear FrameReceipts[1].Logs: got %d logs", len(res.FrameReceipts[1].Logs))
	}
	if res.FrameReceipts[2].Status != FrameStatusFailed {
		t.Fatalf("Frame 2 status = %d, want FrameStatusFailed", res.FrameReceipts[2].Status)
	}
	if res.FrameReceipts[3].Status != FrameStatusSkipped {
		t.Fatalf("Frame 3 status = %d, want FrameStatusSkipped", res.FrameReceipts[3].Status)
	}
}

// TestPureContextRejectsEcrecoverAndSecp256k1Verifier verifies P2-4: calling
// 0x01 (ecrecover) or 0x81a1 (Secp256k1VerifierAddress) from a PROOF frame via
// STATICCALL is rejected.
func TestPureContextRejectsEcrecoverAndSecp256k1Verifier(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()
	sender := common.HexToAddress("0x000000000000000000000000000000000000e001")
	impl := common.HexToAddress("0x000000000000000000000000000000000000e002")

	for _, tc := range []struct {
		name   string
		target common.Address
	}{
		{"ecrecover_0x01", common.BytesToAddress([]byte{0x01})},
		{"secp256k1_verifier_0x81a1", params.Secp256k1VerifierAddress},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// PROOF verifier bytecode: STATICCALL(gas=10000, addr=tc.target, 0, 0, 0, 0); STOP
			verifierAddr := common.HexToAddress("0x000000000000000000000000000000000000e100")
			code := []byte{
				byte(PUSH1), 0x00, // retSize
				byte(PUSH1), 0x00, // retOffset
				byte(PUSH1), 0x00, // argSize
				byte(PUSH1), 0x00, // argOffset
			}
			code = append(code, byte(PUSH20))
			code = append(code, tc.target.Bytes()...)
			code = append(code,
				byte(PUSH2), 0x27, 0x10, // gas = 10000
				byte(STATICCALL),
				byte(STOP),
			)

			sdb := newR3StateDB(t)
			sdb.CreateAccount(verifierAddr)
			sdb.SetCode(verifierAddr, code, tracing.CodeChangeUnspecified)
			sdb.CreateAccount(impl)
			sdb.SetCode(impl, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
			sdb.CreateAccount(sender)
			sdb.SetCode(sender, types.AddressToEIP7851Delegation(impl), tracing.CodeChangeUnspecified)
			sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

			claim := make([]byte, 64)
			claim[0] = 1
			ftx := &types.FrameTx{
				ChainID: uint256.MustFromBig(cfg.ChainID),
				Sender:  sender,
				Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
				Frames: []types.Frame{
					{Mode: types.ModeProof, Target: &verifierAddr, GasLimits: types.Limits{Execution: 100_000}, Value: new(uint256.Int), Data: claim},
					{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
				},
			}
			evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
			if _, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{}); !errors.Is(err, ErrFrameTxProofFailed) || !errors.Is(err, ErrFrameTxInvalid) {
				t.Fatalf("PROOF calling %s: err = %v, want ErrFrameTxProofFailed & ErrFrameTxInvalid", tc.name, err)
			}
		})
	}
}

// TestSenderFrameBeforeApprovalFails verifies P2-4: a SENDER frame before
// execution approval fails with ErrFrameTxNotApproved & ErrFrameTxInvalid.
func TestSenderFrameBeforeApprovalFails(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()
	sender := common.HexToAddress("0x000000000000000000000000000000000000f001")
	impl := common.HexToAddress("0x000000000000000000000000000000000000f002")
	target := common.HexToAddress("0x000000000000000000000000000000000000f003")

	sdb := newR3StateDB(t)
	sdb.CreateAccount(impl)
	sdb.SetCode(impl, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
	sdb.CreateAccount(sender)
	sdb.SetCode(sender, types.AddressToEIP7851Delegation(impl), tracing.CodeChangeUnspecified)
	sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
	sdb.CreateAccount(target)
	sdb.SetCode(target, []byte{byte(STOP)}, tracing.CodeChangeUnspecified)

	ftx := &types.FrameTx{
		ChainID: uint256.MustFromBig(cfg.ChainID),
		Sender:  sender,
		Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
		Frames: []types.Frame{
			{Mode: types.ModeSender, Target: &target, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
		},
	}
	evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
	if _, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{}); !errors.Is(err, ErrFrameTxNotApproved) || !errors.Is(err, ErrFrameTxInvalid) {
		t.Fatalf("SENDER before approval err = %v, want ErrFrameTxNotApproved & ErrFrameTxInvalid", err)
	}
}

// TestFrameTxRefundCap verifies P2-4: FrameTx refunds are capped at
// gasUsedBeforeRefund / params.RefundQuotientEIP3529 (1/5).
func TestFrameTxRefundCap(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()
	sender := common.HexToAddress("0x000000000000000000000000000000000000f101")
	impl := common.HexToAddress("0x000000000000000000000000000000000000f102")
	cleaner := common.HexToAddress("0x000000000000000000000000000000000000f103")

	// Clear 4 non-zero storage slots -> 4 * 4800 = 19,200 raw refund, exceeding gasUsedBeforeRefund/5!
	var clearCode []byte
	for slot := byte(1); slot <= 4; slot++ {
		clearCode = append(clearCode, byte(PUSH1), 0x00, byte(PUSH1), slot, byte(SSTORE))
	}
	clearCode = append(clearCode, byte(STOP))

	sdb := newR3StateDB(t)
	sdb.CreateAccount(impl)
	sdb.SetCode(impl, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
	sdb.CreateAccount(sender)
	sdb.SetCode(sender, types.AddressToEIP7851Delegation(impl), tracing.CodeChangeUnspecified)
	sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
	sdb.CreateAccount(cleaner)
	sdb.SetCode(cleaner, clearCode, tracing.CodeChangeUnspecified)
	for slot := int64(1); slot <= 4; slot++ {
		sdb.SetState(cleaner, common.BigToHash(big.NewInt(slot)), common.BigToHash(big.NewInt(99)))
	}
	sdb.IntermediateRoot(params.Rules{})

	ftx := &types.FrameTx{
		ChainID: uint256.MustFromBig(cfg.ChainID),
		Sender:  sender,
		Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
		Frames: []types.Frame{
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			{Mode: types.ModeSender, Target: &cleaner, GasLimits: types.Limits{Execution: 100_000}, Value: new(uint256.Int)},
		},
	}

	evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
	res, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
	if err != nil {
		t.Fatalf("ExecuteFrameTx failed: %v", err)
	}
	intrinsic, _ := types.FrameTxIntrinsicGas(ftx.Frames, sender)
	gasUsedBeforeRefund := intrinsic + res.FrameReceipts[0].GasUsed + res.FrameReceipts[1].GasUsed
	rawRefund := sdb.GetRefund()
	cappedRefund := gasUsedBeforeRefund / params.RefundQuotientEIP3529
	if rawRefund <= cappedRefund {
		t.Fatalf("test setup error: rawRefund (%d) must exceed cappedRefund (%d)", rawRefund, cappedRefund)
	}
	wantUsed := gasUsedBeforeRefund - cappedRefund
	floorGas, _ := types.FrameTxFloorGasForState(ftx.Frames, sender, sdb.GetCodeHash)
	if wantUsed < floorGas {
		wantUsed = floorGas
	}
	if res.UsedGas != wantUsed {
		t.Fatalf("UsedGas = %d, want %d (beforeRefund=%d, rawRefund=%d, capped=%d, floor=%d)",
			res.UsedGas, wantUsed, gasUsedBeforeRefund, rawRefund, cappedRefund, floorGas)
	}
}

// TestErrFrameTxInvalidSentinelAndNotReverted verifies P3-4: invalid FrameTx
// rejections wrap ErrFrameTxInvalid, and a failed VERIFY does NOT match
// ErrExecutionReverted.
func TestErrFrameTxInvalidSentinelAndNotReverted(t *testing.T) {
	cfg := newR3BogotaOnlyConfig()
	sender := common.HexToAddress("0x000000000000000000000000000000000000f201")
	impl := common.HexToAddress("0x000000000000000000000000000000000000f202")

	sdb := newR3StateDB(t)
	sdb.CreateAccount(impl)
	// Always reverts in VERIFY
	sdb.SetCode(impl, []byte{byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(REVERT)}, tracing.CodeChangeUnspecified)
	sdb.CreateAccount(sender)
	sdb.SetCode(sender, types.AddressToEIP7851Delegation(impl), tracing.CodeChangeUnspecified)
	sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

	ftx := &types.FrameTx{
		ChainID: uint256.MustFromBig(cfg.ChainID),
		Sender:  sender,
		Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
		Frames: []types.Frame{
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
		},
	}
	evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))

	_, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
	if !errors.Is(err, ErrFrameTxInvalid) || !errors.Is(err, ErrFrameTxVerifyFailed) {
		t.Fatalf("ExecuteFrameTx failed verify err = %v, want ErrFrameTxInvalid & ErrFrameTxVerifyFailed", err)
	}
	if errors.Is(err, ErrExecutionReverted) {
		t.Fatalf("ExecuteFrameTx failed verify err = %v must NOT match ErrExecutionReverted", err)
	}

	_, err = ExecuteFramePrefix(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{})
	if !errors.Is(err, ErrFrameTxInvalid) || !errors.Is(err, ErrFrameTxVerifyFailed) {
		t.Fatalf("ExecuteFramePrefix failed verify err = %v, want ErrFrameTxInvalid & ErrFrameTxVerifyFailed", err)
	}
	if errors.Is(err, ErrExecutionReverted) {
		t.Fatalf("ExecuteFramePrefix failed verify err = %v must NOT match ErrExecutionReverted", err)
	}
}

// TestPureContextBlockedOpEmptyStackWithTracer verifies P3-1: blocked opcodes
// (SLOAD, CREATE) with empty stack in a PROOF frame do not panic with an opcode
// tracer active (both Bogota-only and Amsterdam+Bogota).
func TestPureContextBlockedOpEmptyStackWithTracer(t *testing.T) {
	for _, amsterdam := range []bool{false, true} {
		for _, op := range []OpCode{SLOAD, CREATE, CREATE2, SSTORE} {
			name := op.String()
			if amsterdam {
				name += "/Amsterdam"
			} else {
				name += "/BogotaOnly"
			}
			t.Run(name, func(t *testing.T) {
				cfg := newR3BogotaOnlyConfig()
				if amsterdam {
					zero := uint64(0)
					cfg.OsakaTime = &zero
					cfg.AmsterdamTime = &zero
				}
				verifier := common.HexToAddress("0x000000000000000000000000000000000000f301")
				sender := common.HexToAddress("0x000000000000000000000000000000000000f302")
				impl := common.HexToAddress("0x000000000000000000000000000000000000f303")

				sdb := newR3StateDB(t)
				sdb.CreateAccount(verifier)
				sdb.SetCode(verifier, []byte{byte(op)}, tracing.CodeChangeUnspecified)
				sdb.CreateAccount(impl)
				sdb.SetCode(impl, makeApproveCode(nil, byte(types.ApproveExecutionAndPayment)), tracing.CodeChangeUnspecified)
				sdb.CreateAccount(sender)
				sdb.SetCode(sender, types.AddressToEIP7851Delegation(impl), tracing.CodeChangeUnspecified)
				sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

				evm, rules := newR3EVM(cfg, sdb, big.NewInt(1))
				evm.Config.Tracer = &tracing.Hooks{
					OnOpcodeV2: func(pc uint64, op byte, gas tracing.Gas, cost tracing.OpCost, scope tracing.OpContext, rData []byte, depth int, err error) {
						// Access stack safely as tracers do.
						_ = scope.StackData()
					},
				}
				claim := make([]byte, 64)
				claim[0] = 1
				ftx := &types.FrameTx{
					ChainID: uint256.MustFromBig(cfg.ChainID),
					Sender:  sender,
					Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: uint256.NewInt(0)},
					Frames: []types.Frame{
						{Mode: types.ModeProof, Target: &verifier, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int), Data: claim},
						{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
					},
				}
				if _, err := ExecuteFrameTx(evm, ftx, ActivePrecompiles(rules), FrameExecConfig{}); !errors.Is(err, ErrFrameTxProofFailed) {
					t.Fatalf("expected ErrFrameTxProofFailed, got %v", err)
				}
			})
		}
	}
}
