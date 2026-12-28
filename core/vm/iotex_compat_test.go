package vm

import (
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/triedb"
	"github.com/holiman/uint256"
)

const (
	iotexBeringHeight    = 100
	iotexGreenlandHeight = 200
	iotexIcelandHeight   = 300
	iotexOkhotskHeight   = 400
	iotexRedseaHeight    = 500
	iotexSumatraHeight   = 600
	iotexSumatraTime     = 1700000000
	iotexVanuatuTime     = 1710000000
	iotexYapTime         = 1720000000
)

func iotexTestChainConfig() *params.ChainConfig {
	shanghaiTime := uint64(iotexSumatraTime)
	cancunTime := uint64(iotexVanuatuTime)
	pragueTime := uint64(iotexYapTime)
	return &params.ChainConfig{
		ChainID:             big.NewInt(4689),
		ConstantinopleBlock: big.NewInt(0),
		BeringBlock:         big.NewInt(iotexBeringHeight),
		GreenlandBlock:      big.NewInt(iotexGreenlandHeight),
		IstanbulBlock:       big.NewInt(iotexIcelandHeight),
		MuirGlacierBlock:    big.NewInt(iotexIcelandHeight),
		BerlinBlock:         big.NewInt(iotexOkhotskHeight),
		LondonBlock:         big.NewInt(iotexOkhotskHeight),
		ArrowGlacierBlock:   big.NewInt(iotexRedseaHeight),
		GrayGlacierBlock:    big.NewInt(iotexRedseaHeight),
		MergeNetsplitBlock:  big.NewInt(iotexSumatraHeight),
		ShanghaiTime:        &shanghaiTime,
		CancunTime:          &cancunTime,
		PragueTime:          &pragueTime,
	}
}

func newIoTeXTestStateDB(t *testing.T) *state.StateDB {
	t.Helper()
	db := state.NewDatabase(triedb.NewDatabase(rawdb.NewMemoryDatabase(), nil), nil)
	sdb, err := state.New(types.EmptyRootHash, db)
	if err != nil {
		t.Fatalf("failed to create stateDB: %v", err)
	}
	return sdb
}

func newIoTeXTestEVM(cfg *params.ChainConfig, sdb StateDB, height uint64, ts uint64) *EVM {
	var random *common.Hash
	if height >= iotexSumatraHeight {
		h := common.HexToHash("0x1234")
		random = &h
	}
	blockCtx := BlockContext{
		CanTransfer: func(db StateDB, addr common.Address, amount *uint256.Int) bool {
			return db.GetBalance(addr).Cmp(amount) >= 0
		},
		Transfer: func(db StateDB, sender, recipient common.Address, amount *uint256.Int, _ *params.Rules) {
			db.SubBalance(sender, amount, tracing.BalanceChangeUnspecified)
			db.AddBalance(recipient, amount, tracing.BalanceChangeUnspecified)
		},
		GetHash:     func(uint64) common.Hash { return common.Hash{} },
		Coinbase:    common.HexToAddress("0x000000000000000000000000000000000000c01n"),
		BlockNumber: new(big.Int).SetUint64(height),
		Time:        ts,
		GasLimit:    50_000_000,
		BaseFee:     big.NewInt(1),
		Random:      random,
	}
	evm := NewEVM(blockCtx, sdb, cfg, Config{})
	evm.SetTxContext(TxContext{
		Origin:   common.HexToAddress("0x1000"),
		GasPrice: uint256.NewInt(1),
	})
	return evm
}

// buildReturnInitCode produces initcode that returns `size` bytes whose first
// byte is `firstByte` (remaining bytes are 0x00).
func buildReturnInitCode(size int, firstByte byte) []byte {
	var code []byte
	if firstByte != 0 {
		// PUSH1 firstByte; PUSH1 0; MSTORE8
		code = append(code, byte(PUSH1), firstByte, byte(PUSH1), 0x00, byte(MSTORE8))
	}
	// PUSH2 size; PUSH1 0; RETURN
	code = append(code,
		byte(PUSH2), byte(size>>8), byte(size&0xff),
		byte(PUSH1), 0x00,
		byte(RETURN),
	)
	return code
}

func TestIoTeXContractCreationMatrix(t *testing.T) {
	cfg := iotexTestChainConfig()
	caller := common.HexToAddress("0x1111111111111111111111111111111111111111")

	tests := []struct {
		name      string
		height    uint64
		ts        uint64
		size      int
		firstByte byte
		gas       uint64
		wantErr   error
	}{
		// Post-Yap (IsEIP170=true, IsLondon=true, IsPrague=true, IsAmsterdam=false)
		{"24576_normal_sufficient", 700, iotexYapTime, 24576, 0x00, 10_000_000, nil},
		{"24576_normal_insufficient", 700, iotexYapTime, 24576, 0x00, 100_000, ErrCodeStoreOutOfGas},
		{"24576_0xEF_sufficient", 700, iotexYapTime, 24576, 0xEF, 10_000_000, ErrInvalidCode},
		{"24576_0xEF_insufficient", 700, iotexYapTime, 24576, 0xEF, 100_000, ErrInvalidCode},
		{"24577_normal_sufficient", 700, iotexYapTime, 24577, 0x00, 10_000_000, ErrMaxCodeSizeExceeded},
		{"24577_normal_insufficient", 700, iotexYapTime, 24577, 0x00, 100_000, ErrMaxCodeSizeExceeded},
		{"24577_0xEF_sufficient", 700, iotexYapTime, 24577, 0xEF, 10_000_000, ErrMaxCodeSizeExceeded},
		{"24577_0xEF_insufficient", 700, iotexYapTime, 24577, 0xEF, 100_000, ErrMaxCodeSizeExceeded},
		{"30000_normal_sufficient", 700, iotexYapTime, 30000, 0x00, 10_000_000, ErrMaxCodeSizeExceeded},
		{"30000_0xEF_insufficient", 700, iotexYapTime, 30000, 0xEF, 100_000, ErrMaxCodeSizeExceeded},
		// Greenland exact activation (IsEIP170=true, IsLondon=false)
		{"greenland_24577_rejected", iotexGreenlandHeight, 0, 24577, 0x00, 10_000_000, ErrMaxCodeSizeExceeded},
		// Pre-Greenland (IsEIP170=false)
		{"pre_greenland_24577_allowed", iotexGreenlandHeight - 1, 0, 24577, 0x00, 10_000_000, nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sdb := newIoTeXTestStateDB(t)
			sdb.AddBalance(caller, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
			evm := newIoTeXTestEVM(cfg, sdb, tc.height, tc.ts)

			initCode := buildReturnInitCode(tc.size, tc.firstByte)
			_, addr, _, err := evm.Create(caller, initCode, NewGasBudget(tc.gas, 0), uint256.NewInt(0))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Create() err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr == nil && len(sdb.GetCode(addr)) != tc.size {
				t.Fatalf("deployed code size = %d, want %d", len(sdb.GetCode(addr)), tc.size)
			}
		})
	}
}

// preOkhotskRefundStateDB models IoTeX's pre-Okhotsk StateDB adapter where
// RevertToSnapshot does not roll back the refund counter.
type preOkhotskRefundStateDB struct {
	StateDB
	refund uint64
}

func (s *preOkhotskRefundStateDB) AddRefund(gas uint64) { s.refund += gas }
func (s *preOkhotskRefundStateDB) SubRefund(gas uint64) { s.refund -= gas }
func (s *preOkhotskRefundStateDB) GetRefund() uint64    { return s.refund }

func TestIoTeXPreOkhotskStaticCallRefund(t *testing.T) {
	cfg := iotexTestChainConfig()
	caller := common.HexToAddress("0x1111111111111111111111111111111111111111")
	target := common.HexToAddress("0x2222222222222222222222222222222222222222")
	beneficiary := common.HexToAddress("0x3333333333333333333333333333333333333333")

	// Bytecode: PUSH1 0; PUSH1 1; SSTORE  (clears slot 1 -> 0)
	sstoreClearCode := []byte{
		byte(PUSH1), 0x00,
		byte(PUSH1), 0x01,
		byte(SSTORE),
	}

	// Bytecode: PUSH20 beneficiary; SELFDESTRUCT
	selfdestructCode := append([]byte{byte(PUSH20)}, beneficiary.Bytes()...)
	selfdestructCode = append(selfdestructCode, byte(SELFDESTRUCT))

	heights := []struct {
		name       string
		height     uint64
		preOkhotsk bool
	}{
		{"PreGreenland_Bering", iotexGreenlandHeight - 1, true},
		{"Greenland_Petersburg", iotexGreenlandHeight, true},
		{"Iceland_Istanbul", iotexIcelandHeight, true},
		{"PreOkhotsk_Boundary", iotexOkhotskHeight - 1, true},
		{"Okhotsk_London", iotexOkhotskHeight, false},
	}

	for _, h := range heights {
		for _, forceTable := range []bool{false, true} {
			mode := "untraced"
			if forceTable {
				mode = "tableLoop"
			}

			t.Run(h.name+"/"+mode+"/SSTORE_OOG", func(t *testing.T) {
				base := newIoTeXTestStateDB(t)
				base.CreateAccount(target)
				base.SetCode(target, sstoreClearCode, tracing.CodeChangeUnspecified)
				base.SetState(target, common.BigToHash(big.NewInt(1)), common.BigToHash(big.NewInt(42)))
				base.IntermediateRoot(params.Rules{})
				var sdb StateDB = base
				if h.preOkhotsk {
					sdb = &preOkhotskRefundStateDB{StateDB: base}
				}

				evm := newIoTeXTestEVM(cfg, sdb, h.height, 0)
				evm.forceTableLoop = forceTable

				// Gas 3000: enough for PUSH1+PUSH1 (6) and EIP-2200 sentry (>2300),
				// insufficient for SSTORE clear (5000).
				_, _, err := evm.StaticCall(caller, target, nil, NewGasBudget(3000, 0))
				if err == nil {
					t.Fatalf("expected StaticCall to fail")
				}
				if h.preOkhotsk {
					if !errors.Is(err, ErrOutOfGas) {
						t.Fatalf("pre-Okhotsk SSTORE OOG: err = %v, want ErrOutOfGas", err)
					}
					if got := sdb.GetRefund(); got != 15000 {
						t.Fatalf("pre-Okhotsk SSTORE OOG: refund = %d, want 15000", got)
					}
					if evm.TxContext.DeltaRefundByDynamicGas != 0 {
						t.Fatalf("pre-Okhotsk SSTORE OOG: DeltaRefundByDynamicGas = %d, want 0", evm.TxContext.DeltaRefundByDynamicGas)
					}
				} else {
					if got := sdb.GetRefund(); got != 0 {
						t.Fatalf("post-Okhotsk SSTORE OOG: refund = %d, want 0", got)
					}
				}
			})

			t.Run(h.name+"/"+mode+"/SSTORE_SufficientGas", func(t *testing.T) {
				base := newIoTeXTestStateDB(t)
				base.CreateAccount(target)
				base.SetCode(target, sstoreClearCode, tracing.CodeChangeUnspecified)
				base.SetState(target, common.BigToHash(big.NewInt(1)), common.BigToHash(big.NewInt(42)))
				base.IntermediateRoot(params.Rules{})
				var sdb StateDB = base
				if h.preOkhotsk {
					sdb = &preOkhotskRefundStateDB{StateDB: base}
				}

				evm := newIoTeXTestEVM(cfg, sdb, h.height, 0)
				evm.forceTableLoop = forceTable

				_, _, err := evm.StaticCall(caller, target, nil, NewGasBudget(50_000, 0))
				if err == nil {
					t.Fatalf("expected StaticCall to fail")
				}
				if h.preOkhotsk {
					if !errors.Is(err, ErrWriteProtection) {
						t.Fatalf("pre-Okhotsk SSTORE write-protection: err = %v, want ErrWriteProtection", err)
					}
					if got := sdb.GetRefund(); got != 15000 {
						t.Fatalf("pre-Okhotsk SSTORE write-protection: refund = %d, want 15000", got)
					}
					if evm.TxContext.DeltaRefundByDynamicGas != 15000 {
						t.Fatalf("pre-Okhotsk SSTORE write-protection: DeltaRefundByDynamicGas = %d, want 15000", evm.TxContext.DeltaRefundByDynamicGas)
					}
				} else {
					if got := sdb.GetRefund(); got != 0 {
						t.Fatalf("post-Okhotsk SSTORE write-protection: refund = %d, want 0", got)
					}
				}
			})

			if h.height >= iotexGreenlandHeight {
				t.Run(h.name+"/"+mode+"/SELFDESTRUCT_OOG", func(t *testing.T) {
					base := newIoTeXTestStateDB(t)
					base.CreateAccount(target)
					base.SetCode(target, selfdestructCode, tracing.CodeChangeUnspecified)
					base.AddBalance(target, uint256.NewInt(1), tracing.BalanceChangeUnspecified)
					base.IntermediateRoot(params.Rules{})
					var sdb StateDB = base
					if h.preOkhotsk {
						sdb = &preOkhotskRefundStateDB{StateDB: base}
					}

					evm := newIoTeXTestEVM(cfg, sdb, h.height, 0)
					evm.forceTableLoop = forceTable

					// Gas 10_000: > SelfdestructGasEIP150 (5000), < 5000 + CreateBySelfdestructGas (25000).
					_, _, err := evm.StaticCall(caller, target, nil, NewGasBudget(10_000, 0))
					if err == nil {
						t.Fatalf("expected StaticCall to fail")
					}
					if h.preOkhotsk {
						if !errors.Is(err, ErrOutOfGas) {
							t.Fatalf("pre-Okhotsk SELFDESTRUCT OOG: err = %v, want ErrOutOfGas", err)
						}
						if got := sdb.GetRefund(); got != params.SelfdestructRefundGas {
							t.Fatalf("pre-Okhotsk SELFDESTRUCT OOG: refund = %d, want %d", got, params.SelfdestructRefundGas)
						}
						if evm.TxContext.DeltaRefundByDynamicGas != 0 {
							t.Fatalf("pre-Okhotsk SELFDESTRUCT OOG: DeltaRefundByDynamicGas = %d, want 0", evm.TxContext.DeltaRefundByDynamicGas)
						}
					} else {
						if got := sdb.GetRefund(); got != 0 {
							t.Fatalf("post-Okhotsk SELFDESTRUCT OOG: refund = %d, want 0", got)
						}
					}
				})
			}

			t.Run(h.name+"/"+mode+"/SELFDESTRUCT_SufficientGas", func(t *testing.T) {
				base := newIoTeXTestStateDB(t)
				base.CreateAccount(target)
				base.SetCode(target, selfdestructCode, tracing.CodeChangeUnspecified)
				base.AddBalance(target, uint256.NewInt(1), tracing.BalanceChangeUnspecified)
				base.IntermediateRoot(params.Rules{})
				var sdb StateDB = base
				if h.preOkhotsk {
					sdb = &preOkhotskRefundStateDB{StateDB: base}
				}

				evm := newIoTeXTestEVM(cfg, sdb, h.height, 0)
				evm.forceTableLoop = forceTable

				_, _, err := evm.StaticCall(caller, target, nil, NewGasBudget(50_000, 0))
				if err == nil {
					t.Fatalf("expected StaticCall to fail")
				}
				if h.preOkhotsk {
					if !errors.Is(err, ErrWriteProtection) {
						t.Fatalf("pre-Okhotsk SELFDESTRUCT write-protection: err = %v, want ErrWriteProtection", err)
					}
					if got := sdb.GetRefund(); got != params.SelfdestructRefundGas {
						t.Fatalf("pre-Okhotsk SELFDESTRUCT write-protection: refund = %d, want %d", got, params.SelfdestructRefundGas)
					}
					if evm.TxContext.DeltaRefundByDynamicGas != int64(params.SelfdestructRefundGas) {
						t.Fatalf("pre-Okhotsk SELFDESTRUCT write-protection: DeltaRefundByDynamicGas = %d, want %d",
							evm.TxContext.DeltaRefundByDynamicGas, params.SelfdestructRefundGas)
					}
				} else {
					if got := sdb.GetRefund(); got != 0 {
						t.Fatalf("post-Okhotsk SELFDESTRUCT write-protection: refund = %d, want 0", got)
					}
				}
			})
		}
	}
}

func TestIoTeXCreate2StorageCollisionEIP7610(t *testing.T) {
	cfg := iotexTestChainConfig()
	caller := common.HexToAddress("0x1111111111111111111111111111111111111111")
	salt := uint256.NewInt(0x42)
	initCode := []byte{byte(STOP)}
	targetAddr := crypto.CreateAddress2(caller, salt.Bytes32(), crypto.Keccak256(initCode))

	sdb := newIoTeXTestStateDB(t)
	sdb.CreateAccount(targetAddr)
	sdb.SetState(targetAddr, common.HexToHash("0x01"), common.HexToHash("0x99"))
	sdb.IntermediateRoot(params.Rules{})

	if sdb.GetNonce(targetAddr) != 0 || sdb.GetCodeSize(targetAddr) != 0 {
		t.Fatalf("precondition failed: nonce=%d codeSize=%d", sdb.GetNonce(targetAddr), sdb.GetCodeSize(targetAddr))
	}
	if root := sdb.GetStorageRoot(targetAddr); root == (common.Hash{}) || root == types.EmptyRootHash {
		t.Fatalf("precondition failed: expected non-empty storage root, got %s", root.Hex())
	}

	evm := newIoTeXTestEVM(cfg, sdb, 700, iotexYapTime)
	_, _, _, err := evm.Create2(caller, initCode, NewGasBudget(1_000_000, 0), uint256.NewInt(0), salt)
	if !errors.Is(err, ErrContractAddressCollision) {
		t.Fatalf("Create2 onto non-empty storage address: err = %v, want ErrContractAddressCollision", err)
	}
}

type spySetCodeStateDB struct {
	StateDB
	calls []struct {
		addr   common.Address
		code   []byte
		reason tracing.CodeChangeReason
	}
}

func (s *spySetCodeStateDB) SetCode(addr common.Address, code []byte, reason tracing.CodeChangeReason) []byte {
	copied := append([]byte(nil), code...)
	s.calls = append(s.calls, struct {
		addr   common.Address
		code   []byte
		reason tracing.CodeChangeReason
	}{addr: addr, code: copied, reason: reason})
	return s.StateDB.SetCode(addr, code, reason)
}

func TestIoTeXSetCodeCalledForEmptyCode(t *testing.T) {
	cfg := iotexTestChainConfig()
	caller := common.HexToAddress("0x1111111111111111111111111111111111111111")
	sdb := newIoTeXTestStateDB(t)
	spy := &spySetCodeStateDB{StateDB: sdb}
	evm := newIoTeXTestEVM(cfg, spy, 700, iotexYapTime)

	// Initcode returning empty bytecode (STOP).
	_, addr, _, err := evm.Create(caller, []byte{byte(STOP)}, NewGasBudget(1_000_000, 0), uint256.NewInt(0))
	if err != nil {
		t.Fatalf("Create() failed: %v", err)
	}
	if len(spy.calls) != 1 {
		t.Fatalf("SetCode calls = %d, want 1", len(spy.calls))
	}
	if spy.calls[0].addr != addr || len(spy.calls[0].code) != 0 || spy.calls[0].reason != tracing.CodeChangeContractCreation {
		t.Fatalf("unexpected SetCode call: addr=%s len=%d reason=%v", spy.calls[0].addr, len(spy.calls[0].code), spy.calls[0].reason)
	}
}
