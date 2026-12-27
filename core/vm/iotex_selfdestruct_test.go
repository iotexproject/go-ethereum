package vm

import (
	"fmt"
	"math/big"
	"reflect"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// selfdestructCallRecorder records the StateDB calls made by SELFDESTRUCT:
// IsNewContract, SelfDestruct and the balance changes tagged with the
// selfdestruct reasons. Value transfers of CALL/CREATE are not recorded.
type selfdestructCallRecorder struct {
	*state.StateDB
	calls []string
}

func (r *selfdestructCallRecorder) IsNewContract(addr common.Address) bool {
	isNew := r.StateDB.IsNewContract(addr)
	r.calls = append(r.calls, fmt.Sprintf("IsNewContract(%s)=%v", sdName(addr), isNew))
	return isNew
}

func (r *selfdestructCallRecorder) SubBalance(addr common.Address, amount *uint256.Int, reason tracing.BalanceChangeReason) uint256.Int {
	if reason == tracing.BalanceDecreaseSelfdestruct {
		r.calls = append(r.calls, fmt.Sprintf("SubBalance(%s,%v)", sdName(addr), amount))
	}
	return r.StateDB.SubBalance(addr, amount, reason)
}

func (r *selfdestructCallRecorder) AddBalance(addr common.Address, amount *uint256.Int, reason tracing.BalanceChangeReason) uint256.Int {
	if reason == tracing.BalanceIncreaseSelfdestruct {
		r.calls = append(r.calls, fmt.Sprintf("AddBalance(%s,%v)", sdName(addr), amount))
	}
	return r.StateDB.AddBalance(addr, amount, reason)
}

func (r *selfdestructCallRecorder) SelfDestruct(addr common.Address) {
	r.calls = append(r.calls, fmt.Sprintf("SelfDestruct(%s)", sdName(addr)))
	r.StateDB.SelfDestruct(addr)
}

var (
	sdCaller      = common.HexToAddress("0x1111111111111111111111111111111111111111")
	sdBeneficiary = common.HexToAddress("0x2222222222222222222222222222222222222222")
	sdExisting    = common.HexToAddress("0x3333333333333333333333333333333333333333")
)

func sdName(addr common.Address) string {
	switch addr {
	case sdBeneficiary:
		return "beneficiary"
	case sdCaller:
		return "caller"
	default:
		return "this"
	}
}

// selfdestructCode returns SELFDESTRUCT(beneficiary), or SELFDESTRUCT(ADDRESS)
// when toSelf is set.
func selfdestructCode(toSelf bool) []byte {
	if toSelf {
		return []byte{byte(ADDRESS), byte(SELFDESTRUCT)}
	}
	return append(append([]byte{byte(PUSH20)}, sdBeneficiary.Bytes()...), byte(SELFDESTRUCT))
}

type selfdestructFork struct {
	name   string
	cfg    *params.ChainConfig
	height uint64
	time   uint64
	random bool // post-merge block context
}

// iotexAmsterdamTestChainConfig is the IoTeX test config with Amsterdam
// enabled; the legacy sequence must not be used there.
func iotexAmsterdamTestChainConfig() *params.ChainConfig {
	cfg := iotexTestChainConfig()
	cfg.OsakaTime = newUint64Ptr(iotexYapTime)
	cfg.AmsterdamTime = newUint64Ptr(iotexYapTime)
	return cfg
}

func newUint64Ptr(v uint64) *uint64 { return &v }

func runSelfdestruct(t *testing.T, f selfdestructFork, newContract, toSelf bool) []string {
	t.Helper()
	sdb := newIoTeXTestStateDB(t)
	sdb.AddBalance(sdCaller, uint256.NewInt(1_000_000), tracing.BalanceChangeUnspecified)
	rec := &selfdestructCallRecorder{StateDB: sdb}

	blockCtx := BlockContext{
		CanTransfer: func(db StateDB, addr common.Address, amount *uint256.Int) bool {
			return db.GetBalance(addr).Cmp(amount) >= 0
		},
		Transfer: func(db StateDB, sender, recipient common.Address, amount *uint256.Int, _ *params.Rules) {
			db.SubBalance(sender, amount, tracing.BalanceChangeTransfer)
			db.AddBalance(recipient, amount, tracing.BalanceChangeTransfer)
		},
		GetHash:     func(uint64) common.Hash { return common.Hash{} },
		BlockNumber: new(big.Int).SetUint64(f.height),
		Time:        f.time,
		GasLimit:    30_000_000,
		BaseFee:     big.NewInt(1),
	}
	if f.random {
		h := common.HexToHash("0x1234")
		blockCtx.Random = &h
	}
	evm := NewEVM(blockCtx, rec, f.cfg, Config{})
	evm.SetTxContext(TxContext{Origin: sdCaller, GasPrice: uint256.NewInt(1)})

	balance := uint256.NewInt(1000)
	if newContract {
		// The constructor self-destructs, so the contract is created in the
		// same transaction (EIP-6780 deletes it).
		_, _, _, err := evm.Create(sdCaller, selfdestructCode(toSelf), GasBudget{ExecutionGas: 1_000_000}, balance)
		if err != nil {
			t.Fatalf("create failed: %v", err)
		}
	} else {
		sdb.SetCode(sdExisting, selfdestructCode(toSelf), tracing.CodeChangeUnspecified)
		sdb.SetNonce(sdExisting, 1, tracing.NonceChangeUnspecified)
		sdb.AddBalance(sdExisting, balance, tracing.BalanceChangeUnspecified)
		_, _, err := evm.Call(sdCaller, sdExisting, nil, GasBudget{ExecutionGas: 1_000_000}, new(uint256.Int))
		if err != nil {
			t.Fatalf("call failed: %v", err)
		}
	}
	return rec.calls
}

func TestIoTeXSelfdestructCallSequence(t *testing.T) {
	var (
		iotexPreCancun = selfdestructFork{"iotex/pre-cancun", iotexTestChainConfig(), iotexSumatraHeight, iotexSumatraTime, true}
		iotexPreMerge  = selfdestructFork{"iotex/pre-merge", iotexTestChainConfig(), iotexOkhotskHeight, 0, false}
		iotexCancun    = selfdestructFork{"iotex/cancun", iotexTestChainConfig(), iotexSumatraHeight, iotexVanuatuTime, true}
		iotexPrague    = selfdestructFork{"iotex/prague", iotexTestChainConfig(), iotexSumatraHeight, iotexYapTime, true}
		iotexAmsterdam = selfdestructFork{"iotex/amsterdam", iotexAmsterdamTestChainConfig(), iotexSumatraHeight, iotexYapTime, true}
		ethPreCancun   = selfdestructFork{"ethereum/pre-cancun", params.TestChainConfig, 1, 0, false}
		ethCancun      = selfdestructFork{"ethereum/cancun", params.MergedTestChainConfig, 1, 0, true}
	)
	// go-ethereum before v1.17: opSelfdestruct credits the beneficiary and
	// lets SelfDestruct clear the balance.
	legacy := []string{"AddBalance(beneficiary,1000)", "SelfDestruct(this)"}
	legacySelf := []string{"AddBalance(this,1000)", "SelfDestruct(this)"}
	// go-ethereum before v1.17: opSelfdestruct6780 always debits then credits,
	// even when the beneficiary is the contract itself.
	legacy6780 := func(isNew, toSelf bool) []string {
		benef := "beneficiary"
		if toSelf {
			benef = "this"
		}
		calls := []string{fmt.Sprintf("IsNewContract(this)=%v", isNew), "SubBalance(this,1000)", fmt.Sprintf("AddBalance(%s,1000)", benef)}
		if isNew {
			calls = append(calls, "SelfDestruct(this)")
		}
		return calls
	}
	// go-ethereum v1.17 (upstream).
	upstream := []string{"AddBalance(beneficiary,1000)", "SubBalance(this,1000)", "SelfDestruct(this)"}
	upstreamSelf := []string{"SubBalance(this,1000)", "SelfDestruct(this)"}
	upstream6780 := map[[2]bool][]string{ // {newContract, toSelf}
		{true, false}:  {"IsNewContract(this)=true", "AddBalance(beneficiary,1000)", "SubBalance(this,1000)", "SelfDestruct(this)"},
		{true, true}:   {"IsNewContract(this)=true", "SubBalance(this,1000)", "SelfDestruct(this)"},
		{false, false}: {"IsNewContract(this)=false", "SubBalance(this,1000)", "AddBalance(beneficiary,1000)"},
		{false, true}:  {"IsNewContract(this)=false"},
	}
	// EIP-8246 (Amsterdam): self-destructing a new contract to itself no
	// longer burns the balance.
	amsterdam6780 := map[[2]bool][]string{
		{true, false}:  upstream6780[[2]bool{true, false}],
		{true, true}:   {"IsNewContract(this)=true", "SelfDestruct(this)"},
		{false, false}: upstream6780[[2]bool{false, false}],
		{false, true}:  upstream6780[[2]bool{false, true}],
	}

	for _, newContract := range []bool{true, false} {
		for _, toSelf := range []bool{false, true} {
			key := [2]bool{newContract, toSelf}
			for _, tc := range []struct {
				fork selfdestructFork
				want []string
			}{
				{iotexPreMerge, map[bool][]string{false: legacy, true: legacySelf}[toSelf]},
				{iotexPreCancun, map[bool][]string{false: legacy, true: legacySelf}[toSelf]},
				{iotexCancun, legacy6780(newContract, toSelf)},
				{iotexPrague, legacy6780(newContract, toSelf)},
				{iotexAmsterdam, amsterdam6780[key]},
				{ethPreCancun, map[bool][]string{false: upstream, true: upstreamSelf}[toSelf]},
				{ethCancun, upstream6780[key]},
			} {
				name := fmt.Sprintf("%s/new=%v/self=%v", tc.fork.name, newContract, toSelf)
				t.Run(name, func(t *testing.T) {
					got := runSelfdestruct(t, tc.fork, newContract, toSelf)
					if !reflect.DeepEqual(got, tc.want) {
						t.Fatalf("StateDB call sequence mismatch\n got: %v\nwant: %v", got, tc.want)
					}
				})
			}
		}
	}
}

// TestIoTeXSelfdestructGate checks which configs take the legacy sequence.
func TestIoTeXSelfdestructGate(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cfg    *params.ChainConfig
		height uint64
		time   uint64
		want   bool
	}{
		{"iotex before Greenland", iotexTestChainConfig(), iotexBeringHeight, 0, true},
		{"iotex Cancun", iotexTestChainConfig(), iotexSumatraHeight, iotexVanuatuTime, true},
		{"iotex Amsterdam", iotexAmsterdamTestChainConfig(), iotexSumatraHeight, iotexYapTime, false},
		{"ethereum", params.MergedTestChainConfig, 1, 0, false},
		{"ethereum pre-merge", params.TestChainConfig, 1, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			blockCtx := BlockContext{BlockNumber: new(big.Int).SetUint64(tc.height), Time: tc.time}
			if tc.height >= iotexSumatraHeight || tc.cfg == params.MergedTestChainConfig {
				h := common.HexToHash("0x1234")
				blockCtx.Random = &h
			}
			evm := NewEVM(blockCtx, newIoTeXTestStateDB(t), tc.cfg, Config{})
			if got := evm.iotexLegacySelfdestruct(); got != tc.want {
				t.Fatalf("iotexLegacySelfdestruct() = %v, want %v", got, tc.want)
			}
		})
	}
}
