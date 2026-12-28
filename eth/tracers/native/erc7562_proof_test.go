package native

import (
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// TestERC7562TracerProofFrameEmptyStackBlockedOp verifies P3-1: executing a
// blocked opcode (SLOAD, CREATE) with an empty stack inside a PROOF frame under
// erc7562Tracer does not panic (in both Bogota-only and Amsterdam+Bogota).
func TestERC7562TracerProofFrameEmptyStackBlockedOp(t *testing.T) {
	for _, amsterdam := range []bool{false, true} {
		for _, op := range []vm.OpCode{vm.SLOAD, vm.CREATE, vm.SSTORE} {
			name := op.String()
			if amsterdam {
				name += "/Amsterdam"
			} else {
				name += "/BogotaOnly"
			}
			t.Run(name, func(t *testing.T) {
				cfg := *params.AllDevChainProtocolChanges
				zero := uint64(0)
				cfg.PragueTime = &zero
				cfg.BogotaTime = &zero
				if amsterdam {
					cfg.OsakaTime = &zero
					cfg.AmsterdamTime = &zero
				} else {
					cfg.OsakaTime = nil
					cfg.AmsterdamTime = nil
				}

				tr, err := newErc7562Tracer(nil, json.RawMessage(`{}`), &cfg)
				if err != nil {
					t.Fatal(err)
				}

				db := state.NewDatabaseForTesting()
				sdb, err := state.New(types.EmptyRootHash, db)
				if err != nil {
					t.Fatal(err)
				}

				verifier := common.HexToAddress("0x0000000000000000000000000000000000007562")
				sender := common.HexToAddress("0x0000000000000000000000000000000000007563")
				impl := common.HexToAddress("0x0000000000000000000000000000000000007564")
				sdb.CreateAccount(verifier)
				sdb.SetCode(verifier, []byte{byte(op)}, tracing.CodeChangeUnspecified)
				sdb.CreateAccount(impl)
				sdb.SetCode(impl, []byte{byte(vm.PUSH1), 0x03, byte(vm.PUSH1), 0x00, byte(vm.PUSH1), 0x00, byte(vm.APPROVE)}, tracing.CodeChangeUnspecified)
				sdb.CreateAccount(sender)
				sdb.SetCode(sender, types.AddressToEIP7851Delegation(impl), tracing.CodeChangeUnspecified)
				sdb.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

				bctx := vm.BlockContext{
					CanTransfer: func(db vm.StateDB, addr common.Address, amount *uint256.Int) bool {
						return db.GetBalance(addr).Cmp(amount) >= 0
					},
					Transfer: func(db vm.StateDB, from, to common.Address, amount *uint256.Int, _ *params.Rules) {
						db.SubBalance(from, amount, tracing.BalanceChangeTransfer)
						db.AddBalance(to, amount, tracing.BalanceChangeTransfer)
					},
					BlockNumber: big.NewInt(1),
					Time:        100,
					Random:      &common.Hash{},
					BaseFee:     big.NewInt(1),
					BlobBaseFee: big.NewInt(1),
					Coinbase:    common.HexToAddress("0xbeef"),
					GasLimit:    30_000_000,
				}
				evm := vm.NewEVM(bctx, sdb, &cfg, vm.Config{Tracer: tr.Hooks})
				rules := cfg.Rules(bctx.BlockNumber, true, bctx.Time)

				claim := make([]byte, 64)
				claim[0] = 1
				ftx := &types.FrameTx{
					ChainID: uint256.MustFromBig(cfg.ChainID),
					Sender:  sender,
					Fees:    types.Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: new(uint256.Int)},
					Frames: []types.Frame{
						{Mode: types.ModeProof, Target: &verifier, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int), Data: claim},
						{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
					},
				}
				tr.Hooks.OnTxStart(&tracing.VMContext{StateDB: sdb}, types.NewTx(ftx), sender)
				if _, err := vm.ExecuteFrameTx(evm, ftx, vm.ActivePrecompiles(rules), vm.FrameExecConfig{}); !errors.Is(err, vm.ErrFrameTxProofFailed) {
					t.Fatalf("expected ErrFrameTxProofFailed, got %v", err)
				}
			})
		}
	}
}
