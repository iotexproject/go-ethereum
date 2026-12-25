package native

import (
	"encoding/json"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

func TestCallTracerMultiFrameTx(t *testing.T) {
	tr, err := newCallTracer(nil, json.RawMessage(`{}`), params.AllDevChainProtocolChanges)
	if err != nil {
		t.Fatal(err)
	}
	sender := common.HexToAddress("0x1111")
	target1 := common.HexToAddress("0x2222")
	target2 := common.HexToAddress("0x3333")
	ftx := types.NewTx(&types.FrameTx{
		ChainID: uint256.NewInt(1337),
		Sender:  sender,
		Fees: types.Fees{
			MaxFee:               uint256.NewInt(1_000_000),
			MaxPriorityFeePerGas: new(uint256.Int),
		},
		Frames: []types.Frame{
			{Mode: types.ModeVerify, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			{Mode: types.ModeSender, Target: &target1, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
			{Mode: types.ModeSender, Target: &target2, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)},
		},
	})
	tr.Hooks.OnTxStart(&tracing.VMContext{}, ftx, sender)
	// Simulate 3 top-level frames entering/exiting at EVM depth 0.
	tr.Hooks.OnEnterV2(0, byte(vm.CALL), params.FrameTxEntryPoint, sender, nil, tracing.Gas{Execution: 50_000}, big.NewInt(0))
	tr.Hooks.OnExitV2(0, nil, tracing.Gas{Execution: 40_000}, nil, false)
	tr.Hooks.OnEnterV2(0, byte(vm.CALL), sender, target1, []byte{0x01}, tracing.Gas{Execution: 50_000}, big.NewInt(100))
	tr.Hooks.OnExitV2(0, []byte{0xaa}, tracing.Gas{Execution: 30_000}, nil, false)
	tr.Hooks.OnEnterV2(0, byte(vm.CALL), sender, target2, []byte{0x02}, tracing.Gas{Execution: 50_000}, big.NewInt(0))
	tr.Hooks.OnExitV2(0, nil, tracing.Gas{Execution: 45_000}, vm.ErrExecutionReverted, true)
	tr.Hooks.OnTxEndV2(&types.Receipt{GasUsed: 35_000}, nil, nil)

	raw, err := tr.GetResult()
	if err != nil {
		t.Fatalf("callTracer GetResult failed on multi-frame tx: %v", err)
	}
	var root struct {
		From  common.Address `json:"from"`
		Calls []struct {
			To    common.Address `json:"to"`
			Error string         `json:"error"`
		} `json:"calls"`
	}
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatalf("unmarshal callTracer result: %v", err)
	}
	if root.From != sender || len(root.Calls) != 3 {
		t.Fatalf("unexpected callTracer root: %+v", root)
	}
	if root.Calls[1].To != target1 || root.Calls[2].To != target2 || root.Calls[2].Error == "" {
		t.Fatalf("unexpected frame entries: %+v", root.Calls)
	}
}
