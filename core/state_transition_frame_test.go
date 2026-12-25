package core

import (
	"bytes"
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

func TestTransactionToMessageRejectsFrameTx(t *testing.T) {
	ftx := types.NewTx(&types.FrameTx{
		ChainID: uint256.NewInt(1337),
		Sender:  common.HexToAddress("0x1234"),
		Fees: types.Fees{
			MaxFee:               uint256.NewInt(100),
			MaxPriorityFeePerGas: new(uint256.Int),
		},
		Frames: []types.Frame{{Mode: types.ModeDefault, Value: new(uint256.Int)}},
	})
	signer := types.NewBogotaSigner(big.NewInt(1337))
	_, err := TransactionToMessage(ftx, signer, big.NewInt(1))
	if !errors.Is(err, types.ErrFrameTxNoOuterSender) {
		t.Fatalf("TransactionToMessage(FrameTx) = %v, want ErrFrameTxNoOuterSender", err)
	}
}

// TestExecuteCreateAppliesSetSelfDelegate verifies P3-5: a contract-creation
// transaction whose initcode triggers SETSELFDELEGATE applies the pending
// delegation upon success, matching executeCall and iotex-core.
func TestExecuteCreateAppliesSetSelfDelegate(t *testing.T) {
	cfg := *params.AllDevChainProtocolChanges
	zero := uint64(0)
	cfg.PragueTime = &zero
	cfg.OsakaTime = nil
	cfg.AmsterdamTime = nil
	cfg.BogotaTime = &zero

	db := state.NewDatabaseForTesting()
	sdb, err := state.New(types.EmptyRootHash, db)
	if err != nil {
		t.Fatal(err)
	}

	creator := common.HexToAddress("0x000000000000000000000000000000000000c100")
	delegatedAcct := common.HexToAddress("0x000000000000000000000000000000000000c200")
	impl1 := common.HexToAddress("0x000000000000000000000000000000000000c300")
	impl2 := common.HexToAddress("0x000000000000000000000000000000000000c400")

	// impl1: PUSH20 impl2; SETSELFDELEGATE
	impl1Code := append([]byte{byte(vm.PUSH20)}, impl2.Bytes()...)
	impl1Code = append(impl1Code, byte(vm.SETSELFDELEGATE))

	sdb.CreateAccount(creator)
	sdb.AddBalance(creator, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
	sdb.CreateAccount(impl1)
	sdb.SetCode(impl1, impl1Code, tracing.CodeChangeUnspecified)
	sdb.CreateAccount(impl2)
	sdb.SetCode(impl2, []byte{byte(vm.STOP)}, tracing.CodeChangeUnspecified)
	sdb.CreateAccount(delegatedAcct)
	sdb.SetCode(delegatedAcct, types.AddressToDelegation(impl1), tracing.CodeChangeUnspecified)

	// Initcode: CALL(gas=50000, delegatedAcct, 0, 0, 0, 0, 0); STOP
	initCode := []byte{
		byte(vm.PUSH1), 0x00, // retSize
		byte(vm.PUSH1), 0x00, // retOffset
		byte(vm.PUSH1), 0x00, // argSize
		byte(vm.PUSH1), 0x00, // argOffset
		byte(vm.PUSH1), 0x00, // value
	}
	initCode = append(initCode, byte(vm.PUSH20))
	initCode = append(initCode, delegatedAcct.Bytes()...)
	initCode = append(initCode,
		byte(vm.PUSH2), 0xc3, 0x50, // gas = 50000
		byte(vm.CALL),
		byte(vm.POP),
		byte(vm.STOP),
	)

	bctx := vm.BlockContext{
		CanTransfer: CanTransfer,
		Transfer:    Transfer,
		GetHash:     func(uint64) common.Hash { return common.Hash{} },
		BlockNumber: big.NewInt(1),
		Time:        100,
		Random:      &common.Hash{},
		BaseFee:     big.NewInt(1),
		BlobBaseFee: big.NewInt(1),
		Coinbase:    common.HexToAddress("0xbeef"),
		GasLimit:    30_000_000,
	}
	evm := vm.NewEVM(bctx, sdb, &cfg, vm.Config{})
	msg := &Message{
		From:      creator,
		To:        nil, // contract creation
		Nonce:     0,
		Value:     uint256.NewInt(0),
		GasLimit:  500_000,
		GasPrice:  uint256.NewInt(1),
		GasFeeCap: uint256.NewInt(1),
		GasTipCap: uint256.NewInt(0),
		Data:      initCode,
	}
	gp := NewGasPool(30_000_000)
	res, err := ApplyMessage(evm, msg, gp)
	if err != nil {
		t.Fatalf("ApplyMessage failed: %v", err)
	}
	if res.Failed() {
		t.Fatalf("contract creation failed: %v", res.Err)
	}
	wantCode := types.AddressToEIP7851Delegation(impl2)
	if got := sdb.GetCode(delegatedAcct); !bytes.Equal(got, wantCode) {
		t.Fatalf("delegatedAcct code = %x, want %x (executeCreate must apply pending SETSELFDELEGATE)", got, wantCode)
	}
}
