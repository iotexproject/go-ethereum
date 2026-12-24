package core

import (
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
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
