package types

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// TestFrameTxJSONRejectsExcessFramesAndNonceKeys verifies P3-6: JSON decoding
// enforces the same frame-count cap (> 64) and empty nonceKeys invariant as RLP.
func TestFrameTxJSONRejectsExcessFramesAndNonceKeys(t *testing.T) {
	t.Run("TooManyFrames", func(t *testing.T) {
		frames := make([]Frame, params.FrameTxMaxFrames+1)
		for i := range frames {
			frames[i] = Frame{Mode: ModeDefault, Value: new(uint256.Int)}
		}
		payload := map[string]any{
			"type":                 "0x6",
			"chainId":              "0x1",
			"nonce":                "0x0",
			"sender":               "0x0000000000000000000000000000000000001234",
			"frames":               frames,
			"maxFee":               "0x100000",
			"maxPriorityFeePerGas": "0x0",
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		var tx Transaction
		if err := tx.UnmarshalJSON(raw); !errors.Is(err, ErrFrameTxInvalidFormat) {
			t.Fatalf("UnmarshalJSON with %d frames: err = %v, want ErrFrameTxInvalidFormat", len(frames), err)
		}
	})

	t.Run("NonEmptyNonceKeys", func(t *testing.T) {
		payload := map[string]any{
			"type":                 "0x6",
			"chainId":              "0x1",
			"nonce":                "0x0",
			"nonceKeys":            []string{"0x1"},
			"sender":               "0x0000000000000000000000000000000000001234",
			"frames":               []Frame{{Mode: ModeDefault, Value: new(uint256.Int)}},
			"maxFee":               "0x100000",
			"maxPriorityFeePerGas": "0x0",
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		var tx Transaction
		if err := tx.UnmarshalJSON(raw); !errors.Is(err, ErrFrameTxInvalidFormat) {
			t.Fatalf("UnmarshalJSON with non-empty nonceKeys: err = %v, want ErrFrameTxInvalidFormat", err)
		}
	})

	t.Run("ValidJSONAccepted", func(t *testing.T) {
		payload := map[string]any{
			"type":                 "0x6",
			"chainId":              "0x1",
			"nonce":                "0x0",
			"nonceKeys":            []string{},
			"sender":               "0x0000000000000000000000000000000000001234",
			"frames":               []Frame{{Mode: ModeDefault, Value: new(uint256.Int)}},
			"maxFee":               "0x100000",
			"maxPriorityFeePerGas": "0x0",
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		var tx Transaction
		if err := tx.UnmarshalJSON(raw); err != nil {
			t.Fatalf("UnmarshalJSON valid FrameTx failed: %v", err)
		}
		if tx.Type() != FrameTxType || len(tx.inner.(*FrameTx).Frames) != 1 {
			t.Fatalf("unexpected decoded FrameTx: type=%d", tx.Type())
		}
	})

	t.Run("GasLowerBoundVsStateDependent", func(t *testing.T) {
		customTarget := common.HexToAddress("0x0000000000000000000000000000000000009999")
		data := make([]byte, 4096)
		data[0] = 1
		ftx := &FrameTx{
			ChainID: uint256.NewInt(1),
			Sender:  common.HexToAddress("0x1234"),
			Fees:    Fees{MaxFee: uint256.NewInt(1e15), MaxPriorityFeePerGas: new(uint256.Int)},
			Frames: []Frame{
				{Mode: ModeProof, Target: &customTarget, GasLimits: Limits{Execution: 10_000}, Value: new(uint256.Int), Data: data},
			},
		}
		lowerBound := NewTx(ftx).Gas()
		stateExact, err := FrameTxMaxGasForState(ftx.Frames, ftx.Sender, func(common.Address) common.Hash {
			return common.HexToHash("0xdeadbeef")
		})
		if err != nil {
			t.Fatal(err)
		}
		if lowerBound >= stateExact {
			t.Fatalf("expected tx.Gas() lower bound (%d) < FrameTxMaxGasForState (%d) for non-canonical verifier", lowerBound, stateExact)
		}
	})
}
