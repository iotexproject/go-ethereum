// Copyright 2026 The go-ethereum Authors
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
	"fmt"
	stdmath "math"
	"math/big"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// Frame receipt status codes (EIP-8141).
const (
	FrameStatusFailed  uint64 = 0
	FrameStatusSuccess uint64 = 1
	FrameStatusSkipped uint64 = 2
)

var (
	// ErrFrameTxInvalid is the shared sentinel error for invalid EIP-8141 frame
	// transactions (rejected before inclusion, as distinct from an included
	// transaction whose body frame reverted with ErrExecutionReverted).
	ErrFrameTxInvalid               = errors.New("invalid frame transaction")
	ErrFrameTxInvalidExecution      = fmt.Errorf("%w: invalid frame execution", ErrFrameTxInvalid)
	ErrFrameTxFeeCapTooLow          = fmt.Errorf("%w: max_fee below required base fee", ErrFrameTxInvalid)
	ErrFrameTxNonceMismatch         = fmt.Errorf("%w: nonce mismatch", ErrFrameTxInvalid)
	ErrFrameTxProofFailed           = fmt.Errorf("%w: proof failed", ErrFrameTxInvalid)
	ErrFrameTxVerifyFailed          = fmt.Errorf("%w: verify failed", ErrFrameTxInvalid)
	ErrFrameTxInvalidOrdering       = fmt.Errorf("%w: invalid prefix ordering", ErrFrameTxInvalid)
	ErrFrameTxNotApproved           = fmt.Errorf("%w: not approved", ErrFrameTxInvalid)
	ErrFrameTxCancelled             = errors.New("frame transaction cancelled")
	ErrFrameTxMissingSecp256k1Claim = errors.New("frame transaction SET_DELEGATE requires secp256k1 claim")
)

// FrameExecConfig controls host-specific fee settlement, prefix bounds, and
// log hooks when executing an EIP-8141 frame transaction.
//
// Pinned upstream baseline (IoTeX Atlantic / IIP-64 Rev 16):
//   - ethereum/go-ethereum#36378 (hegota-devnet-0@189a6185d5265d5ee1d0132b29c7cdd86df3cfe2)
//   - EIP-8141 / EIP-7851 @ 2a8d5a46622e01fe04eb602965c33fdd1cc6d57f
//   - EIP-8151 @ aa898f9d7fb96663cb153d90f97319749a0bffa0
//
// IoTeX Atlantic runs single-dimensional EVM gas (Prague + Bogota without
// Osaka/Amsterdam/EIP-8037/8038); frame.GasLimits.State must be 0.
type FrameExecConfig struct {
	// SkipCoinbaseFeeCredit skips direct Coinbase balance crediting inside
	// ExecuteFrameTx so hosts with custom rewarding protocols (e.g., IoTeX)
	// can route BurnedFee and PriorityFee through their own deposit path.
	SkipCoinbaseFeeCredit bool
	// TxHash, when non-zero and supported by StateDB, populates per-frame Logs
	// in the returned FrameReceipts.
	TxHash common.Hash
	// MaxPrefixGas optionally caps the cumulative execution gas limit of the
	// leading PROOF+VERIFY prefix in ExecuteFramePrefix. Zero means no cap.
	MaxPrefixGas uint64
	// ExpectedNonce, when non-nil in ExecuteFramePrefix, validates tx.Nonce
	// against *ExpectedNonce instead of evm.StateDB.GetNonce(tx.Sender). When
	// *ExpectedNonce differs from the current state nonce (e.g. a future queued
	// tx in a mempool), prefix execution skips StateDB.SetNonce during APPROVE
	// so StateDB adapters with strict sequential nonce checks do not panic.
	ExpectedNonce *uint64
}

// FramePrefixResult captures the validated payer, fee escrow, state read set,
// and block-environment dependency produced by ExecuteFramePrefix without
// executing SENDER or DEFAULT frames.
//
// Note: MaxCost depends on the current block's BaseFee (and BlobBaseFee) via
// types.FrameTxFeeBudget. Callers caching FramePrefixResult across blocks MUST
// recompute MaxCost (and re-check payer balance >= MaxCost) whenever BaseFee
// changes, even when ReadsBlockEnv is false and ReadAccounts are unchanged.
type FramePrefixResult struct {
	Payer         common.Address
	MaxCost       *big.Int
	MaxGas        uint64
	PrefixGasUsed uint64
	// ReadAccounts lists every account whose state was read during the prefix
	// (sorted lexicographically), allowing hosts to detect cross-account reads
	// or revalidate precisely when watched state changes.
	ReadAccounts []common.Address
	// ReadSlots maps each account whose storage slots were read during the
	// prefix to its sorted list of read storage keys.
	ReadSlots map[common.Address][]common.Hash
	// ReadsBlockEnv is true if any frame in the prefix executed a block-
	// environment or gas-price opcode (TIMESTAMP, NUMBER, BLOCKHASH, COINBASE,
	// PREVRANDAO/DIFFICULTY, GASLIMIT, BASEFEE, BLOBBASEFEE, or GASPRICE).
	// Callers caching prefix validity across blocks must revalidate whenever
	// ReadsBlockEnv is true.
	ReadsBlockEnv bool
}

type logReaderStateDB interface {
	GetLogs(hash common.Hash, blockNumber uint64, blockHash common.Hash, blockTime uint64) []*types.Log
}

// FrameExecResult captures the settled outcome of an EIP-8141 frame transaction.
type FrameExecResult struct {
	UsedGas       uint64
	MaxGas        uint64
	Payer         common.Address
	BurnedFee     *big.Int
	PriorityFee   *big.Int
	FrameReceipts []types.FrameReceipt
	Status        uint64
}

// readTrackingStateDB wraps a StateDB during ExecuteFramePrefix to record every
// account and storage slot read by the prefix.
type readTrackingStateDB struct {
	StateDB
	accounts map[common.Address]struct{}
	slots    map[common.Address]map[common.Hash]struct{}
}

func newReadTrackingStateDB(inner StateDB) *readTrackingStateDB {
	return &readTrackingStateDB{
		StateDB:  inner,
		accounts: make(map[common.Address]struct{}),
		slots:    make(map[common.Address]map[common.Hash]struct{}),
	}
}

func (r *readTrackingStateDB) noteAccount(addr common.Address) {
	r.accounts[addr] = struct{}{}
}

func (r *readTrackingStateDB) noteSlot(addr common.Address, key common.Hash) {
	r.accounts[addr] = struct{}{}
	m := r.slots[addr]
	if m == nil {
		m = make(map[common.Hash]struct{})
		r.slots[addr] = m
	}
	m[key] = struct{}{}
}

func (r *readTrackingStateDB) GetBalance(addr common.Address) *uint256.Int {
	r.noteAccount(addr)
	return r.StateDB.GetBalance(addr)
}

func (r *readTrackingStateDB) GetNonce(addr common.Address) uint64 {
	r.noteAccount(addr)
	return r.StateDB.GetNonce(addr)
}

func (r *readTrackingStateDB) GetCodeHash(addr common.Address) common.Hash {
	r.noteAccount(addr)
	return r.StateDB.GetCodeHash(addr)
}

func (r *readTrackingStateDB) GetCode(addr common.Address) []byte {
	r.noteAccount(addr)
	return r.StateDB.GetCode(addr)
}

func (r *readTrackingStateDB) GetCodeSize(addr common.Address) int {
	r.noteAccount(addr)
	return r.StateDB.GetCodeSize(addr)
}

func (r *readTrackingStateDB) GetState(addr common.Address, key common.Hash) common.Hash {
	r.noteSlot(addr, key)
	return r.StateDB.GetState(addr, key)
}

func (r *readTrackingStateDB) GetStateAndCommittedState(addr common.Address, key common.Hash) (common.Hash, common.Hash) {
	r.noteSlot(addr, key)
	return r.StateDB.GetStateAndCommittedState(addr, key)
}

func (r *readTrackingStateDB) Exist(addr common.Address) bool {
	r.noteAccount(addr)
	return r.StateDB.Exist(addr)
}

func (r *readTrackingStateDB) Empty(addr common.Address) bool {
	r.noteAccount(addr)
	return r.StateDB.Empty(addr)
}

func (r *readTrackingStateDB) sortedReadSet() ([]common.Address, map[common.Address][]common.Hash) {
	accts := make([]common.Address, 0, len(r.accounts))
	for a := range r.accounts {
		accts = append(accts, a)
	}
	slices.SortFunc(accts, func(a, b common.Address) int {
		return bytes.Compare(a[:], b[:])
	})
	slots := make(map[common.Address][]common.Hash, len(r.slots))
	for a, m := range r.slots {
		keys := make([]common.Hash, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b common.Hash) int {
			return bytes.Compare(a[:], b[:])
		})
		slots[a] = keys
	}
	return accts, slots
}

type readTrackingPendingStateDB struct {
	*readTrackingStateDB
	pds PendingDelegationStateDB
}

func (r *readTrackingPendingStateDB) GetPendingDelegation(addr common.Address) common.Address {
	r.noteAccount(addr)
	return r.pds.GetPendingDelegation(addr)
}

func (r *readTrackingPendingStateDB) SetPendingDelegation(addr, target common.Address) {
	r.pds.SetPendingDelegation(addr, target)
}

func (r *readTrackingPendingStateDB) ApplyPendingDelegations() {
	r.pds.ApplyPendingDelegations()
}

func (r *readTrackingPendingStateDB) ClearTransientStorage() {
	r.pds.ClearTransientStorage()
}

// ExecuteFrameTx validates and executes an EIP-8141 Type 0x06 frame transaction
// against evm, returning the settled gas, fee split, and per-frame receipts.
// Caller must invoke evm.StateDB.Prepare(...) with the active precompiles first,
// or let ExecuteFrameTx prepare access lists using the provided precompiles slice.
func ExecuteFrameTx(evm *EVM, tx *types.FrameTx, precompiles []common.Address, cfg FrameExecConfig) (*FrameExecResult, error) {
	if !evm.chainRules.IsBogota {
		return nil, fmt.Errorf("%w: EIP-8141 not active", ErrFrameTxInvalidExecution)
	}
	pds, ok := evm.StateDB.(PendingDelegationStateDB)
	if !ok {
		return nil, fmt.Errorf("%w: StateDB does not implement PendingDelegationStateDB", ErrFrameTxInvalidExecution)
	}
	if err := tx.ValidateStatic(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFrameTxInvalid, err)
	}
	if evm.chainConfig.ChainID != nil && tx.ChainID.CmpBig(evm.chainConfig.ChainID) != 0 {
		return nil, fmt.Errorf("%w: chain ID mismatch", ErrFrameTxInvalidExecution)
	}
	if have := evm.StateDB.GetNonce(tx.Sender); have != tx.Nonce {
		return nil, fmt.Errorf("%w: have %d, want %d", ErrFrameTxNonceMismatch, have, tx.Nonce)
	}

	intrinsicGas, err := types.FrameTxIntrinsicGas(tx.Frames, tx.Sender)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFrameTxInvalid, ErrGasUintOverflow)
	}
	floorDataGas, err := types.FrameTxFloorGasForState(tx.Frames, tx.Sender, evm.StateDB.GetCodeHash)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFrameTxInvalid, ErrGasUintOverflow)
	}
	executionGas, stateGas := types.FrameTxBudgetTotals(tx.Frames)
	if stdmath.MaxUint64-intrinsicGas < executionGas || stdmath.MaxUint64-(intrinsicGas+executionGas) < stateGas {
		return nil, fmt.Errorf("%w: %w", ErrFrameTxInvalid, ErrGasUintOverflow)
	}
	maxGas := max(intrinsicGas+executionGas, floorDataGas) + stateGas
	if maxGas > params.MaxTxGas {
		return nil, fmt.Errorf("%w: %w: transaction gas limit too high (cap: %d, derived: %d)", ErrFrameTxInvalid, types.ErrFrameTxInvalidFormat, params.MaxTxGas, maxGas)
	}

	baseFee := new(uint256.Int)
	if evm.Context.BaseFee != nil {
		var overflow bool
		baseFee, overflow = uint256.FromBig(evm.Context.BaseFee)
		if overflow {
			return nil, fmt.Errorf("%w: invalid baseFee: %v", ErrFrameTxInvalid, evm.Context.BaseFee)
		}
	}
	blobGas := uint64(len(tx.BlobVersionedHashes)) * params.BlobTxBlobGasPerBlob
	blobBaseFee := new(uint256.Int)
	if evm.Context.BlobBaseFee != nil {
		var overflow bool
		blobBaseFee, overflow = uint256.FromBig(evm.Context.BlobBaseFee)
		if overflow {
			return nil, fmt.Errorf("%w: invalid blobBaseFee: %v", ErrFrameTxInvalid, evm.Context.BlobBaseFee)
		}
	}

	maxFee := tx.Fees.MaxFee
	if maxFee == nil {
		maxFee = new(uint256.Int)
	}
	tipCap := tx.Fees.MaxPriorityFeePerGas
	if tipCap == nil {
		tipCap = new(uint256.Int)
	}
	maxCost, gasPrice, ok := types.FrameTxFeeBudget(maxFee, tipCap, maxGas, blobGas, baseFee, blobBaseFee)
	if !ok {
		return nil, fmt.Errorf("%w: sender %s maxFee %s", ErrFrameTxFeeCapTooLow, tx.Sender.Hex(), maxFee)
	}

	txSnapshot := evm.StateDB.Snapshot()
	txSuccess := false
	defer func() {
		if !txSuccess {
			evm.StateDB.RevertToSnapshot(txSnapshot)
		}
	}()

	evm.StateDB.Prepare(evm.chainRules, tx.Sender, evm.Context.Coinbase, nil, precompiles, nil)

	prevOrigin := evm.TxContext.Origin
	prevGasPrice := evm.TxContext.GasPrice
	prevBlobHashes := evm.TxContext.BlobHashes
	prevFrameCtx := evm.TxContext.FrameContext
	defer func() {
		evm.TxContext.Origin = prevOrigin
		evm.TxContext.GasPrice = prevGasPrice
		evm.TxContext.BlobHashes = prevBlobHashes
		evm.TxContext.FrameContext = prevFrameCtx
	}()

	sigHash := tx.SigHash()
	frameCtx := &FrameContext{
		Sender:               tx.Sender,
		Nonce:                tx.Nonce,
		MaxPriorityFeePerGas: tipCap.Clone(),
		MaxFee:               maxFee.Clone(),
		MaxCost:              maxCost.Clone(),
		SigHash:              sigHash,
		Frames:               tx.Frames,
		Claims:               types.FrameTxClaims(tx.Frames, tx.Sender, sigHash),
	}
	evm.TxContext.GasPrice = gasPrice.Clone()
	evm.TxContext.BlobHashes = tx.BlobVersionedHashes
	evm.TxContext.FrameContext = frameCtx

	logReader, hasLogReader := evm.StateDB.(logReaderStateDB)
	var logOffsets []int
	if hasLogReader && cfg.TxHash != (common.Hash{}) {
		logOffsets = make([]int, len(tx.Frames)+1)
		logOffsets[0] = len(logReader.GetLogs(cfg.TxHash, 0, common.Hash{}, 0))
	}

	var (
		skipBatch     bool
		batchStart    = -1
		batchSnapshot int
		batchCtx      FrameContextSnapshot
	)

	for i := range tx.Frames {
		if evm.Cancelled() {
			return nil, fmt.Errorf("%w: frame %d", ErrFrameTxCancelled, i)
		}
		frame := &tx.Frames[i]
		frameCtx.CurrentFrame = i
		hasBatchFlag := frame.Flags&types.AtomicBatchFlag != 0
		if logOffsets != nil {
			logOffsets[i+1] = logOffsets[i]
		}

		if skipBatch {
			frameCtx.Receipts = append(frameCtx.Receipts, types.FrameReceipt{Status: FrameStatusSkipped})
			skipBatch = hasBatchFlag
			continue
		}
		if hasBatchFlag && batchStart < 0 {
			batchStart = i
			batchSnapshot = evm.StateDB.Snapshot()
			batchCtx = frameCtx.Snapshot()
		}

		caller := params.FrameTxEntryPoint
		if frame.Mode == types.ModeSender {
			if !frameCtx.SenderApproved {
				return nil, fmt.Errorf("%w: SENDER frame before execution approval", ErrFrameTxNotApproved)
			}
			caller = tx.Sender
		}
		evm.TxContext.Origin = caller
		pds.ClearTransientStorage()

		if frame.Mode == types.ModeProof {
			if !verifyProofFrame(evm, frameCtx, frame, precompiles) {
				if evm.Cancelled() {
					return nil, fmt.Errorf("%w: proof frame %d", ErrFrameTxCancelled, i)
				}
				return nil, fmt.Errorf("%w: proof frame %d claim does not hold", ErrFrameTxProofFailed, i)
			}
			if evm.Cancelled() {
				return nil, fmt.Errorf("%w: proof frame %d", ErrFrameTxCancelled, i)
			}
			frameCtx.Receipts = append(frameCtx.Receipts, types.FrameReceipt{
				Status:  FrameStatusSuccess,
				GasUsed: frame.GasLimits.Execution,
			})
			continue
		}

		entryCtx := frameCtx.Snapshot()
		frameSnapshot := evm.StateDB.Snapshot()
		receipt, vmerr := executeNonProofFrame(evm, frameCtx, frame, caller, precompiles)
		if evm.Cancelled() {
			return nil, fmt.Errorf("%w: frame %d", ErrFrameTxCancelled, i)
		}
		if vmerr != nil {
			evm.StateDB.RevertToSnapshot(frameSnapshot)
			frameCtx.RestoreSnapshot(entryCtx)
			if frame.Mode == types.ModeVerify {
				return nil, fmt.Errorf("%w: VERIFY frame %d failed: %v", ErrFrameTxVerifyFailed, i, vmerr)
			}
		} else {
			pds.ApplyPendingDelegations()
		}
		frameCtx.Receipts = append(frameCtx.Receipts, receipt)
		if logOffsets != nil {
			logOffsets[i+1] = len(logReader.GetLogs(cfg.TxHash, 0, common.Hash{}, 0))
		}

		if receipt.Status == FrameStatusFailed && batchStart >= 0 {
			evm.StateDB.RevertToSnapshot(batchSnapshot)
			executed := slices.Clone(frameCtx.Receipts[batchStart:])
			frameCtx.RestoreSnapshot(batchCtx)
			for j, r := range executed {
				frameCtx.Receipts = append(frameCtx.Receipts, types.FrameReceipt{
					Status:  r.Status,
					GasUsed: r.GasUsed,
				})
				if logOffsets != nil {
					logOffsets[batchStart+j+1] = logOffsets[batchStart]
				}
			}
			skipBatch = hasBatchFlag
		}
		if skipBatch || !hasBatchFlag {
			batchStart = -1
		}
	}

	if frameCtx.Payer == nil {
		return nil, fmt.Errorf("%w: no frame approved gas payment", ErrFrameTxNotApproved)
	}
	if logOffsets != nil {
		logs := logReader.GetLogs(cfg.TxHash, 0, common.Hash{}, 0)
		for i := range frameCtx.Receipts {
			frameLogs := []*types.Log{}
			if start, end := logOffsets[i], logOffsets[i+1]; end > start && end <= len(logs) {
				frameLogs = logs[start:end]
			}
			frameCtx.Receipts[i].Logs = frameLogs
		}
	}

	var unusedGas uint64
	for i := range frameCtx.Receipts {
		receipt := &frameCtx.Receipts[i]
		limits := &tx.Frames[i].GasLimits
		if receipt.GasUsed > limits.Execution {
			return nil, fmt.Errorf("frame %d gas usage %d exceeds budget %d", i, receipt.GasUsed, limits.Execution)
		}
		unusedGas += limits.Execution - receipt.GasUsed
		unusedGas += limits.State
	}

	gasUsedBeforeRefund := intrinsicGas + executionGas + stateGas - unusedGas
	refund := gasUsedBeforeRefund / params.RefundQuotientEIP3529
	if r := evm.StateDB.GetRefund(); refund > r {
		refund = r
	}
	gasUsed := gasUsedBeforeRefund - refund
	if gasUsed < floorDataGas {
		gasUsed = floorDataGas
	}

	burned := new(uint256.Int).SetUint64(gasUsed)
	burned.Mul(burned, baseFee)
	if blobGas > 0 {
		blobFee := new(uint256.Int).SetUint64(blobGas)
		blobFee.Mul(blobFee, blobBaseFee)
		burned.Add(burned, blobFee)
	}
	if burned.Gt(frameCtx.MaxCost) {
		return nil, fmt.Errorf("frame transaction burned fee exceeds escrow: %v > %v", burned, frameCtx.MaxCost)
	}
	left := new(uint256.Int).Sub(frameCtx.MaxCost, burned)
	priorityFee := new(uint256.Int).SetUint64(gasUsed)
	if _, overflow := priorityFee.MulOverflow(priorityFee, tipCap); overflow || priorityFee.Gt(left) {
		priorityFee.Set(left)
	}
	payerRefund := new(uint256.Int).Sub(left, priorityFee)
	if !payerRefund.IsZero() {
		evm.StateDB.AddBalance(*frameCtx.Payer, payerRefund, tracing.BalanceIncreaseGasReturn)
	}
	if !cfg.SkipCoinbaseFeeCredit && !priorityFee.IsZero() {
		evm.StateDB.AddBalance(evm.Context.Coinbase, priorityFee, tracing.BalanceIncreaseRewardTransactionFee)
	}

	txSuccess = true
	return &FrameExecResult{
		UsedGas:       gasUsed,
		MaxGas:        maxGas,
		Payer:         *frameCtx.Payer,
		BurnedFee:     burned.ToBig(),
		PriorityFee:   priorityFee.ToBig(),
		FrameReceipts: frameCtx.Receipts,
		Status:        types.FrameTxStatus(frameCtx.Receipts),
	}, nil
}

// ExecuteFramePrefix validates the leading PROOF+VERIFY prefix of a Type 0x06
// frame transaction without executing any SENDER or DEFAULT body frames.
//
// It enforces structural pool rules (all PROOF/VERIFY frames must precede any
// SENDER/DEFAULT frame; optional cfg.MaxPrefixGas caps prefix execution gas),
// requires both execution and payment approval within the prefix, fails with
// ErrFrameTxCancelled if evm.Cancel() is triggered, records all read accounts
// and storage slots in FramePrefixResult, and reverts persistent state via
// StateDB snapshot on return (note: Prepare resets the EIP-2929 access list
// and transient storage, which are not restored after return).
func ExecuteFramePrefix(evm *EVM, tx *types.FrameTx, precompiles []common.Address, cfg FrameExecConfig) (*FramePrefixResult, error) {
	if !evm.chainRules.IsBogota {
		return nil, fmt.Errorf("%w: EIP-8141 not active", ErrFrameTxInvalidExecution)
	}
	origPDS, ok := evm.StateDB.(PendingDelegationStateDB)
	if !ok {
		return nil, fmt.Errorf("%w: StateDB does not implement PendingDelegationStateDB", ErrFrameTxInvalidExecution)
	}
	if err := tx.ValidateStatic(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFrameTxInvalid, err)
	}
	if evm.chainConfig.ChainID != nil && tx.ChainID.CmpBig(evm.chainConfig.ChainID) != 0 {
		return nil, fmt.Errorf("%w: chain ID mismatch", ErrFrameTxInvalidExecution)
	}
	stateNonce := evm.StateDB.GetNonce(tx.Sender)
	expectedNonce := stateNonce
	if cfg.ExpectedNonce != nil {
		if *cfg.ExpectedNonce < stateNonce {
			return nil, fmt.Errorf("%w: expected nonce %d below state nonce %d", ErrFrameTxNonceMismatch, *cfg.ExpectedNonce, stateNonce)
		}
		expectedNonce = *cfg.ExpectedNonce
	}
	if tx.Nonce != expectedNonce {
		return nil, fmt.Errorf("%w: have %d, want %d", ErrFrameTxNonceMismatch, expectedNonce, tx.Nonce)
	}

	// Enforce contiguous prefix structure: leading PROOF/VERIFY frames only;
	// reject any PROOF or VERIFY frame placed after a SENDER/DEFAULT body frame.
	prefixEnd := 0
	var prefixGasBudget uint64
	seenBody := false
	for i := range tx.Frames {
		mode := tx.Frames[i].Mode
		if mode == types.ModeProof || mode == types.ModeVerify {
			if seenBody {
				return nil, fmt.Errorf("%w: PROOF/VERIFY frame %d after body frame", ErrFrameTxInvalidOrdering, i)
			}
			if stdmath.MaxUint64-prefixGasBudget < tx.Frames[i].GasLimits.Execution {
				return nil, fmt.Errorf("%w: %w", ErrFrameTxInvalid, ErrGasUintOverflow)
			}
			prefixGasBudget += tx.Frames[i].GasLimits.Execution
			prefixEnd = i + 1
		} else {
			seenBody = true
		}
	}
	if prefixEnd == 0 {
		return nil, fmt.Errorf("%w: frame tx has no leading PROOF/VERIFY prefix", ErrFrameTxInvalidOrdering)
	}
	if cfg.MaxPrefixGas > 0 && prefixGasBudget > cfg.MaxPrefixGas {
		return nil, fmt.Errorf("%w: prefix gas %d exceeds cap %d", ErrFrameTxInvalidExecution, prefixGasBudget, cfg.MaxPrefixGas)
	}

	intrinsicGas, err := types.FrameTxIntrinsicGas(tx.Frames, tx.Sender)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFrameTxInvalid, ErrGasUintOverflow)
	}
	floorDataGas, err := types.FrameTxFloorGasForState(tx.Frames, tx.Sender, evm.StateDB.GetCodeHash)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFrameTxInvalid, ErrGasUintOverflow)
	}
	executionGas, stateGas := types.FrameTxBudgetTotals(tx.Frames)
	if stdmath.MaxUint64-intrinsicGas < executionGas || stdmath.MaxUint64-(intrinsicGas+executionGas) < stateGas {
		return nil, fmt.Errorf("%w: %w", ErrFrameTxInvalid, ErrGasUintOverflow)
	}
	maxGas := max(intrinsicGas+executionGas, floorDataGas) + stateGas
	if maxGas > params.MaxTxGas {
		return nil, fmt.Errorf("%w: %w: transaction gas limit too high (cap: %d, derived: %d)", ErrFrameTxInvalid, types.ErrFrameTxInvalidFormat, params.MaxTxGas, maxGas)
	}

	baseFee := new(uint256.Int)
	if evm.Context.BaseFee != nil {
		var overflow bool
		baseFee, overflow = uint256.FromBig(evm.Context.BaseFee)
		if overflow {
			return nil, fmt.Errorf("%w: invalid baseFee: %v", ErrFrameTxInvalid, evm.Context.BaseFee)
		}
	}
	blobGas := uint64(len(tx.BlobVersionedHashes)) * params.BlobTxBlobGasPerBlob
	blobBaseFee := new(uint256.Int)
	if evm.Context.BlobBaseFee != nil {
		var overflow bool
		blobBaseFee, overflow = uint256.FromBig(evm.Context.BlobBaseFee)
		if overflow {
			return nil, fmt.Errorf("%w: invalid blobBaseFee: %v", ErrFrameTxInvalid, evm.Context.BlobBaseFee)
		}
	}

	maxFee := tx.Fees.MaxFee
	if maxFee == nil {
		maxFee = new(uint256.Int)
	}
	tipCap := tx.Fees.MaxPriorityFeePerGas
	if tipCap == nil {
		tipCap = new(uint256.Int)
	}
	maxCost, gasPrice, ok := types.FrameTxFeeBudget(maxFee, tipCap, maxGas, blobGas, baseFee, blobBaseFee)
	if !ok {
		return nil, fmt.Errorf("%w: sender %s maxFee %s", ErrFrameTxFeeCapTooLow, tx.Sender.Hex(), maxFee)
	}

	// Wrap StateDB to record every account and storage slot read during prefix execution.
	origStateDB := evm.StateDB
	tracker := newReadTrackingStateDB(origStateDB)
	pds := &readTrackingPendingStateDB{readTrackingStateDB: tracker, pds: origPDS}
	evm.StateDB = pds
	defer func() {
		evm.StateDB = origStateDB
	}()

	txSnapshot := evm.StateDB.Snapshot()
	defer evm.StateDB.RevertToSnapshot(txSnapshot)

	evm.StateDB.Prepare(evm.chainRules, tx.Sender, evm.Context.Coinbase, nil, precompiles, nil)

	prevOrigin := evm.TxContext.Origin
	prevGasPrice := evm.TxContext.GasPrice
	prevBlobHashes := evm.TxContext.BlobHashes
	prevFrameCtx := evm.TxContext.FrameContext
	defer func() {
		evm.TxContext.Origin = prevOrigin
		evm.TxContext.GasPrice = prevGasPrice
		evm.TxContext.BlobHashes = prevBlobHashes
		evm.TxContext.FrameContext = prevFrameCtx
	}()

	sigHash := tx.SigHash()
	frameCtx := &FrameContext{
		Sender:               tx.Sender,
		Nonce:                tx.Nonce,
		MaxPriorityFeePerGas: tipCap.Clone(),
		MaxFee:               maxFee.Clone(),
		MaxCost:              maxCost.Clone(),
		SigHash:              sigHash,
		Frames:               tx.Frames,
		Claims:               types.FrameTxClaims(tx.Frames, tx.Sender, sigHash),
		SkipNonceIncrement:   cfg.ExpectedNonce != nil && *cfg.ExpectedNonce != stateNonce,
	}
	evm.TxContext.GasPrice = gasPrice.Clone()
	evm.TxContext.BlobHashes = tx.BlobVersionedHashes
	evm.TxContext.FrameContext = frameCtx

	var prefixGasUsed uint64

	for i := 0; i < prefixEnd; i++ {
		if evm.Cancelled() {
			return nil, fmt.Errorf("%w: prefix frame %d", ErrFrameTxCancelled, i)
		}
		frame := &tx.Frames[i]
		frameCtx.CurrentFrame = i
		evm.TxContext.Origin = params.FrameTxEntryPoint
		pds.ClearTransientStorage()

		if frame.Mode == types.ModeProof {
			if !verifyProofFrame(evm, frameCtx, frame, precompiles) {
				if evm.Cancelled() {
					return nil, fmt.Errorf("%w: proof frame %d", ErrFrameTxCancelled, i)
				}
				return nil, fmt.Errorf("%w: proof frame %d claim does not hold", ErrFrameTxProofFailed, i)
			}
			if evm.Cancelled() {
				return nil, fmt.Errorf("%w: proof frame %d", ErrFrameTxCancelled, i)
			}
			prefixGasUsed += frame.GasLimits.Execution
			frameCtx.Receipts = append(frameCtx.Receipts, types.FrameReceipt{
				Status:  FrameStatusSuccess,
				GasUsed: frame.GasLimits.Execution,
			})
			continue
		}

		entryCtx := frameCtx.Snapshot()
		frameSnapshot := evm.StateDB.Snapshot()
		receipt, vmerr := executeNonProofFrame(evm, frameCtx, frame, params.FrameTxEntryPoint, precompiles)
		if evm.Cancelled() {
			return nil, fmt.Errorf("%w: VERIFY frame %d", ErrFrameTxCancelled, i)
		}
		if vmerr != nil {
			evm.StateDB.RevertToSnapshot(frameSnapshot)
			frameCtx.RestoreSnapshot(entryCtx)
			return nil, fmt.Errorf("%w: VERIFY frame %d failed: %v", ErrFrameTxVerifyFailed, i, vmerr)
		}
		prefixGasUsed += receipt.GasUsed
		frameCtx.Receipts = append(frameCtx.Receipts, receipt)
	}

	if !frameCtx.SenderApproved || frameCtx.Payer == nil {
		return nil, fmt.Errorf("%w: prefix did not approve execution and payment", ErrFrameTxNotApproved)
	}
	readAccounts, readSlots := tracker.sortedReadSet()
	return &FramePrefixResult{
		Payer:         *frameCtx.Payer,
		MaxCost:       maxCost.ToBig(),
		MaxGas:        maxGas,
		PrefixGasUsed: prefixGasUsed,
		ReadAccounts:  readAccounts,
		ReadSlots:     readSlots,
		ReadsBlockEnv: frameCtx.ReadsBlockEnv,
	}, nil
}

func verifyProofFrame(evm *EVM, frameCtx *FrameContext, frame *types.Frame, precompiles []common.Address) bool {
	verifier := frame.ResolvedTarget(frameCtx.Sender)
	if proto, ok := LookupProtocolVerifier(evm.chainRules, verifier); ok {
		if frame.GasLimits.Execution < params.WarmStorageReadCostEIP2929+proto.Gas {
			return false
		}
		return proto.Verify(frame.VerifierInput(frameCtx.SigHash))
	}
	if slices.Contains(precompiles, verifier) {
		return false
	}
	if frame.GasLimits.Execution < params.ColdAccountAccessCostEIP2929 {
		return false
	}
	budget := frame.GasLimits.Execution - params.ColdAccountAccessCostEIP2929
	code := evm.StateDB.GetCode(verifier)
	if _, delegated := types.ParseDelegationForFork(code, evm.chainRules.IsBogota); delegated || len(code) == 0 {
		return false
	}
	snapshot := evm.StateDB.Snapshot()
	_, _, err := evm.StaticCall(params.FrameTxEntryPoint, verifier, frame.VerifierInput(frameCtx.SigHash), GasBudget{ExecutionGas: budget})
	evm.StateDB.RevertToSnapshot(snapshot)
	return err == nil
}

func executeNonProofFrame(evm *EVM, frameCtx *FrameContext, frame *types.Frame, caller common.Address, precompiles []common.Address) (types.FrameReceipt, error) {
	target := frame.ResolvedTarget(frameCtx.Sender)
	gas := frame.GasLimits.Execution

	chargeAccess := func(addr common.Address) ([]byte, bool) {
		cost := params.ColdAccountAccessCostEIP2929
		if evm.StateDB.AddressInAccessList(addr) {
			cost = params.WarmStorageReadCostEIP2929
		}
		if gas < cost {
			return nil, false
		}
		gas -= cost
		evm.StateDB.AddAddressToAccessList(addr)
		return evm.StateDB.GetCode(addr), true
	}

	code, ok := chargeAccess(target)
	if !ok {
		return types.FrameReceipt{Status: FrameStatusFailed, GasUsed: frame.GasLimits.Execution}, ErrOutOfGas
	}

	mkReceipt := func(remGas uint64, err error) (types.FrameReceipt, error) {
		if err != nil && !errors.Is(err, ErrExecutionReverted) {
			remGas = 0
		}
		status := FrameStatusSuccess
		if err != nil {
			status = FrameStatusFailed
		}
		return types.FrameReceipt{
			Status:  status,
			GasUsed: frame.GasLimits.Execution - remGas,
		}, err
	}

	isProto := evm.IsProtocolVerifier(target)
	if frame.Mode == types.ModeVerify && len(code) == 0 && !isProto && !slices.Contains(precompiles, target) {
		allowedScope := frame.Flags & types.ApproveScopeMask
		if allowedScope == types.ApproveNone || len(frame.Data) != 0 || !frameCtx.ProvesSecp256k1Signature(target) {
			return mkReceipt(gas, ErrExecutionReverted)
		}
		if approveCreatesEmptySender(evm, frameCtx, target, allowedScope) {
			if gas < params.CallNewAccountGas {
				return mkReceipt(0, ErrOutOfGas)
			}
			gas -= params.CallNewAccountGas
		}
		if err := FrameApprove(evm.StateDB, frameCtx, allowedScope); err != nil {
			return mkReceipt(gas, err)
		}
		return mkReceipt(gas, nil)
	}

	value := frame.Value
	if value == nil {
		value = new(uint256.Int)
	}
	if !value.IsZero() && evm.StateDB.GetBalance(caller).Cmp(value) < 0 {
		return types.FrameReceipt{
			Status:  FrameStatusFailed,
			GasUsed: frame.GasLimits.Execution - gas,
		}, ErrInsufficientBalance
	}
	if !evm.chainRules.IsAmsterdam && !value.IsZero() && evm.StateDB.Empty(target) {
		if gas < params.CallNewAccountGas {
			return mkReceipt(0, ErrOutOfGas)
		}
		gas -= params.CallNewAccountGas
	}

	// Codeless sender default code for EIP-7851 permanent delegation upgrade.
	if frame.Mode == types.ModeSender && target == frameCtx.Sender && len(code) == 0 && bytes.HasPrefix(frame.Data, types.FrameTxSetDelegateSelector) {
		if len(frame.Data) != types.FrameTxSetDelegateDataLength {
			return mkReceipt(gas, ErrExecutionReverted)
		}
		delegate := common.BytesToAddress(frame.Data[len(types.FrameTxSetDelegateSelector):])
		if delegate == (common.Address{}) {
			// Per EIP-7851 (2a8d5a46), zero target reverts (preserving unused frame gas).
			return mkReceipt(gas, ErrExecutionReverted)
		}
		if !frameCtx.ProvesSecp256k1Signature(frameCtx.Sender) {
			return mkReceipt(gas, fmt.Errorf("%w: %w", ErrExecutionReverted, ErrFrameTxMissingSecp256k1Claim))
		}
		// Charge unified EIP-2929 account access cost (2,600 cold / 100 warm,
		// matching SETSELFDELEGATE) for inspecting target's code.
		accessCost := params.ColdAccountAccessCostEIP2929
		if evm.StateDB.AddressInAccessList(delegate) {
			accessCost = params.WarmStorageReadCostEIP2929
		}
		if gas < accessCost {
			return mkReceipt(0, ErrOutOfGas)
		}
		gas -= accessCost
		evm.StateDB.AddAddressToAccessList(delegate)
		delegateCode := evm.StateDB.GetCode(delegate)

		// Reject self, precompiles, protocol verifiers (0x81a1), codeless
		// addresses, and already-delegated targets (0xef0100 / 0xef0101).
		// Every rejected SET_DELEGATE target reverts, preserving unused frame gas.
		if delegate == frameCtx.Sender || evm.IsProtocolVerifier(delegate) || slices.Contains(precompiles, delegate) ||
			len(delegateCode) == 0 || isDelegationCode(delegateCode) {
			return mkReceipt(gas, fmt.Errorf("%w: %w", ErrExecutionReverted, ErrSelfDelegateInvalidTarget))
		}
		if _, isPre := evm.precompile(delegate); isPre {
			return mkReceipt(gas, fmt.Errorf("%w: %w", ErrExecutionReverted, ErrSelfDelegateInvalidTarget))
		}
		if evm.Context.CanSetDelegation != nil {
			if err := evm.Context.CanSetDelegation(evm.StateDB, frameCtx.Sender, delegate, true); err != nil {
				return mkReceipt(gas, fmt.Errorf("%w: %w", ErrExecutionReverted, err))
			}
		}
		writeCost := params.SetSelfDelegateWriteGas
		if !evm.chainRules.IsAmsterdam && evm.StateDB.Empty(frameCtx.Sender) {
			writeCost += params.CallNewAccountGas
		}
		if gas < writeCost {
			return mkReceipt(0, ErrOutOfGas)
		}
		gas -= writeCost
		pds, ok := evm.StateDB.(PendingDelegationStateDB)
		if !ok {
			return mkReceipt(gas, ErrExecutionReverted)
		}
		pds.SetPendingDelegation(frameCtx.Sender, delegate)
		return mkReceipt(gas, nil)
	}

	if addr, delegated := types.ParseDelegationForFork(code, evm.chainRules.IsBogota); delegated && !isProto {
		if _, ok := chargeAccess(addr); !ok {
			return types.FrameReceipt{Status: FrameStatusFailed, GasUsed: frame.GasLimits.Execution}, ErrOutOfGas
		}
	}

	var (
		leftover GasBudget
		vmerr    error
	)
	if frame.Mode == types.ModeVerify {
		_, leftover, vmerr = evm.StaticCall(caller, target, frame.Data, GasBudget{ExecutionGas: gas})
	} else {
		_, leftover, vmerr = evm.Call(caller, target, frame.Data, GasBudget{ExecutionGas: gas}, value)
	}
	return mkReceipt(leftover.ExecutionGas, vmerr)
}
