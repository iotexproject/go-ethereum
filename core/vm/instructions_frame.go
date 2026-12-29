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
	"errors"
	stdmath "math"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

var (
	errNoFrameContext = errors.New("no frame transaction context")
	errInvalidTxParam = errors.New("invalid tx parameter")
)

// PendingDelegationStateDB is an optional extension implemented by StateDB
// backends supporting EIP-7851 deferred delegations and EIP-8141 per-frame
// transient-storage clearing.
type PendingDelegationStateDB interface {
	GetPendingDelegation(addr common.Address) common.Address
	SetPendingDelegation(addr, target common.Address)
	ApplyPendingDelegations()
	ClearTransientStorage()
}

// FrameContext holds the transaction-scoped state of an executing EIP-8141
// frame transaction.
type FrameContext struct {
	Sender               common.Address
	Nonce                uint64
	MaxPriorityFeePerGas *uint256.Int
	MaxFee               *uint256.Int
	MaxCost              *uint256.Int
	SigHash              common.Hash
	Frames               []types.Frame
	Claims               map[types.Claim]struct{}
	CurrentFrame         int
	Receipts             []types.FrameReceipt
	SenderApproved       bool
	Payer                *common.Address
	SkipNonceIncrement   bool // true in ExecuteFramePrefix when checking a future queued nonce
	ReadsBlockEnv        bool // true if any frame read a block-env or GASPRICE opcode
}

func (evm *EVM) noteBlockEnvRead() {
	if fc := evm.TxContext.FrameContext; fc != nil {
		fc.ReadsBlockEnv = true
	}
}

// CurrentTarget returns the resolved target of the currently executing frame.
func (fc *FrameContext) CurrentTarget() common.Address {
	return fc.Frames[fc.CurrentFrame].ResolvedTarget(fc.Sender)
}

// InPureContext reports whether the current frame is a PROOF frame.
func (fc *FrameContext) InPureContext() bool {
	return fc != nil && fc.CurrentFrame >= 0 && fc.CurrentFrame < len(fc.Frames) && fc.Frames[fc.CurrentFrame].Mode == types.ModeProof
}

// HasClaim reports whether the transaction proves (verifier, key, msg).
func (fc *FrameContext) HasClaim(verifier, key, msg common.Hash) bool {
	_, ok := fc.Claims[types.Claim{Verifier: verifier, Key: key, Msg: msg}]
	return ok
}

// ProvesSecp256k1Signature reports whether addr proved an ECDSA signature over SigHash.
func (fc *FrameContext) ProvesSecp256k1Signature(addr common.Address) bool {
	return fc.HasClaim(types.AddressClaimKey(params.Secp256k1VerifierAddress), types.AddressClaimKey(addr), fc.SigHash)
}

// FrameContextSnapshot captures transaction-scoped frame approvals and receipt count.
type FrameContextSnapshot struct {
	approved bool
	payer    *common.Address
	receipts int
}

// Snapshot captures the current frame context.
func (fc *FrameContext) Snapshot() FrameContextSnapshot {
	if fc == nil {
		return FrameContextSnapshot{}
	}
	return FrameContextSnapshot{
		approved: fc.SenderApproved,
		payer:    fc.Payer,
		receipts: len(fc.Receipts),
	}
}

// RestoreSnapshot restores approvals and truncates receipts appended since s.
func (fc *FrameContext) RestoreSnapshot(s FrameContextSnapshot) {
	if fc == nil {
		return
	}
	fc.SenderApproved = s.approved
	fc.Payer = s.payer
	fc.Receipts = fc.Receipts[:s.receipts]
}

// FrameApprove validates and performs an EIP-8141 APPROVE for the active frame.
// Payment approval increments the sender nonce and escrows fc.MaxCost from the payer.
func FrameApprove(statedb StateDB, fc *FrameContext, scope uint64) error {
	frame := &fc.Frames[fc.CurrentFrame]
	target := frame.ResolvedTarget(fc.Sender)
	allowed := frame.Flags & types.ApproveScopeMask
	if scope == 0 || scope&^allowed != 0 {
		return ErrExecutionReverted
	}
	approved, payer := fc.SenderApproved, fc.Payer
	if scope&types.ApproveExecution != 0 {
		if approved || target != fc.Sender {
			return ErrExecutionReverted
		}
		approved = true
	}
	if scope&types.ApprovePayment != 0 {
		if payer != nil || !approved || statedb.GetBalance(target).Cmp(fc.MaxCost) < 0 {
			return ErrExecutionReverted
		}
		if !fc.SkipNonceIncrement {
			nonce := statedb.GetNonce(fc.Sender)
			if nonce == stdmath.MaxUint64 {
				return ErrNonceUintOverflow
			}
			statedb.SetNonce(fc.Sender, nonce+1, tracing.NonceChangeEoACall)
		}
		statedb.SubBalance(target, fc.MaxCost, tracing.BalanceDecreaseGasBuy)
		t := target
		payer = &t
	}
	fc.SenderApproved, fc.Payer = approved, payer
	return nil
}

// approveCreatesEmptySender reports whether an APPROVE with scopeVal will pass
// frame-scope preconditions and create an EIP-161-empty sender account by
// incrementing its nonce from 0 to 1 (pre-EIP-8037).
func approveCreatesEmptySender(evm *EVM, fc *FrameContext, callerAddr common.Address, scopeVal uint64) bool {
	if evm.chainRules.IsAmsterdam || fc == nil || fc.SkipNonceIncrement {
		return false
	}
	if scopeVal&types.ApprovePayment == 0 {
		return false
	}
	if callerAddr != fc.CurrentTarget() {
		return false
	}
	frame := &fc.Frames[fc.CurrentFrame]
	allowed := frame.Flags & types.ApproveScopeMask
	if scopeVal == 0 || scopeVal&^allowed != 0 {
		return false
	}
	approved := fc.SenderApproved
	if scopeVal&types.ApproveExecution != 0 {
		if approved || callerAddr != fc.Sender {
			return false
		}
		approved = true
	}
	if fc.Payer != nil || !approved {
		return false
	}
	if fc.MaxCost != nil && evm.StateDB.GetBalance(callerAddr).Cmp(fc.MaxCost) < 0 {
		return false
	}
	return evm.StateDB.Empty(fc.Sender)
}

func gasApprove(evm *EVM, contract *Contract, stack *Stack, mem *Memory, memorySize uint64) (GasCosts, error) {
	costs, err := gasReturn(evm, contract, stack, mem, memorySize)
	if err != nil {
		return GasCosts{}, err
	}
	fc := evm.TxContext.FrameContext
	if fc == nil {
		return costs, nil
	}
	if evm.readOnly && fc.Frames[fc.CurrentFrame].Mode != types.ModeVerify {
		return costs, nil
	}
	scopeVal, overflow := stack.back(2).Uint64WithOverflow()
	if !overflow && approveCreatesEmptySender(evm, fc, contract.Address(), scopeVal) {
		if stdmath.MaxUint64-costs.ExecutionGas < params.CallNewAccountGas {
			return GasCosts{}, ErrGasUintOverflow
		}
		costs.ExecutionGas += params.CallNewAccountGas
	}
	return costs, nil
}

func opApprove(pc *uint64, evm *EVM, scope *ScopeContext) ([]byte, error) {
	fc := evm.TxContext.FrameContext
	if fc == nil {
		return nil, errNoFrameContext
	}
	if evm.readOnly && fc.Frames[fc.CurrentFrame].Mode != types.ModeVerify {
		return nil, ErrWriteProtection
	}
	offset, length, scopeArg := scope.Stack.pop(), scope.Stack.pop(), scope.Stack.pop()
	if scope.Contract.Address() != fc.CurrentTarget() {
		return nil, ErrExecutionReverted
	}
	scopeVal, overflow := scopeArg.Uint64WithOverflow()
	if overflow {
		return nil, ErrExecutionReverted
	}
	if err := FrameApprove(evm.StateDB, fc, scopeVal); err != nil {
		return nil, err
	}
	ret := scope.Memory.GetCopy(offset.Uint64(), length.Uint64())
	return ret, errStopToken
}

func frameByIndex(fc *FrameContext, index *uint256.Int) (*types.Frame, error) {
	i, overflow := index.Uint64WithOverflow()
	if overflow || i >= uint64(len(fc.Frames)) {
		return nil, errInvalidTxParam
	}
	return &fc.Frames[i], nil
}

func frameData(fc *FrameContext, index, offset *uint256.Int, size uint64) ([]byte, error) {
	frame, err := frameByIndex(fc, index)
	if err != nil || fc.InPureContext() || frame.Mode == types.ModeProof {
		return nil, errInvalidTxParam
	}
	start, overflow := offset.Uint64WithOverflow()
	if overflow {
		start = stdmath.MaxUint64
	}
	return getData(frame.Data, start, size), nil
}

func opTxParam(pc *uint64, evm *EVM, scope *ScopeContext) ([]byte, error) {
	fc := evm.TxContext.FrameContext
	if fc == nil {
		return nil, errNoFrameContext
	}
	param := scope.Stack.peek()
	selector, overflow := param.Uint64WithOverflow()
	if overflow {
		return nil, errInvalidTxParam
	}
	switch selector {
	case 0x00:
		param.SetUint64(types.FrameTxType)
	case 0x01:
		param.SetUint64(fc.Nonce)
	case 0x02:
		param.SetBytes(fc.Sender[:])
	case 0x03:
		param.Set(fc.MaxPriorityFeePerGas)
	case 0x04:
		param.Set(fc.MaxFee)
	case 0x07:
		param.SetUint64(uint64(len(evm.TxContext.BlobHashes)))
	case 0x08:
		param.SetBytes32(fc.SigHash[:])
	case 0x09:
		param.SetUint64(uint64(len(fc.Frames)))
	case 0x0a:
		param.SetUint64(uint64(fc.CurrentFrame))
	case 0x0b:
		param.Clear()
	default:
		return nil, errInvalidTxParam
	}
	return nil, nil
}

func opFrameDataLoad(pc *uint64, evm *EVM, scope *ScopeContext) ([]byte, error) {
	fc := evm.TxContext.FrameContext
	if fc == nil {
		return nil, errNoFrameContext
	}
	offset := scope.Stack.pop()
	frameIndex := scope.Stack.peek()
	data, err := frameData(fc, frameIndex, &offset, 32)
	if err != nil {
		return nil, err
	}
	frameIndex.SetBytes(data)
	return nil, nil
}

func opFrameDataCopy(pc *uint64, evm *EVM, scope *ScopeContext) ([]byte, error) {
	fc := evm.TxContext.FrameContext
	if fc == nil {
		return nil, errNoFrameContext
	}
	memOffset, dataOffset, length, frameIndex := scope.Stack.pop(), scope.Stack.pop(), scope.Stack.pop(), scope.Stack.pop()
	data, err := frameData(fc, &frameIndex, &dataOffset, length.Uint64())
	if err != nil {
		return nil, err
	}
	scope.Memory.Set(memOffset.Uint64(), length.Uint64(), data)
	return nil, nil
}

func opFrameParam(pc *uint64, evm *EVM, scope *ScopeContext) ([]byte, error) {
	fc := evm.TxContext.FrameContext
	if fc == nil {
		return nil, errNoFrameContext
	}
	frameIndex := scope.Stack.pop()
	param := scope.Stack.peek()
	frame, err := frameByIndex(fc, &frameIndex)
	if err != nil {
		return nil, err
	}
	selector, overflow := param.Uint64WithOverflow()
	if overflow {
		return nil, errInvalidTxParam
	}
	index := frameIndex.Uint64()
	switch selector {
	case 0x05, 0x0a, 0x0b:
		if index >= uint64(fc.CurrentFrame) || index >= uint64(len(fc.Receipts)) {
			return nil, errInvalidTxParam
		}
	}
	switch selector {
	case 0x00:
		param.SetBytes(frame.ResolvedTarget(fc.Sender).Bytes())
	case 0x01:
		param.SetUint64(frame.GasLimits.Execution)
	case 0x02:
		param.SetUint64(frame.Mode)
	case 0x03:
		param.SetUint64(frame.Flags)
	case 0x04:
		param.SetUint64(uint64(len(frame.Data)))
	case 0x05:
		param.SetUint64(fc.Receipts[index].Status)
	case 0x06:
		param.SetUint64(frame.Flags & types.ApproveScopeMask)
	case 0x07:
		param.SetUint64((frame.Flags & types.AtomicBatchFlag) >> 2)
	case 0x08:
		if frame.Value == nil {
			param.Clear()
		} else {
			param.Set(frame.Value)
		}
	case 0x09:
		param.SetUint64(frame.GasLimits.State)
	case 0x0a:
		param.SetUint64(fc.Receipts[index].GasUsed)
	case 0x0b:
		param.SetUint64(fc.Receipts[index].StateGasUsed)
	default:
		return nil, errInvalidTxParam
	}
	return nil, nil
}

func opHasClaim(pc *uint64, evm *EVM, scope *ScopeContext) ([]byte, error) {
	fc := evm.TxContext.FrameContext
	if fc == nil {
		return nil, errNoFrameContext
	}
	verifier, key := scope.Stack.pop(), scope.Stack.pop()
	msg := scope.Stack.peek()
	if fc.HasClaim(verifier.Bytes32(), key.Bytes32(), msg.Bytes32()) {
		msg.SetOne()
	} else {
		msg.Clear()
	}
	return nil, nil
}
