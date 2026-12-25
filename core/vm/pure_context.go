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

import "github.com/ethereum/go-ethereum/common"

// pureContextAdmitted lists inclusive opcode ranges admitted in an EIP-8141
// PROOF frame's pure execution context (Prague/Bogota opcodes only; state
// writes already halt under static call protection).
var pureContextAdmitted = [][2]OpCode{
	{STOP, SIGNEXTEND},
	{LT, SAR},
	{KECCAK256, KECCAK256},
	{CALLVALUE, CODECOPY},
	{RETURNDATASIZE, RETURNDATACOPY},
	{POP, MSTORE8},
	{JUMP, JUMPDEST},
	{MCOPY, SWAP16},
	{RETURN, RETURN},
	{STATICCALL, STATICCALL},
	{REVERT, REVERT},
}

func opInvalidInPureContext(pc *uint64, evm *EVM, scope *ScopeContext) ([]byte, error) {
	return nil, ErrInvalidInPureContext
}

// newPureInstructionSet derives the pure-context instruction set for EIP-8141
// PROOF frames. Every non-admitted opcode halts with ErrInvalidInPureContext,
// and STATICCALL halts unless targeting an active stateless precompile (e.g.,
// IoTeX's 0x64000B PQVerifier is admitted; EIP-8151's stateful 0x01 ECRECOVER
// and all deployed contracts are forbidden).
func newPureInstructionSet(base *JumpTable) *JumpTable {
	jt := new(JumpTable)
	for i := range jt {
		// Preserve original stack bounds so tracers (e.g. erc7562Tracer) and
		// lookahead checks (e.g. pendingAccountCreation on CREATE) never observe
		// an underflowed stack before opInvalidInPureContext executes.
		jt[i] = &operation{
			execute:  opInvalidInPureContext,
			minStack: base[i].minStack,
			maxStack: base[i].maxStack,
		}
	}
	for _, r := range pureContextAdmitted {
		for op := int(r[0]); op <= int(r[1]); op++ {
			jt[op] = base[op]
		}
	}
	staticCall := *base[STATICCALL]
	callGas := staticCall.dynamicGas
	staticCall.dynamicGas = func(evm *EVM, contract *Contract, stack *Stack, mem *Memory, memorySize uint64) (GasCosts, error) {
		target := common.Address(stack.back(1).Bytes20())
		precompile, active := evm.precompiles[target]
		if _, stateful := precompile.(statefulPrecompile); !active || stateful {
			return GasCosts{}, ErrInvalidInPureContext
		}
		if _, isProto := precompile.(claimOnly); isProto {
			return GasCosts{}, ErrInvalidInPureContext
		}
		return callGas(evm, contract, stack, mem, memorySize)
	}
	jt[STATICCALL] = &staticCall
	return jt
}
