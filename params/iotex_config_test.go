package params

import (
	"math/big"
	"testing"
)

// TestIoTeXChainConfigRulesGreenland verifies Rules() around IoTeX's Greenland
// activation when ChainConfig mirrors iotex-core's getChainConfig (EIP158Block
// and EIP170Block nil, GreenlandBlock set).
func TestIoTeXChainConfigRulesGreenland(t *testing.T) {
	shanghaiTime := uint64(1700000000)
	cancunTime := uint64(1710000000)
	pragueTime := uint64(1720000000)
	cfg := &ChainConfig{
		ChainID:             big.NewInt(4689),
		ConstantinopleBlock: big.NewInt(0),
		BeringBlock:         big.NewInt(1816201),
		GreenlandBlock:      big.NewInt(6544441),
		IstanbulBlock:       big.NewInt(12289321),
		MuirGlacierBlock:    big.NewInt(12289321),
		BerlinBlock:         big.NewInt(21542761),
		LondonBlock:         big.NewInt(21542761),
		ArrowGlacierBlock:   big.NewInt(24838201),
		GrayGlacierBlock:    big.NewInt(24838201),
		MergeNetsplitBlock:  big.NewInt(29275561),
		ShanghaiTime:        &shanghaiTime,
		CancunTime:          &cancunTime,
		PragueTime:          &pragueTime,
	}

	pre := cfg.Rules(big.NewInt(6544440), false, 0)
	if pre.IsHomestead || pre.IsEIP150 || pre.IsEIP155 || pre.IsEIP158 || pre.IsEIP170 || pre.IsByzantium {
		t.Fatalf("Greenland-1: expected pre-Greenland flags false, got Homestead=%v EIP150=%v EIP155=%v EIP158=%v EIP170=%v Byzantium=%v",
			pre.IsHomestead, pre.IsEIP150, pre.IsEIP155, pre.IsEIP158, pre.IsEIP170, pre.IsByzantium)
	}
	if !pre.IsConstantinople || !pre.IsPetersburg {
		t.Fatalf("Greenland-1: expected Constantinople and Petersburg active, got Constantinople=%v Petersburg=%v",
			pre.IsConstantinople, pre.IsPetersburg)
	}

	at := cfg.Rules(big.NewInt(6544441), false, 0)
	if !at.IsHomestead || !at.IsEIP150 || !at.IsEIP155 || !at.IsEIP158 || !at.IsEIP170 || !at.IsByzantium {
		t.Fatalf("Greenland: expected all Greenland flags true, got Homestead=%v EIP150=%v EIP155=%v EIP158=%v EIP170=%v Byzantium=%v",
			at.IsHomestead, at.IsEIP150, at.IsEIP155, at.IsEIP158, at.IsEIP170, at.IsByzantium)
	}
	if at.IsIstanbul || at.IsBerlin || at.IsLondon || at.IsAmsterdam {
		t.Fatalf("Greenland: unexpected later forks active: Istanbul=%v Berlin=%v London=%v Amsterdam=%v",
			at.IsIstanbul, at.IsBerlin, at.IsLondon, at.IsAmsterdam)
	}

	yap := cfg.Rules(big.NewInt(35000000), true, pragueTime)
	if !yap.IsEIP170 || !yap.IsLondon || !yap.IsPrague || yap.IsOsaka || yap.IsAmsterdam {
		t.Fatalf("Yap: unexpected rules: EIP170=%v London=%v Prague=%v Osaka=%v Amsterdam=%v",
			yap.IsEIP170, yap.IsLondon, yap.IsPrague, yap.IsOsaka, yap.IsAmsterdam)
	}
}
