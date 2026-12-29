// Mayhem fuzz harnesses for untrusted-bytes parsers of avalanchego.
// Built with go-118-fuzz-build (native testing.F). Each Fuzz* is one Mayhem target.
package fuzz

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/ava-labs/avalanchego/ids"
	"github.com/ava-labs/avalanchego/message"
	"github.com/ava-labs/avalanchego/staking"
	"github.com/ava-labs/avalanchego/utils/bloom"
	"github.com/ava-labs/avalanchego/x/merkledb"
	"github.com/ava-labs/avalanchego/utils/compression"
	"github.com/ava-labs/avalanchego/utils/crypto/bls"
	"github.com/ava-labs/avalanchego/utils/formatting"
	avmblock "github.com/ava-labs/avalanchego/vms/avm/block"
	"github.com/ava-labs/avalanchego/vms/avm/fxs"
	"github.com/ava-labs/avalanchego/vms/avm/txs"
	"github.com/ava-labs/avalanchego/vms/nftfx"
	"github.com/ava-labs/avalanchego/vms/platformvm/platform"
	"github.com/ava-labs/avalanchego/vms/platformvm/warp"
	"github.com/ava-labs/avalanchego/vms/platformvm/warp/payload"
	warpmessage "github.com/ava-labs/avalanchego/vms/platformvm/warp/message"
	"github.com/ava-labs/avalanchego/vms/propertyfx"
	proposer "github.com/ava-labs/avalanchego/vms/proposervm/block"
	"github.com/ava-labs/avalanchego/vms/secp256k1fx"
)

// FuzzP2PMessage: the P2P wire message parser (protobuf/canoto + zstd) as run on every peer message.
func FuzzP2PMessage(f *testing.F) {
	creator, err := message.NewCreator(prometheus.NewRegistry(), compression.TypeZstd, time.Hour)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := creator.Parse(data, ids.EmptyNodeID, func() {})
		if err != nil {
			return
		}
		msg.OnFinishedHandling()
	})
}

// FuzzStakingCertificate: X.509 staking certificate parser (peer TLS certs).
func FuzzStakingCertificate(f *testing.F) {
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		cert, err := staking.ParseCertificate(data)
		if err != nil {
			return
		}
		_ = staking.CheckSignature(cert, []byte("message"), []byte("signature"))
	})
}

// FuzzWarpMessage: warp message and payload codecs.
func FuzzWarpMessage(f *testing.F) {
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if m, err := warp.ParseMessage(data); err == nil {
			_, _ = payload.Parse(m.Payload)
			_, _ = warpmessage.Parse(m.Payload)
		}
		_, _ = warp.ParseUnsignedMessage(data)
		_, _ = payload.Parse(data)
		_, _ = payload.ParseAddressedCall(data)
		_, _ = payload.ParseHash(data)
		_, _ = warpmessage.Parse(data)
	})
}

// FuzzAVM: X-chain transaction and block parsers (all three fxs).
func FuzzAVM(f *testing.F) {
	fxList := []fxs.Fx{&secp256k1fx.Fx{}, &nftfx.Fx{}, &propertyfx.Fx{}}
	txParser, err := txs.NewParser(fxList)
	if err != nil {
		f.Fatal(err)
	}
	blkParser, err := avmblock.NewParser([]fxs.Fx{&secp256k1fx.Fx{}, &nftfx.Fx{}, &propertyfx.Fx{}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = txParser.ParseTx(data)
		_, _ = txParser.ParseGenesisTx(data)
		_, _ = blkParser.ParseBlock(data)
	})
}

// FuzzPlatformVM: P-chain transaction and block codecs.
func FuzzPlatformVM(f *testing.F) {
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = platform.ParseTx(platform.Codec, data)
		_, _ = platform.ParseBlock(platform.Codec, data)
		_, _ = platform.ParseTx(platform.GenesisCodec, data)
	})
}

// FuzzProposerVMBlock: proposervm block codec + embedded X.509 cert and signature check.
func FuzzProposerVMBlock(f *testing.F) {
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = proposer.Parse(data, ids.Empty)
		_, _ = proposer.ParseWithoutVerification(data)
		_, _ = proposer.ParseHeader(data)
	})
}

// FuzzStringDecoders: API string decoders (hex / cb58 / hexnc / json).
func FuzzStringDecoders(f *testing.F) {
	f.Add([]byte("0x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		s := string(data)
		for _, enc := range []formatting.Encoding{formatting.Hex, formatting.HexNC, formatting.HexC, formatting.JSON} {
			_, _ = formatting.Decode(enc, s)
		}
	})
}

// FuzzBLSDecode: BLS public key / signature decoding.
func FuzzBLSDecode(f *testing.F) {
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if pk, err := bls.PublicKeyFromCompressedBytes(data); err == nil {
			_ = bls.PublicKeyToCompressedBytes(pk)
		}
		if sig, err := bls.SignatureFromBytes(data); err == nil {
			_ = bls.SignatureToBytes(sig)
		}
	})
}

// FuzzMerkleDBProofs: state-sync range/change proof decoding (protobuf from peers).
func FuzzMerkleDBProofs(f *testing.F) {
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = merkledb.RangeProofMarshaler{}.Unmarshal(data)
		_, _ = merkledb.ChangeProofMarshaler{}.Unmarshal(data)
	})
}

// FuzzBloomParse: bloom filter parsing (gossip filters received from peers).
func FuzzBloomParse(f *testing.F) {
	f.Add([]byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		filter, err := bloom.Parse(data)
		if err != nil {
			return
		}
		_ = filter.Contains(bloom.Hash(data, data)) // exercise the parsed filter
	})
}
