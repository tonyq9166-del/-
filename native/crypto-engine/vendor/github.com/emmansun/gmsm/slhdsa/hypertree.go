// Copyright 2025 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

package slhdsa

import "crypto/subtle"
import "github.com/emmansun/gmsm/observer"

// htSign generates a hypertree signature.
//
// See FIPS 205 Algorithm 12 ht_sign
func (sk *PrivateKey) htSign(pkFors []byte, treeIdx uint64, leafIdx uint32, signature []byte) {
	adrs := sk.addressCreator()

	sigLenPerLayer := (sk.params.hm + sk.params.len) * sk.params.n
	mask := sk.params.leafIdxMask()

	var rootBuf [maxN]byte
	root := rootBuf[:sk.params.n]
	copy(root, pkFors)
	tmpBuf := make([]byte, sk.params.n*sk.params.len)
	for j := range sk.params.d {
		adrs.setLayerAddress(j)
		adrs.setTreeAddress(treeIdx)
		sk.xmssSign(root, tmpBuf, leafIdx, adrs, signature)

		if j < sk.params.d-1 {
			sk.xmssPkFromSig(leafIdx, signature, root, tmpBuf, adrs, root)
			// hm least significant bits of treeIdx
			leafIdx = uint32(treeIdx & mask)
			// remove least significant hm bits from treeIdx
			treeIdx >>= sk.params.hm
			signature = signature[sigLenPerLayer:]
		}
	}
}

// htVerify verifies a hypertree signature.
//
// See FIPS 205 Algorithm 13 ht_verify
func (pk *PublicKey) htVerify(pkFors []byte, signature []byte, treeIdx uint64, leafIdx uint32) bool {
	adrs := pk.addressCreator()

	sigLenPerLayer := (pk.params.hm + pk.params.len) * pk.params.n
	mask := pk.params.leafIdxMask()

	var rootBuf [maxN]byte
	root := rootBuf[:pk.params.n]
	copy(root, pkFors)
	tmpBuf := make([]byte, pk.params.n*pk.params.len)
	for j := range pk.params.d {
		adrs.setLayerAddress(j)
		adrs.setTreeAddress(treeIdx)
		pk.xmssPkFromSig(leafIdx, signature, root, tmpBuf, adrs, root)
		if pk.observer != nil && j < 2 {
			pk.observe("SLH-DSA 实际超树层重建根", "root_j=xmss_pkFromSig(idx_leaf,SIG_XMSS,root_(j−1),ADRS)", "前两层实际重建根采样；其余层仍完整执行。", observer.Text("layer", fmtTraceUint(uint64(j))), observer.Bytes("实际层根", root))
		}
		// hm least significant bits of treeIdx
		leafIdx = uint32(treeIdx & mask)
		// remove least significant hm bits from treeIdx
		treeIdx >>= pk.params.hm
		signature = signature[sigLenPerLayer:]
	}
	if pk.observer != nil {
		pk.observe("SLH-DSA 实际最终根比对", "Verify ⇔ reconstructed_root = PK.root", "这些实际值直接决定本次验签返回结果；不判断证书信任。", observer.Bytes("公钥根", pk.root[:pk.params.n]), observer.Bytes("本次重建根", root))
	}
	return subtle.ConstantTimeCompare(pk.root[:pk.params.n], root) == 1
}
