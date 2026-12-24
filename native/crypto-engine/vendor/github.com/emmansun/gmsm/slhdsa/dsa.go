// Copyright 2025 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

// Package slhdsa implements the quantum-resistant stateless hash-based digital signature standard
// SLH-DSA (based on SPHINCS+), as specified in [NIST FIPS 205].
//
// [NIST FIPS 205]: https://doi.org/10.6028/NIST.FIPS.205
package slhdsa

import (
	"crypto"
	"errors"
	"github.com/emmansun/gmsm/observer"
	"io"
)

var _ crypto.Signer = (*PrivateKey)(nil)

type Options struct {
	Context []byte
	AddRand []byte // optional randomness to be added to the signature. If nil, the signature is deterministic.
}

func (opts *Options) HashFunc() crypto.Hash {
	return crypto.Hash(0)
}

// Sign produces a signature of the message using the private key.
// It is a wrapper around the SignMessage method, implementing the crypto.Signer interface.
func (sk *PrivateKey) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	return sk.SignMessage(rand, message, opts)
}

// Sign generates a pure SLH-DSA signature for the given message.
// The signature is deterministic if the addRand parameter is nil.
// If addRand is not nil, it must be of the same length as n.
//
// See FIPS 205 Algorithm 22 slh_sign
func (sk *PrivateKey) SignMessage(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	var context, addRand []byte
	if opts, ok := opts.(*Options); ok {
		context = opts.Context
		addRand = opts.AddRand
	}
	if len(addRand) > 0 && len(addRand) != int(sk.params.n) {
		return nil, errors.New("slhdsa: addrnd should be nil (deterministic variant) or of length n")
	}
	ctxLen := len(context)
	if ctxLen > maxContextLen {
		return nil, errors.New("slhdsa: context too long")
	}

	var mPrefix [maxContextLen + 2]byte

	mPrefix[1] = byte(ctxLen)
	if ctxLen > 0 {
		copy(mPrefix[2:], context)
	}
	return sk.signInternal(mPrefix[:2+ctxLen], message, addRand)
}

// See FIPS 205 Algorithm 19 slh_sign_internal
func (sk *PrivateKey) signInternal(msgPrefix, message, addRand []byte) ([]byte, error) {
	signatureHead := make([]byte, sk.params.sigLen)

	// generate randomizer
	if len(addRand) == 0 {
		// substitute addRand with sk.PublicKey.seed for the deterministic variant
		addRand = sk.PublicKey.seed[:sk.params.n]
	}
	sk.h.prfMsg(sk, addRand, msgPrefix, message, signatureHead)
	R := signatureHead[:sk.params.n]
	if sk.observer != nil {
		sk.observe("SLH-DSA 实际消息随机化", "R=PRF_msg(SK.prf,opt_rand,0||len(ctx)||ctx||M)", "使用本次完整原文和上下文；真正的空原文按标准参与运算，不补0、不额外预摘要。", observer.Bytes("消息域前缀", msgPrefix), observer.Bytes("opt_rand", addRand), observer.Bytes("R", R))
	}
	signature := signatureHead[sk.params.n:]

	// compute message digest
	var digest [maxM]byte
	sk.h.hMsg(&sk.PublicKey, R, msgPrefix, message, digest[:])
	// Grab the first mdLen() bytes of digest to use in fors_sign()
	mdLen := sk.params.mdLen()
	md := digest[:mdLen]

	// Grab remaining bytes from digest to select tree and leaf id's
	remaining := digest[mdLen:]
	treeIdxLen := sk.params.treeIdxLen()
	leafIdxLen := sk.params.leafIdxLen()
	treeIdx := toInt(remaining[:treeIdxLen]) & sk.params.treeIdxMask()
	remaining = remaining[treeIdxLen:]
	leafIdx := uint32(toInt(remaining[:leafIdxLen]) & sk.params.leafIdxMask())
	if sk.observer != nil {
		sk.observe("SLH-DSA 实际H_msg与索引", "digest=H_msg(R,PK.seed,PK.root,M′)；(md,idx_tree,idx_leaf)=split(digest)", "实际digest同时决定FORS消息及本次签名所在树/叶索引。", observer.Bytes("digest", digest[:sk.params.m]), observer.Bytes("FORS消息md", md), observer.Text("idx_tree", fmtTraceUint(treeIdx)), observer.Text("idx_leaf", fmtTraceUint(uint64(leafIdx))))
	}

	// The address adrs must have the layer address set to zero (since the XMSS tree that signs a FORS key is always at layer 0),
	// the tree address set to the index of the WOTS+ key within the XMSS tree that signs the FORS key.
	adrs := sk.addressCreator()
	adrs.setTreeAddress(treeIdx)
	adrs.setTypeAndClear(AddressTypeFORSTree)
	adrs.setKeyPairAddress(leafIdx)
	// generate the FORS signature and append it to the SLH-DSA signature
	sk.forsSign(md, adrs, signature)

	var pkFors [maxN]byte
	// calculate the FORS public key using the generated FORS signature
	signature = sk.forsPkFromSig(md, signature, adrs, pkFors[:])
	if sk.observer != nil {
		sk.observe("SLH-DSA 实际FORS公钥", "PK_FORS=T_k(PK.seed,ADRS,FORS树根)", "由本次实际生成的FORS签名和认证路径重建，随后作为超树签名消息。", observer.Bytes("PK_FORS", pkFors[:sk.params.n]))
	}
	// generate ht signature and append to the SLH-DSA signature
	sk.htSign(pkFors[:sk.params.n], treeIdx, leafIdx, signature)

	return signatureHead, nil
}

// Verify verifies a pure SLH-DSA signature for the given message.
//
// See FIPS 205 Algorithm 24 slh_verify
func (pk *PublicKey) VerifyWithOptions(signature, message []byte, opts crypto.SignerOpts) bool {
	var context []byte
	if opts, ok := opts.(*Options); ok {
		context = opts.Context
	}
	if len(context) > maxContextLen {
		return false
	}

	ctxLen := len(context)
	var msgPrefix [maxContextLen + 2]byte
	msgPrefix[1] = byte(ctxLen)
	if ctxLen > 0 {
		copy(msgPrefix[2:], context)
	}
	return pk.verifyInternal(signature, msgPrefix[:2+ctxLen], message)
}

// See FIPS 205 Algorithm 20 slh_verify_internal
func (pk *PublicKey) verifyInternal(signature []byte, msgPrefix []byte, message []byte) bool {
	if len(signature) != pk.params.sigLen {
		return false
	}
	adrs := pk.addressCreator()
	R := signature[:pk.params.n]
	signature = signature[pk.params.n:]

	// compute message digest
	var digest [maxM]byte
	pk.h.hMsg(pk, R, msgPrefix, message, digest[:])
	// Grab the first mdLen() bytes of digest to use in fors_sign()
	mdLen := pk.params.mdLen()
	md := digest[:mdLen]

	// Grab remaining bytes from digest to select tree and leaf id's
	remaining := digest[mdLen:]
	treeIdxLen := pk.params.treeIdxLen()
	leafIdxLen := pk.params.leafIdxLen()
	treeIdx := toInt(remaining[:treeIdxLen]) & pk.params.treeIdxMask()
	remaining = remaining[treeIdxLen:]
	leafIdx := uint32(toInt(remaining[:leafIdxLen]) & pk.params.leafIdxMask())
	if pk.observer != nil {
		pk.observe("SLH-DSA 实际验签H_msg与索引", "digest=H_msg(R,PK.seed,PK.root,M′)", "原始完整消息和签名R重建实际FORS消息及超树位置。", observer.Bytes("R", R), observer.Bytes("digest", digest[:pk.params.m]), observer.Text("idx_tree", fmtTraceUint(treeIdx)), observer.Text("idx_leaf", fmtTraceUint(uint64(leafIdx))))
	}

	adrs.setTreeAddress(treeIdx)
	adrs.setTypeAndClear(AddressTypeFORSTree)
	adrs.setKeyPairAddress(leafIdx)

	var pkFors [maxN]byte
	// calculate the FORS public key using the given FORS signature
	signature = pk.forsPkFromSig(md, signature, adrs, pkFors[:])

	return pk.htVerify(pkFors[:pk.params.n], signature, treeIdx, leafIdx)
}

func toInt(b []byte) uint64 {
	var ret uint64
	for i := range b {
		ret = ret<<8 + uint64(b[i])
	}
	return ret
}
