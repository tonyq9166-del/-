package main

import (
	"encoding/json"
	"io"

	"github.com/emmansun/gmsm/pkcs7"

	"offline-crypto-tool/crypto-engine/internal/requestwire"
)

// Keep input presence separate from the empty string. The alias makes decoding
// transactional and prevents recursion into this UnmarshalJSON method.
func (req *request) UnmarshalJSON(data []byte) error {
	type plain request
	var next plain
	present, err := requestwire.DecodeObject(data, &next)
	if err != nil {
		return err
	}
	next.inputPresent = present["input"]
	*req = request(next)
	return nil
}

func readNativeRequest(r io.Reader) (request, error) {
	var req request
	data, err := requestwire.ReadOne(r, requestwire.MaxRequestBytes)
	if err != nil {
		return req, err
	}
	if err = json.Unmarshal(data, &req); err != nil {
		return request{}, err
	}
	return req, nil
}

func validateRequestPurpose(req request) error {
	if err := requestwire.ValidatePurpose(req.Command, req.Purpose); err != nil {
		return err
	}
	// Validate the selected ordinary ZUC profile before the dispatcher can
	// choose a primitive. In particular, ZUC-128 MAC must not ignore TagSize.
	// Authenticated GXM/MUR keep their separate, already checked contract.
	if req.Command == "zucCrypt" || req.Command == "zucMac" {
		key, err := decode(req.Key, "ZUC 密钥")
		if err != nil {
			return err
		}
		iv, err := decode(req.IV, "ZUC IV")
		if err != nil {
			return err
		}
		return validateZUCParameters(req.Command, key, iv, req.TagSize)
	}
	// This existing dispatcher preflight also guards content-source selection.
	// In pinned gmsm v0.43.0, absent eContent yields nil while an explicit empty
	// OCTET STRING yields a non-nil zero-length slice. Do not use len(Content).
	if req.Command != "pkcs7Verify" {
		return nil
	}
	signature, err := decode(req.Signature, "PKCS#7 签名")
	if err != nil {
		return err
	}
	container, err := pkcs7.Parse(signature)
	if err != nil {
		return err
	}
	// The explicit detailed-inspection mode reports missing detached material
	// per signer. Ordinary verification retains its strict content contract.
	// A certificate-only P7B is a parseable bundle, never a valid signature.
	if req.ParameterSet == "inspect" || len(container.Signers) == 0 {
		return nil
	}
	return requestwire.ValidateContentSelection(container.Content, req.Detached,
		req.Input, req.inputPresent || req.MessageConfirmed)
}

func messageBytes(req request, label string) ([]byte, error) {
	return requestwire.Message(req.Input, req.inputPresent || req.MessageConfirmed, label)
}
