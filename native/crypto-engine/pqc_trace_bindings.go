package main

// Bind the observer to fresh keys from this one command. The standard DER
// parser executes once, and no parallel key generation/signing is used for
// teaching. Existing nil-observer callers keep their original fast path.
import (
	"crypto"
	"crypto/rand"
	"github.com/emmansun/gmsm/mldsa"
	"github.com/emmansun/gmsm/slhdsa"
	"github.com/emmansun/gmsm/smx509"
)

func generatePQCSigner(req request) (crypto.Signer, error) {
	if req.observer == nil {
		return newPQCSigner(req.ParameterSet)
	}
	switch req.ParameterSet {
	case "ML-DSA-44":
		return mldsa.GenerateKey44WithObserver(rand.Reader, req.observer)
	case "ML-DSA-65":
		return mldsa.GenerateKey65WithObserver(rand.Reader, req.observer)
	case "ML-DSA-87":
		return mldsa.GenerateKey87WithObserver(rand.Reader, req.observer)
	default:
		if params, ok := slhdsa.GetParameterSet(req.ParameterSet); ok {
			return params.GenerateKeyWithObserver(rand.Reader, req.observer)
		}
		return newPQCSigner(req.ParameterSet)
	}
}
func parsePQCKeyObserved(req request, der []byte) (any, error) {
	key, err := smx509.ParsePKCS8PrivateKey(der)
	if err != nil || req.observer == nil {
		return key, err
	}
	switch k := key.(type) {
	case *mldsa.Key44:
		k.WithObserver(req.observer)
	case *mldsa.Key65:
		k.WithObserver(req.observer)
	case *mldsa.Key87:
		k.WithObserver(req.observer)
	case *mldsa.PrivateKey44:
		k.WithObserver(req.observer)
	case *mldsa.PrivateKey65:
		k.WithObserver(req.observer)
	case *mldsa.PrivateKey87:
		k.WithObserver(req.observer)
	case *slhdsa.PrivateKey:
		k.WithObserver(req.observer)
	}
	return key, nil
}
func parsePQCPublicObserved(req request, der []byte) (crypto.PublicKey, error) {
	key, err := smx509.ParsePKIXPublicKey(der)
	if err != nil || req.observer == nil {
		return key, err
	}
	switch k := key.(type) {
	case *mldsa.PublicKey44:
		k.WithObserver(req.observer)
	case *mldsa.PublicKey65:
		k.WithObserver(req.observer)
	case *mldsa.PublicKey87:
		k.WithObserver(req.observer)
	case *slhdsa.PublicKey:
		k.WithObserver(req.observer)
	}
	return key, nil
}
