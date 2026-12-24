// Copyright 2026 Offline Crypto Toolbox contributors.
// Read-only per-operation extension. Original gmsm MIT license applies.
package pkcs7

import "github.com/emmansun/gmsm/observer"

// WithObserver binds only this parsed or newly created container instance.
// Configure it before running the operation; it is not a global callback.
func (sd *SignedData) WithObserver(o observer.Observer) *SignedData {
	sd.operationObserver = o
	return sd
}
func (p7 *PKCS7) WithObserver(o observer.Observer) *PKCS7 { p7.operationObserver = o; return p7 }
