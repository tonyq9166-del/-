package sm9

// ValidateUserKey verifies the actual pairing equation for this imported
// user private point, the attached master public point, UID and hid.
// This is a toolbox wrapper over existing upstream SM9 primitives.
func (priv *EncryptPrivateKey) ValidateUserKey(uid []byte, hid byte) bool {
	return priv != nil && priv.internal != nil && priv.internal.ValidateUserKey(uid, hid)
}
