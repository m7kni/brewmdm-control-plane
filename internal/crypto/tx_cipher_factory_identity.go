package crypto

// InstanceID reports configuration metadata only, not key availability, custody
// authentication or authority. A scope must still authenticate real resources.
func (f *TxCipherFactory) InstanceID() string {
	if f == nil || f.keys == nil {
		return ""
	}
	return f.instanceID
}
