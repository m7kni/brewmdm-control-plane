package packagebucket

// SetPartBytes lets a test send a small package in parts.
func (bucket *Bucket) SetPartBytes(size int64) { bucket.partBytes = size }
