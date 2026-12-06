package policy

// CanonicalNumberForTest exposes canonicalNumber to the external test package.
func CanonicalNumberForTest(s string) (string, bool) { return canonicalNumber(s) }
