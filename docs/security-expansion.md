# Security expansion (development increment)

DC214 unsafe deserialization, DC215 temporary filename race, DC216 non-cryptographic randomness, DC217 template construction, DC218 very low PBKDF2 work factor. These are API-level review signals, not proof of exploitability. Alias resolution inherits the existing module-level syntactic resolver. DC216 and DC217 are deliberately low severity. The PBKDF2 threshold is a conservative floor, not a recommended work factor. No new runtime dependencies or network calls. Further semantic and supply-chain analysis remains pending.
