# Security expansion (development increment)

DC214 unsafe deserialization, DC215 temporary filename race, DC216 non-cryptographic randomness, DC217 template construction, DC218 very low PBKDF2 work factor. These are API-level review signals, not proof of exploitability. Alias resolution inherits the existing module-level syntactic resolver. DC216 and DC217 are deliberately low severity. The PBKDF2 threshold is a conservative floor, not a recommended work factor. No new runtime dependencies or network calls. Further semantic and supply-chain analysis remains pending.

## Additional API rules

| Rule | Signal |
|---|---|
| DC219 | Shell execution APIs |
| DC220 | Plaintext FTP/Telnet |
| DC221 | Legacy TLS wrapper |
| DC222 | Obsolete ciphers |
| DC223 | ECB mode |
| DC224 | XML parser review (resource risks depend on runtime) |
| DC225 | Missing explicit requests timeout |
| DC226 | Explicit obsolete TLS protocol |
| DC227 | Literal world-writable chmod |
| DC228 | Explicitly disabled Jinja2 autoescaping |

These are syntactic review signals; unknown arguments and dynamic aliases are not fully resolved. No claim of Bandit parity.
