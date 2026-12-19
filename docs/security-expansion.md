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

## Extended security review rules

- DC229: medium — Unknown SSH host keys accepted with a warning.
- DC230: low — Value explicitly marked as safe HTML.
- DC231: low — Dynamic template source requires review.
- DC232: medium — Logging configuration listener requires trust review.
- DC233: low — Shelf data uses pickle deserialization.
- DC234: low — Model deserialization requires trust review.
- DC203: high — Pickle deserialization API.
- DC238: medium — Pickle-backed object loading.
- DC224: low — XML parser requires untrusted-input review.
- DC222: medium — Legacy TripleDES cipher.
- DC239: low — Executable lookup uses PATH.
- DC240: low — Basic HTTP server is not production hardened.
- DC241: medium — Interactive debug middleware requires isolation.
- DC242: low — Interactive debugger breakpoint.
- DC243: medium — Private TLS context factory requires verification review.
- DC244: low — chroot alone is not a security sandbox.
- DC235: disabled JWT signature verification.
- DC236: development reload.
- DC237: explicit XML entity resolution.
- DC245: explicit all-interface bind.
- DC246: legacy hash selected by name.
- DC247: subprocess preexec_fn.
- DC248: explicit TarFile.extractall without filter (limited to qualified API; instance calls not modeled).

These are review signals, not proof of vulnerability. Python and library version differences matter. No claim of Bandit parity.

## Import and configuration checks

DC249 Telnet import; DC250 unsafe serialization imports; DC251 XML-RPC server import; DC252 assertions (review only); DC253 interactive debugger; DC255 disabled timeout; DC257 debug logging; DC258 insecure cookie transport flag; DC259 CSRF exemption. Import findings are intentionally low severity and do not establish unsafe use. DC254 and DC256 are reserved, not implemented. Tests and production code are currently scanned alike.

## Django settings and crypto configuration

DC260 debug, DC261 session Secure, DC262 CSRF Secure, DC263 session HttpOnly, DC264 HTTPS redirect, DC265 HSTS, DC266 wildcard hosts, DC267 unverified urllib context, DC268 unsigned JWT, DC269 very low scrypt work factor. Settings checks inspect explicit top-level literals in conventional settings paths; deployment overrides and reverse proxies are not resolved. DC269 is a conservative floor, not a recommended parameter.

## Explicit API options

- DC270 (high): NumPy pickle loading explicitly enabled.
- DC271 (high): HTTP client TLS verification disabled.
- DC272 (medium): HTTP client timeout disabled.
- DC273 (low): XML parser resource restrictions relaxed.
- DC274 (medium): XML parser network access enabled.
- DC275 (low): Development reloader enabled.
- DC276 (high): Certificate verification explicitly disabled.
- DC277 (high): Session request TLS verification disabled.
- DC278 (medium): Archive extraction explicitly trusts all members.
- DC279 (medium): Flask debug mode explicitly enabled.

Qualified API names only; arbitrary instance aliases and dynamic options are not resolved by these checks.
