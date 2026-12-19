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

## Additional review APIs

- DC280: `ctypes.CDLL` — Native library loading requires trusted paths.
- DC281: `importlib.util.spec_from_file_location` — Dynamic module loading requires trusted paths.
- DC282: `runpy.run_path` — Execution of Python code from a path.
- DC283: `code.InteractiveConsole` — Interactive code execution interface.
- DC284: `xml.dom.pulldom.parse` — XML parsing requires resource and entity review.
- DC285: `ssl.RAND_pseudo_bytes` — Deprecated pseudorandom API.
- DC286: `cryptography.hazmat.primitives.ciphers.modes.OFB` — Unauthenticated OFB encryption mode.
- DC287: `cryptography.hazmat.primitives.ciphers.modes.CFB` — Unauthenticated CFB encryption mode.
- DC288: `cryptography.hazmat.primitives.ciphers.modes.CTR` — CTR encryption requires unique counters and authentication.
- DC289: `cryptography.hazmat.primitives.ciphers.modes.CBC` — CBC encryption requires authentication and safe IV handling.
- DC290: `os.setuid` — Process identity change requires privilege review.
- DC291: `os.setgid` — Process group identity change requires privilege review.
- DC292: `os.mkfifo` — Named pipe permissions and location require review.
- DC293: `os.mknod` — Special file creation requires privilege review.
- DC294: `shutil.unpack_archive` — Archive extraction requires trusted members and resource limits.
- DC295: `zipfile.ZipFile.extractall` — ZIP extraction requires resource and member validation.
- DC296: `http.client.HTTPConnection` — Plain HTTP connection lacks transport encryption.
- DC297: `smtplib.SMTP` — SMTP transport requires STARTTLS or trusted local transport.
- DC298: `poplib.POP3` — Plain POP3 transport requires encryption review.
- DC299: `imaplib.IMAP4` — Plain IMAP transport requires encryption review.

All are low-confidence-in-impact review signals, not demonstrated vulnerabilities. Encrypted transport alternatives are negative controls.

## Additional explicit security options

- DC2700: ssl.SSLContext (protocol) — Obsolete TLS protocol selected by keyword.
- DC2701: bcrypt.gensalt (rounds) — Minimum bcrypt work factor selected.
- DC2702: argon2.PasswordHasher (time_cost) — Single Argon2 pass requires parameter review.
- DC2703: argon2.PasswordHasher (memory_cost) — Very low Argon2 memory cost.
- DC2704: asyncssh.connect (known_hosts) — SSH host-key verification disabled.
- DC2705: paramiko.Transport (strict_kex) — Strict SSH key exchange disabled.
- DC2706: aiohttp.TCPConnector (ssl) — TLS certificate verification disabled.
- DC2707: aiohttp.ClientSession (trust_env) — HTTP client trusts environment proxy settings.
- DC2708: requests.Session.send (verify) — Prepared request TLS verification disabled.
- DC2709: urllib3.disable_warnings (category) — Insecure request warnings suppressed.
- DC2710: django.core.files.storage.FileSystemStorage (file_permissions_mode) — Uploaded files explicitly configured world-writable.
- DC2711: jinja2.Environment (auto_reload) — Template auto-reload explicitly enabled; review template directory trust.
- DC2712: os.open (mode) — File creation requests world-writable permissions.
- DC2713: os.mkdir (mode) — Directory creation requests world-writable permissions; umask may restrict them.
- DC2714: torch.hub.load (trust_repo) — Remote model repository explicitly trusted for code execution.
- DC2715: transformers.AutoModel.from_pretrained (trust_remote_code) — Remote model code execution explicitly enabled.
- DC2716: transformers.AutoTokenizer.from_pretrained (trust_remote_code) — Remote tokenizer code execution explicitly enabled.
- DC2717: flask.Flask.run (use_debugger) — Interactive Flask debugger explicitly enabled.
- DC2718: starlette.applications.Starlette (debug) — Starlette debug responses enabled.
- DC2719: fastapi.FastAPI (debug) — FastAPI debug responses enabled.

These checks are literal or qualified-constant signals, not proof of exploitability. Library versions, umask and deployment context may change impact. Extended security IDs avoid dependency IDs DC301–DC302.

## Library configuration matrix

- DC2720 (low): ssl.SSLContext.wrap_socket, do_handshake_on_connect — TLS handshake deferred; ensure it precedes application traffic.
- DC2721 (low): ssl.create_default_context, cafile — Empty CA file path requires configuration review.
- DC2722 (high): aiohttp.ClientSession.get, ssl — Request TLS verification disabled.
- DC2723 (high): aiohttp.ClientSession.post, ssl — Request TLS verification disabled.
- DC2724 (high): aiohttp.ClientSession.request, ssl — Request TLS verification disabled.
- DC2725 (high): urllib3.HTTPSConnectionPool, cert_reqs — HTTPS pool certificate verification disabled.
- DC2726 (high): urllib3.HTTPSConnectionPool, assert_hostname — HTTPS pool hostname verification disabled.
- DC2727 (high): urllib3.PoolManager, assert_hostname — Pool hostname verification disabled.
- DC2728 (high): httpx.HTTPTransport, verify — HTTP transport certificate verification disabled.
- DC2729 (high): httpx.AsyncHTTPTransport, verify — Async HTTP transport certificate verification disabled.
- DC2730 (low): httpx.Client, trust_env — Environment proxy and CA configuration trusted.
- DC2731 (low): httpx.AsyncClient, trust_env — Async client trusts environment proxy and CA configuration.
- DC2732 (low): paramiko.SSHClient.connect, look_for_keys — Automatic local SSH key discovery requires credential review.
- DC2733 (medium): asyncssh.connect, agent_forwarding — SSH agent forwarding explicitly enabled.
- DC2734 (low): asyncssh.connect, server_host_key_algs — Empty SSH host-key algorithm list requires review.
- DC2735 (medium): docker.DockerClient, tls — Docker client TLS explicitly disabled; review endpoint transport.
- DC2736 (medium): docker.APIClient, tls — Docker API TLS explicitly disabled; review endpoint transport.
- DC2737 (high): docker.tls.TLSConfig, verify — Docker TLS certificate verification disabled.
- DC2738 (high): redis.Redis, ssl_cert_reqs — Redis TLS certificate verification disabled.
- DC2739 (medium): redis.Redis, ssl_check_hostname — Redis TLS hostname verification disabled.
- DC2740 (high): pymongo.MongoClient, tlsAllowInvalidCertificates — MongoDB accepts invalid TLS certificates.
- DC2741 (high): pymongo.MongoClient, tlsAllowInvalidHostnames — MongoDB accepts invalid TLS hostnames.
- DC2742 (high): pymongo.MongoClient, tlsInsecure — MongoDB insecure TLS mode enabled.
- DC2743 (medium): psycopg.connect, sslmode — PostgreSQL TLS disabled.
- DC2744 (low): psycopg2.connect, sslmode — PostgreSQL permits unencrypted connections.
- DC2745 (medium): mysql.connector.connect, ssl_disabled — MySQL TLS explicitly disabled.
- DC2746 (medium): mysql.connector.connect, ssl_verify_cert — MySQL certificate verification disabled.
- DC2747 (medium): mysql.connector.connect, ssl_verify_identity — MySQL hostname verification disabled.
- DC2748 (low): starlette.responses.Response.set_cookie, httponly — Cookie accessible to scripts; review sensitivity.
- DC2749 (low): starlette.responses.Response.set_cookie, secure — Cookie lacks secure transport restriction.
- DC2750 (medium): starlette.middleware.sessions.SessionMiddleware, https_only — Session cookie HTTPS restriction disabled.
- DC2751 (low): starlette.middleware.sessions.SessionMiddleware, same_site — Cross-site session cookie permitted; review CSRF controls.
- DC2752 (medium): starlette.middleware.trustedhost.TrustedHostMiddleware, allowed_hosts — Trusted-host middleware accepts all hosts.
- DC2753 (low): starlette.middleware.cors.CORSMiddleware, allow_origins — Wildcard CORS origins; review exposure.
- DC2754 (low): flask_cors.CORS, supports_credentials — Credentialed CORS requires restrictive origins.
- DC2755 (low): werkzeug.wrappers.Response.set_cookie, httponly — Cookie accessible to scripts; review sensitivity.
- DC2756 (low): werkzeug.wrappers.Response.set_cookie, secure — Cookie lacks secure transport restriction.
- DC2757 (medium): transformers.AutoConfig.from_pretrained, trust_remote_code — Remote configuration code explicitly trusted.
- DC2758 (medium): transformers.AutoModelForCausalLM.from_pretrained, trust_remote_code — Remote language model code explicitly trusted.
- DC2759 (low): onnxruntime.SessionOptions, enable_profiling — Profiling enabled; review sensitive model metadata and output location.

These IDs represent API-specific checks, not distinct vulnerability classes. Some options are legitimate in context; low-severity signals require review. Qualified names and literal options only; instance resolution is not provided by this matrix.

## Infrastructure SDK checks

- DC2760 (high): docker.models.containers.ContainerCollection.run — Container runs with elevated privileges.
- DC2761 (medium): docker.models.containers.ContainerCollection.run — Container shares host network namespace.
- DC2762 (medium): docker.models.containers.ContainerCollection.run — Container shares host PID namespace.
- DC2763 (medium): docker.models.containers.ContainerCollection.run — Container shares host IPC namespace.
- DC2764 (medium): docker.models.containers.ContainerCollection.run — Container explicitly runs as root.
- DC2765 (high): docker.models.containers.ContainerCollection.run — Container receives all Linux capabilities.
- DC2766 (high): docker.models.containers.ContainerCollection.run — Container seccomp restrictions disabled.
- DC2767 (high): docker.models.containers.ContainerCollection.run — Container AppArmor restrictions disabled.
- DC2768 (high): kubernetes.client.V1SecurityContext — Kubernetes container privileged mode enabled.
- DC2769 (medium): kubernetes.client.V1SecurityContext — Container privilege escalation allowed.
- DC2770 (medium): kubernetes.client.V1SecurityContext — Container explicitly runs as UID zero.
- DC2771 (low): kubernetes.client.V1SecurityContext — Non-root execution requirement disabled.
- DC2772 (medium): kubernetes.client.V1PodSpec — Pod shares host network.
- DC2773 (medium): kubernetes.client.V1PodSpec — Pod shares host PID namespace.
- DC2774 (medium): kubernetes.client.V1PodSpec — Pod shares host IPC namespace.
- DC2775 (low): kubernetes.client.V1PodSpec — Service account token explicitly mounted; review necessity.
- DC2776 (high): kubernetes.client.V1Capabilities — All Linux capabilities requested.
- DC2777 (high): kubernetes.client.V1SeccompProfile — Pod seccomp restrictions disabled.
- DC2778 (high): kubernetes.client.V1HostPathVolumeSource — Host root filesystem exposed as a volume.
- DC2779 (high): kubernetes.client.V1HostPathVolumeSource — Docker daemon socket exposed as a volume.
- DC2780 (high): kubernetes.client.Configuration.verify_ssl — Kubernetes API TLS verification disabled.
- DC2781 (medium): botocore.config.Config — Unsigned AWS requests explicitly configured.
- DC2782 (high): boto3.client — AWS client certificate verification disabled.
- DC2783 (high): boto3.resource — AWS resource certificate verification disabled.
- DC2784 (low): pika.ConnectionParameters — AMQP TLS options explicitly absent.
- DC2785 (low): ldap3.Server — LDAP TLS not enabled at connection creation; review StartTLS.
- DC2786 (high): ldap3.Tls — LDAP certificate verification disabled.
- DC2787 (high): elasticsearch.Elasticsearch — Elasticsearch certificate verification disabled.

These are Python SDK checks, not YAML, Dockerfile or Terraform scanners. Qualified names and literal options only; ordinary instance aliases are not resolved. Some options are context-dependent. The cumulative target is 185 rule identifiers, not 185 unique vulnerability classes; full integration and CI verification remain required.
