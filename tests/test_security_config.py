import ast
import unittest
from types import SimpleNamespace
from deadcode_suite.checks.security_config import analyze

class SecurityConfigTests(unittest.TestCase):
    def scan(self, code, path='sample.py'):
        def resolve(node):
            if isinstance(node, ast.Name):
                return node.id
            if isinstance(node, ast.Attribute):
                return resolve(node.value) + "." + node.attr
            return ""
        tree = ast.parse(code)
        source = SimpleNamespace(nodes=list(ast.walk(tree)), tree=tree, path=path)
        return [f.rule for f in analyze(source, resolve)]

    def test_signals(self):
        for code, expected in [
            ("import telnetlib", "DC249"),
            ("import pickle", "DC250"),
            ("from xmlrpc.server import SimpleXMLRPCServer", "DC251"),
            ("assert authorized", "DC252"),
            ("werkzeug.serving.run_simple(host, port, app, use_debugger=True)", "DC253"),
            ("requests.get(url, timeout=None)", "DC255"),
            ("logging.basicConfig(level='DEBUG')", "DC257"),
            ("http.cookiejar.Cookie(secure=False)", "DC258"),
            ("@django.views.decorators.csrf.csrf_exempt\ndef view(): pass", "DC259"),
        ]:
            with self.subTest(code=code):
                self.assertEqual(self.scan(code), [expected])

    def test_safe(self):
        for code in ["import json", "requests.get(url, timeout=5)", "logging.basicConfig(level='INFO')", "http.cookiejar.Cookie(secure=True)", "werkzeug.serving.run_simple(host, port, app, use_debugger=False)"]:
            self.assertEqual(self.scan(code), [])

    def test_django_settings(self):
        for code, expected in [
            ("DEBUG = True", "DC260"),
            ("SESSION_COOKIE_SECURE = False", "DC261"),
            ("CSRF_COOKIE_SECURE = False", "DC262"),
            ("SESSION_COOKIE_HTTPONLY = False", "DC263"),
            ("SECURE_SSL_REDIRECT = False", "DC264"),
            ("SECURE_HSTS_SECONDS = 0", "DC265"),
            ("ALLOWED_HOSTS = ['*']", "DC266"),
        ]:
            with self.subTest(code=code):
                self.assertEqual(self.scan(code, "app/settings.py"), [expected])
                self.assertEqual(self.scan(code), [])
        self.assertEqual(self.scan("DEBUG = False\nALLOWED_HOSTS = ['example.org']", "settings.py"), [])

    def test_crypto_config(self):
        self.assertEqual(self.scan("urllib.request.urlopen(url, context=ssl._create_unverified_context())"), ["DC267"])
        self.assertEqual(self.scan("jwt.encode(data, key, algorithm='none')"), ["DC268"])
        self.assertEqual(self.scan("hashlib.scrypt(data, n=512)"), ["DC269"])
        self.assertEqual(self.scan("hashlib.scrypt(data, n=32768)"), [])

    def test_explicit_security_options(self):
        for code, expected in [
            ("numpy.load(allow_pickle=True)", "DC270"),
            ("httpx.Client(verify=False)", "DC271"),
            ("httpx.Client(timeout=None)", "DC272"),
            ("lxml.etree.XMLParser(huge_tree=True)", "DC273"),
            ("lxml.etree.XMLParser(no_network=False)", "DC274"),
            ("werkzeug.serving.run_simple(use_reloader=True)", "DC275"),
            ("urllib3.PoolManager(cert_reqs=\"CERT_NONE\")", "DC276"),
            ("requests.Session.request(verify=False)", "DC277"),
            ("tarfile.TarFile.extractall(filter=\"fully_trusted\")", "DC278"),
            ("flask.Flask.run(debug=True)", "DC279"),
        ]:
            with self.subTest(code=code):
                self.assertEqual(self.scan(code), [expected])
        for code in ['numpy.load(path, allow_pickle=False)', 'httpx.Client(verify=True)', 'httpx.Client(timeout=10)', 'lxml.etree.XMLParser(huge_tree=False)', 'tarfile.TarFile.extractall(archive, filter="data")']:
            self.assertEqual(self.scan(code), [])

    def test_more_explicit_options(self):
        for code, expected in [
            ("ssl.SSLContext(protocol=ssl.PROTOCOL_TLSv1)", "DC2700"),
            ("bcrypt.gensalt(rounds=4)", "DC2701"),
            ("argon2.PasswordHasher(time_cost=1)", "DC2702"),
            ("argon2.PasswordHasher(memory_cost=8)", "DC2703"),
            ("asyncssh.connect(known_hosts=None)", "DC2704"),
            ("paramiko.Transport(strict_kex=False)", "DC2705"),
            ("aiohttp.TCPConnector(ssl=False)", "DC2706"),
            ("aiohttp.ClientSession(trust_env=True)", "DC2707"),
            ("requests.Session.send(verify=False)", "DC2708"),
            ("urllib3.disable_warnings(category=urllib3.exceptions.InsecureRequestWarning)", "DC2709"),
            ("django.core.files.storage.FileSystemStorage(file_permissions_mode=511)", "DC2710"),
            ("jinja2.Environment(auto_reload=True, autoescape=True)", "DC2711"),
            ("os.open(mode=511)", "DC2712"),
            ("os.mkdir(mode=511)", "DC2713"),
            ("torch.hub.load(trust_repo=True)", "DC2714"),
            ("transformers.AutoModel.from_pretrained(trust_remote_code=True)", "DC2715"),
            ("transformers.AutoTokenizer.from_pretrained(trust_remote_code=True)", "DC2716"),
            ("flask.Flask.run(use_debugger=True)", "DC2717"),
            ("starlette.applications.Starlette(debug=True)", "DC2718"),
            ("fastapi.FastAPI(debug=True)", "DC2719"),
        ]:
            with self.subTest(code=code):
                self.assertEqual(self.scan(code), [expected])
        for code in ['asyncssh.connect(host, known_hosts=path)', 'aiohttp.TCPConnector(ssl=True)', 'torch.hub.load(repo, trust_repo=False)', 'fastapi.FastAPI(debug=False)', 'bcrypt.gensalt(rounds=12)']:
            self.assertEqual(self.scan(code), [])

    def test_library_configuration_matrix(self):
        for code, expected in [
            ("ssl.SSLContext.wrap_socket(do_handshake_on_connect=False)", "DC2720"),
            ("ssl.create_default_context(cafile=\"\")", "DC2721"),
            ("aiohttp.ClientSession.get(ssl=False)", "DC2722"),
            ("aiohttp.ClientSession.post(ssl=False)", "DC2723"),
            ("aiohttp.ClientSession.request(ssl=False)", "DC2724"),
            ("urllib3.HTTPSConnectionPool(cert_reqs=\"CERT_NONE\")", "DC2725"),
            ("urllib3.HTTPSConnectionPool(assert_hostname=False)", "DC2726"),
            ("urllib3.PoolManager(assert_hostname=False)", "DC2727"),
            ("httpx.HTTPTransport(verify=False)", "DC2728"),
            ("httpx.AsyncHTTPTransport(verify=False)", "DC2729"),
            ("httpx.Client(trust_env=True)", "DC2730"),
            ("httpx.AsyncClient(trust_env=True)", "DC2731"),
            ("paramiko.SSHClient.connect(look_for_keys=True)", "DC2732"),
            ("asyncssh.connect(agent_forwarding=True)", "DC2733"),
            ("asyncssh.connect(server_host_key_algs=[])", "DC2734"),
            ("docker.DockerClient(tls=False)", "DC2735"),
            ("docker.APIClient(tls=False)", "DC2736"),
            ("docker.tls.TLSConfig(verify=False)", "DC2737"),
            ("redis.Redis(ssl_cert_reqs=\"none\")", "DC2738"),
            ("redis.Redis(ssl_check_hostname=False)", "DC2739"),
            ("pymongo.MongoClient(tlsAllowInvalidCertificates=True)", "DC2740"),
            ("pymongo.MongoClient(tlsAllowInvalidHostnames=True)", "DC2741"),
            ("pymongo.MongoClient(tlsInsecure=True)", "DC2742"),
            ("psycopg.connect(sslmode=\"disable\")", "DC2743"),
            ("psycopg2.connect(sslmode=\"allow\")", "DC2744"),
            ("mysql.connector.connect(ssl_disabled=True)", "DC2745"),
            ("mysql.connector.connect(ssl_verify_cert=False)", "DC2746"),
            ("mysql.connector.connect(ssl_verify_identity=False)", "DC2747"),
            ("starlette.responses.Response.set_cookie(httponly=False)", "DC2748"),
            ("starlette.responses.Response.set_cookie(secure=False)", "DC2749"),
            ("starlette.middleware.sessions.SessionMiddleware(https_only=False)", "DC2750"),
            ("starlette.middleware.sessions.SessionMiddleware(same_site=\"none\")", "DC2751"),
            ("starlette.middleware.trustedhost.TrustedHostMiddleware(allowed_hosts=[\"*\"])", "DC2752"),
            ("starlette.middleware.cors.CORSMiddleware(allow_origins=[\"*\"])", "DC2753"),
            ("flask_cors.CORS(supports_credentials=True)", "DC2754"),
            ("werkzeug.wrappers.Response.set_cookie(httponly=False)", "DC2755"),
            ("werkzeug.wrappers.Response.set_cookie(secure=False)", "DC2756"),
            ("transformers.AutoConfig.from_pretrained(trust_remote_code=True)", "DC2757"),
            ("transformers.AutoModelForCausalLM.from_pretrained(trust_remote_code=True)", "DC2758"),
            ("onnxruntime.SessionOptions(enable_profiling=True)", "DC2759"),
        ]:
            with self.subTest(code=code):
                self.assertEqual(self.scan(code), [expected])
        for code in ['pymongo.MongoClient(tlsInsecure=False)', 'docker.tls.TLSConfig(verify=True)', 'httpx.HTTPTransport(verify=True)', 'starlette.middleware.trustedhost.TrustedHostMiddleware(allowed_hosts=["example.org"])', 'transformers.AutoConfig.from_pretrained(path, trust_remote_code=False)']:
            self.assertEqual(self.scan(code), [])

    def test_infrastructure_configuration_matrix(self):
        for code, expected in [
            ("docker.models.containers.ContainerCollection.run(privileged=True)", "DC2760"),
            ("docker.models.containers.ContainerCollection.run(network_mode=\"host\")", "DC2761"),
            ("docker.models.containers.ContainerCollection.run(pid_mode=\"host\")", "DC2762"),
            ("docker.models.containers.ContainerCollection.run(ipc_mode=\"host\")", "DC2763"),
            ("docker.models.containers.ContainerCollection.run(user=\"root\")", "DC2764"),
            ("docker.models.containers.ContainerCollection.run(cap_add=[\"ALL\"])", "DC2765"),
            ("docker.models.containers.ContainerCollection.run(security_opt=[\"seccomp=unconfined\"])", "DC2766"),
            ("docker.models.containers.ContainerCollection.run(security_opt=[\"apparmor=unconfined\"])", "DC2767"),
            ("kubernetes.client.V1SecurityContext(privileged=True)", "DC2768"),
            ("kubernetes.client.V1SecurityContext(allow_privilege_escalation=True)", "DC2769"),
            ("kubernetes.client.V1SecurityContext(run_as_user=0)", "DC2770"),
            ("kubernetes.client.V1SecurityContext(run_as_non_root=False)", "DC2771"),
            ("kubernetes.client.V1PodSpec(host_network=True)", "DC2772"),
            ("kubernetes.client.V1PodSpec(host_pid=True)", "DC2773"),
            ("kubernetes.client.V1PodSpec(host_ipc=True)", "DC2774"),
            ("kubernetes.client.V1PodSpec(automount_service_account_token=True)", "DC2775"),
            ("kubernetes.client.V1Capabilities(add=[\"ALL\"])", "DC2776"),
            ("kubernetes.client.V1SeccompProfile(type=\"Unconfined\")", "DC2777"),
            ("kubernetes.client.V1HostPathVolumeSource(path=\"/\")", "DC2778"),
            ("kubernetes.client.V1HostPathVolumeSource(path=\"/var/run/docker.sock\")", "DC2779"),
            ("kubernetes.client.Configuration.verify_ssl = False", "DC2780"),
            ("botocore.config.Config(signature_version=\"unsigned\")", "DC2781"),
            ("boto3.client(verify=False)", "DC2782"),
            ("boto3.resource(verify=False)", "DC2783"),
            ("pika.ConnectionParameters(ssl_options=None)", "DC2784"),
            ("ldap3.Server(use_ssl=False)", "DC2785"),
            ("ldap3.Tls(validate=0)", "DC2786"),
            ("elasticsearch.Elasticsearch(verify_certs=False)", "DC2787"),
        ]:
            with self.subTest(code=code):
                self.assertEqual(self.scan(code), [expected])
        for code in ['kubernetes.client.V1SecurityContext(privileged=False)', 'kubernetes.client.V1PodSpec(host_network=False)', 'boto3.client(service, verify=True)', 'elasticsearch.Elasticsearch(hosts, verify_certs=True)', 'kubernetes.client.V1Capabilities(add=["NET_BIND_SERVICE"])']:
            self.assertEqual(self.scan(code), [])
