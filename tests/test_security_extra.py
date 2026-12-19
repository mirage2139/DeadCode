import ast
import unittest
from types import SimpleNamespace
from deadcode_suite.checks.security_extra import analyze

class SecurityExtraTests(unittest.TestCase):
    def scan(self, code):
        tree = ast.parse(code)
        def resolve(node):
            if isinstance(node, ast.Name):
                return node.id
            if isinstance(node, ast.Attribute):
                return resolve(node.value) + "." + node.attr
            return ""
        return [f.rule for f in analyze(SimpleNamespace(nodes=list(ast.walk(tree)), tree=tree, path="fixture.py"), resolve)]

    def test_unsafe_yaml(self):
        self.assertEqual(self.scan("yaml.load(data, Loader=yaml.UnsafeLoader)"), ["DC214"])

    def test_safe_yaml(self):
        self.assertEqual(self.scan("yaml.load(data, Loader=yaml.SafeLoader)"), [])

    def test_temporary_file(self):
        self.assertEqual(self.scan("tempfile.mktemp()"), ["DC215"])
        self.assertEqual(self.scan("tempfile.mkstemp()"), [])

    def test_pbkdf2(self):
        self.assertEqual(self.scan("hashlib.pbkdf2_hmac('sha256', p, s, 1000)"), ["DC218"])
        self.assertEqual(self.scan("hashlib.pbkdf2_hmac('sha256', p, s, 600000)"), [])

    def test_api_signals(self):
        for code, rule in [
            ("os.system(command)", "DC219"),
            ("ftplib.FTP(host)", "DC220"),
            ("ssl.wrap_socket(sock)", "DC221"),
            ("Crypto.Cipher.DES.new(key)", "DC222"),
            ("cryptography.hazmat.primitives.ciphers.modes.ECB()", "DC223"),
            ("xml.etree.ElementTree.fromstring(data)", "DC224"),
            ("requests.get(url)", "DC225"),
            ("ssl.SSLContext(ssl.PROTOCOL_TLSv1)", "DC226"),
            ("os.chmod(path, 0o777)", "DC227"),
            ("jinja2.Environment(autoescape=False)", "DC228"),
        ]:
            with self.subTest(rule=rule):
                self.assertEqual(self.scan(code), [rule])

    def test_negative_controls(self):
        for code in ["requests.get(url, timeout=5)", "requests.get(url, **options)",
                     "os.chmod(path, 0o600)", "ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)",
                     "jinja2.Environment(autoescape=True)", "subprocess.run(args, shell=False)"]:
            with self.subTest(code=code):
                self.assertEqual(self.scan(code), [])

    def test_extended_api_signals(self):
        for code, rule in [
            ("paramiko.AutoAddPolicy()", "DC229"),
            ("paramiko.WarningPolicy()", "DC229"),
            ("django.utils.safestring.mark_safe()", "DC230"),
            ("markupsafe.Markup(value)", "DC230"),
            ("flask.render_template_string()", "DC231"),
            ("logging.config.listen()", "DC232"),
            ("shelve.open()", "DC233"),
            ("torch.load()", "DC234"),
            ("pickle.Unpickler()", "DC203"),
            ("jsonpickle.decode()", "DC238"),
            ("pandas.read_pickle()", "DC238"),
            ("joblib.load()", "DC238"),
            ("xml.sax.parse()", "DC224"),
            ("xml.sax.parseString()", "DC224"),
            ("cryptography.hazmat.primitives.ciphers.algorithms.TripleDES()", "DC222"),
            ("Crypto.Cipher.DES3.new()", "DC222"),
            ("os.execvp()", "DC239"),
            ("os.execlp()", "DC239"),
            ("os.execvpe()", "DC239"),
            ("os.execlpe()", "DC239"),
            ("os.spawnvp()", "DC239"),
            ("os.spawnvpe()", "DC239"),
            ("http.server.HTTPServer()", "DC240"),
            ("http.server.ThreadingHTTPServer()", "DC240"),
            ("werkzeug.debug.DebuggedApplication()", "DC241"),
            ("pdb.set_trace()", "DC242"),
            ("builtins.breakpoint()", "DC242"),
            ("breakpoint()", "DC242"),
            ("ssl._create_stdlib_context()", "DC243"),
            ("os.chroot()", "DC244"),
            ("jwt.decode(token, options={'verify_signature': False})", "DC235"),
            ("uvicorn.run(app, reload=True)", "DC236"),
            ("lxml.etree.XMLParser(resolve_entities=True)", "DC237"),
            ("uvicorn.run(app, host='0.0.0.0')", "DC245"),
            ("hashlib.new('md5')", "DC246"),
            ("subprocess.Popen(args, preexec_fn=fn)", "DC247"),
            ("tarfile.TarFile.extractall(archive)", "DC248"),
        ]:
            with self.subTest(rule=rule, code=code):
                self.assertEqual(self.scan(code), [rule])

    def test_extended_negative_controls(self):
        for code in ["paramiko.RejectPolicy()", "jwt.decode(token, options={'verify_signature': True})",
                     "uvicorn.run(app, reload=False)", "lxml.etree.XMLParser(resolve_entities=False)",
                     "uvicorn.run(app, host='127.0.0.1')", "hashlib.new('sha256')",
                     "subprocess.Popen(args)", "tarfile.TarFile.extractall(archive, filter='data')"]:
            with self.subTest(code=code):
                self.assertEqual(self.scan(code), [])

    def test_additional_review_apis(self):
        for code, rule in [
            ("ctypes.CDLL()", "DC280"),
            ("importlib.util.spec_from_file_location()", "DC281"),
            ("runpy.run_path()", "DC282"),
            ("code.InteractiveConsole()", "DC283"),
            ("xml.dom.pulldom.parse()", "DC284"),
            ("ssl.RAND_pseudo_bytes()", "DC285"),
            ("cryptography.hazmat.primitives.ciphers.modes.OFB()", "DC286"),
            ("cryptography.hazmat.primitives.ciphers.modes.CFB()", "DC287"),
            ("cryptography.hazmat.primitives.ciphers.modes.CTR()", "DC288"),
            ("cryptography.hazmat.primitives.ciphers.modes.CBC()", "DC289"),
            ("os.setuid()", "DC290"),
            ("os.setgid()", "DC291"),
            ("os.mkfifo()", "DC292"),
            ("os.mknod()", "DC293"),
            ("shutil.unpack_archive()", "DC294"),
            ("zipfile.ZipFile.extractall()", "DC295"),
            ("http.client.HTTPConnection()", "DC296"),
            ("smtplib.SMTP()", "DC297"),
            ("poplib.POP3()", "DC298"),
            ("imaplib.IMAP4()", "DC299"),
        ]:
            with self.subTest(code=code):
                self.assertEqual(self.scan(code), [rule])
        for code in ['http.client.HTTPSConnection(host)', 'poplib.POP3_SSL(host)', 'imaplib.IMAP4_SSL(host)', 'smtplib.SMTP_SSL(host)']:
            self.assertEqual(self.scan(code), [])
