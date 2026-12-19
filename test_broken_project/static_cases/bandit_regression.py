"""Static test material only; never imported by the application."""
import ssl as tls
import hashlib
import tempfile
import jinja2
import jsonpickle
import paramiko
from django.utils.safestring import mark_safe
from huggingface_hub import hf_hub_download
from urllib.request import urlopen


def cases(payload, host, user):
    tls.SSLContext(3)  # GT: tls_legacy
    tls.SSLContext(tls.PROTOCOL_TLS_CLIENT)  # GT: tls_modern
    hashlib.md5(payload)  # GT: hash_weak
    hashlib.md5(payload, usedforsecurity=False)  # GT: hash_nonsecurity
    tempfile.mktemp()  # GT: tempfile_unsafe
    tempfile.NamedTemporaryFile()  # GT: tempfile_safe
    jinja2.Environment()  # GT: template_default
    jinja2.Environment(autoescape=True)  # GT: template_safe
    jsonpickle.decode(payload, safe=False)  # GT: decode_unsafe
    mark_safe(payload)  # GT: html_trust
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # GT: ssh_unsafe
    ssh.set_missing_host_key_policy(paramiko.RejectPolicy())  # GT: ssh_safe
    ssh.exec_command(payload)  # GT: ssh_command
    hf_hub_download('org/model', 'config.json')  # GT: hub_unpinned
    hf_hub_download('org/model', 'config.json', revision='0123456789abcdef0123456789abcdef01234567')  # GT: hub_pinned
    urlopen(user)  # GT: url_review
