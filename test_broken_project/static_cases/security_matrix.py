"""Static-only security audit fixtures. Never imported by the shop runtime."""
import requests as web
import jwt as tokens
import numpy as np
import aiohttp as http
from pymongo import MongoClient as DB
from kubernetes.client import V1SecurityContext as Context
import bcrypt as password_hash
import ssl as tls
import asyncssh as ssh
from fastapi import FastAPI as App
import boto3 as aws
import httpx as client

def configuration_examples(url, token, path, host, service):
    web.get(url, timeout=None)  # GT: security_0_positive
    web.get(url, timeout=5)  # GT: security_0_negative
    tokens.decode(token, options={'verify_signature': False})  # GT: security_1_positive
    tokens.decode(token, options={'verify_signature': True})  # GT: security_1_negative
    np.load(path, allow_pickle=True)  # GT: security_2_positive
    np.load(path, allow_pickle=False)  # GT: security_2_negative
    http.TCPConnector(ssl=False)  # GT: security_3_positive
    http.TCPConnector(ssl=True)  # GT: security_3_negative
    DB(tlsInsecure=True)  # GT: security_4_positive
    DB(tlsInsecure=False)  # GT: security_4_negative
    Context(privileged=True)  # GT: security_5_positive
    Context(privileged=False)  # GT: security_5_negative
    password_hash.gensalt(rounds=4)  # GT: security_6_positive
    password_hash.gensalt(rounds=12)  # GT: security_6_negative
    tls.create_default_context(cafile='')  # GT: security_7_positive
    tls.create_default_context()  # GT: security_7_negative
    ssh.connect(host, known_hosts=None)  # GT: security_8_positive
    ssh.connect(host, known_hosts=path)  # GT: security_8_negative
    App(debug=True)  # GT: security_9_positive
    App(debug=False)  # GT: security_9_negative
    aws.client(service, verify=False)  # GT: security_10_positive
    aws.client(service, verify=True)  # GT: security_10_negative
    client.Client(verify=False)  # GT: security_11_positive
    client.Client(verify=True)  # GT: security_11_negative
