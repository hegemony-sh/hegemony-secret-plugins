# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Set up throwaway accounts on a Vaultwarden test server, as a Bitwarden client would.

The Bitwarden CLI cannot register an account or create an organization, and the
server stores only data the client has encrypted. So the integration tests play the
client here: they derive the keys from a random master password, register, create an
organization with collections, invite and confirm members, and create items the way
another Bitwarden app would. Test-only code: the plugin itself leaves all encryption
to the CLI.

Every credential is random and generated on the spot. Only ever point this at a
server you can throw away: it needs open sign-ups.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asymmetric_padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

_KDF = {"kdf": 0, "kdfIterations": 600_000}  # PBKDF2-SHA256, the Bitwarden default
_DEVICE = {
    "deviceType": "21",
    "deviceIdentifier": "00000000-0000-4000-8000-0000000000a1",
    "deviceName": "hegemony-integration-tests",
}
# Vaultwarden 1.38 refuses a login without this header, as Bitwarden's own server does.
_CLIENT_HEADERS = {"Bitwarden-Client-Version": "2026.11.1"}


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


@dataclass(frozen=True, repr=False)
class SymmetricKey:
    """An AES-256 key with its HMAC-SHA256 key, as Bitwarden pairs them."""

    enc: bytes
    mac: bytes

    @classmethod
    def generate(cls) -> SymmetricKey:
        raw = os.urandom(64)
        return cls(raw[:32], raw[32:])

    def to_bytes(self) -> bytes:
        return self.enc + self.mac


def _hkdf_expand(prk: bytes, info: bytes) -> bytes:
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def _stretch(master_key: bytes) -> SymmetricKey:
    return SymmetricKey(_hkdf_expand(master_key, b"enc"), _hkdf_expand(master_key, b"mac"))


def encrypt(plaintext: bytes, key: SymmetricKey) -> str:
    """A type-2 "EncString": AES-256-CBC, then HMAC-SHA256 over IV and ciphertext."""
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key.enc), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    mac = hmac.new(key.mac, iv + ciphertext, hashlib.sha256).digest()
    return f"2.{_b64(iv)}|{_b64(ciphertext)}|{_b64(mac)}"


def encrypt_text(text: str, key: SymmetricKey) -> str:
    return encrypt(text.encode(), key)


class ServerError(RuntimeError):
    """The test server refused a setup call."""


class Account:
    """One registered user, able to act as a Bitwarden client against the server."""

    def __init__(self, server_url: str, ca_file: str) -> None:
        self.server_url = server_url.rstrip("/")
        self._tls = ssl.create_default_context(cafile=ca_file)
        self.email = f"it-{secrets.token_hex(6)}@example.com"
        self.password = secrets.token_urlsafe(18)
        master_key = hashlib.pbkdf2_hmac(
            "sha256", self.password.encode(), self.email.encode(), _KDF["kdfIterations"], 32
        )
        self.password_hash = _b64(
            hashlib.pbkdf2_hmac("sha256", master_key, self.password.encode(), 1, 32)
        )
        self.user_key = SymmetricKey.generate()
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._protected_user_key = encrypt(self.user_key.to_bytes(), _stretch(master_key))
        self._token = ""
        self.user_id = ""

    def __repr__(self) -> str:
        return f"Account({self.email!r}, <credentials redacted>)"

    def _call(self, method: str, path: str, *, json_body: Any = None, form: Any = None) -> Any:
        headers = {"Accept": "application/json", **_CLIENT_HEADERS}
        data = None
        if json_body is not None:
            data = json.dumps(json_body).encode()
            headers["Content-Type"] = "application/json"
        elif form is not None:
            data = urllib.parse.urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        request = urllib.request.Request(
            self.server_url + path, data=data, headers=headers, method=method
        )
        # No proxy: the server listens on loopback.
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=self._tls)
        )
        try:
            with opener.open(request, timeout=30) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            raise ServerError(f"{method} {path}: HTTP {exc.code} {exc.read()[:300]!r}") from None
        return json.loads(raw) if raw else None

    def register(self) -> Account:
        public_der = self.private_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        private_der = self.private_key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        # Without mail configured, the server hands the verification token straight back.
        token = self._call(
            "POST",
            "/identity/accounts/register/send-verification-email",
            json_body={"email": self.email, "name": "Integration Test"},
        )
        self._call(
            "POST",
            "/identity/accounts/register/finish",
            json_body={
                "email": self.email,
                "emailVerificationToken": token,
                "masterPasswordHash": self.password_hash,
                "key": self._protected_user_key,
                **_KDF,
                "keys": {
                    "publicKey": _b64(public_der),
                    "encryptedPrivateKey": encrypt(private_der, self.user_key),
                },
            },
        )
        login = self._call(
            "POST",
            "/identity/connect/token",
            form={
                "grant_type": "password",
                "username": self.email,
                "password": self.password_hash,
                "scope": "api offline_access",
                "client_id": "web",
                **_DEVICE,
            },
        )
        self._token = login["access_token"]
        self.user_id = self._call("GET", "/api/accounts/profile")["id"]
        return self

    def api_key(self) -> tuple[str, str]:
        """The personal API key: ``("user.<id>", secret)``."""
        body = self._call(
            "POST", "/api/accounts/api-key", json_body={"masterPasswordHash": self.password_hash}
        )
        return f"user.{self.user_id}", body["apiKey"]

    def _wrap_for(self, key: SymmetricKey, member: Account) -> str:
        wrapped = member.private_key.public_key().encrypt(
            key.to_bytes(),
            asymmetric_padding.OAEP(
                mgf=asymmetric_padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None
            ),
        )
        return f"4.{_b64(wrapped)}"

    def create_organization(self, name: str, first_collection: str) -> Organization:
        key = SymmetricKey.generate()
        body = self._call(
            "POST",
            "/api/organizations",
            json_body={
                "name": name,
                "billingEmail": self.email,
                "collectionName": encrypt_text(first_collection, key),
                "key": self._wrap_for(key, self),
                "planType": 0,
            },
        )
        collections = self._call("GET", f"/api/organizations/{body['id']}/collections")
        organization = Organization(self, body["id"], name, key)
        organization.collections[first_collection] = collections["data"][0]["id"]
        return organization


@dataclass
class Organization:
    """An organization its owner set up, with the ids of its collections by name."""

    owner: Account
    id: str
    name: str
    key: SymmetricKey

    def __post_init__(self) -> None:
        self.collections: dict[str, str] = {}

    def add_collection(self, name: str, *, writers: tuple[str, ...] = ()) -> str:
        """A collection that the members with these membership ids can edit."""
        body = self.owner._call(
            "POST",
            f"/api/organizations/{self.id}/collections",
            json_body={
                "name": encrypt_text(name, self.key),
                "groups": [],
                "users": [
                    {"id": member, "readOnly": False, "hidePasswords": False, "manage": False}
                    for member in writers
                ],
                "externalId": None,
            },
        )
        self.collections[name] = body["id"]
        return body["id"]

    def invite(self, member: Account, collection: str, *, read_only: bool) -> str:
        """Invite a registered user to one collection; returns the membership id."""
        self.owner._call(
            "POST",
            f"/api/organizations/{self.id}/users/invite",
            json_body={
                "emails": [member.email],
                "type": 2,
                "groups": [],
                "collections": [
                    {
                        "id": self.collections[collection],
                        "readOnly": read_only,
                        "hidePasswords": False,
                        "manage": False,
                    }
                ],
            },
        )
        members = self.owner._call("GET", f"/api/organizations/{self.id}/users")["data"]
        return next(m["id"] for m in members if m["email"] == member.email)

    def confirm(self, member: Account, membership_id: str) -> None:
        self.owner._call(
            "POST",
            f"/api/organizations/{self.id}/users/{membership_id}/confirm",
            json_body={"key": self.owner._wrap_for(self.key, member)},
        )

    def add_login(self, collection: str, name: str, *, own_key: bool) -> str:
        """A Login item, made outside Hegemony; ``own_key`` gives it an item key."""
        item_key = SymmetricKey.generate() if own_key else self.key
        body = self.owner._call(
            "POST",
            "/api/ciphers/create",
            json_body={
                "cipher": {
                    "type": 1,
                    "organizationId": self.id,
                    "key": encrypt(item_key.to_bytes(), self.key) if own_key else None,
                    "name": encrypt_text(name, item_key),
                    "notes": encrypt_text("rack 12", item_key),
                    "login": {
                        "username": encrypt_text("admin", item_key),
                        "password": encrypt_text("hunter2", item_key),
                        "totp": encrypt_text("JBSWY3DPEHPK3PXP", item_key),
                    },
                    "fields": [
                        {
                            "type": 0,
                            "name": encrypt_text("enable", item_key),
                            "value": encrypt_text("hunter3", item_key),
                        }
                    ],
                    "encryptedFor": self.owner.user_id,
                },
                "collectionIds": [self.collections[collection]],
            },
        )
        return body["id"]
