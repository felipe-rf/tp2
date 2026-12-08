import os
import hashlib
import json

from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature
from certificates import verify_certificate

def encrypt_message(message: str) -> tuple[bytes, bytes, bytes]:
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)

    aes = AESGCM(key)
    ciphertext = aes.encrypt(nonce, message.encode("utf-8"), None)
    return key, nonce, ciphertext

def decrypt_message(key: bytes, nonce: bytes, ciphertext: bytes) -> str:
    aes = AESGCM(key)
    plaintext = aes.decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8")

def sha256_message(message: str) -> str:
    message_bytes = message.encode("utf-8")
    return hashlib.sha256(message_bytes).hexdigest()

def wrap_symmetric_key(key: bytes, recipient_public_key_pem: str) -> bytes:
    public_key = serialization.load_pem_public_key(recipient_public_key_pem.encode("utf-8"))

    if not isinstance(public_key, rsa.RSAPublicKey):
         raise TypeError("A chave do destinatário precisa ser RSA.")


    return public_key.encrypt(
        key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

def unwrap_symmetric_key(
    wrapped_key: bytes,
    recipient_private_key_path: str,
) -> bytes:
    private_key = serialization.load_pem_private_key(
        Path(recipient_private_key_path).read_bytes(),
        password=None,
    )

    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise TypeError("A chave privada do destinatário precisa ser RSA.")

    return private_key.decrypt(
        wrapped_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

def sign_message(message: str, sender_private_key_path: str) -> bytes:
    private_key = serialization.load_pem_private_key(
        Path(sender_private_key_path).read_bytes(),
        password=None,
    )

    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise TypeError("A chave privada do remetente precisa ser RSA.")

    return private_key.sign(
        message.encode("utf-8"),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

def verify_message_signature(
    message: str,
    signature: bytes,
    sender_certificate_path: str,
    ca_public_key_path: str,
    expected_sender: str,
) -> bool:
    certificate = json.loads(Path(sender_certificate_path).read_text(encoding="utf-8"))

    if not verify_certificate(sender_certificate_path,ca_public_key_path, expected_sender):
        return False

    public_key = serialization.load_pem_public_key(
        certificate["public_key_pem"].encode("utf-8"),
    )

    if not isinstance(public_key, rsa.RSAPublicKey):
        raise TypeError("A chave pública do remetente precisa ser RSA.")
    
    try:
        public_key.verify(
            signature,
            message.encode("utf-8"),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
    except InvalidSignature:
        return False

    return True
