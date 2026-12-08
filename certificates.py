import json, base64
from pathlib import Path
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.exceptions import InvalidSignature
from datetime import datetime, timedelta, timezone

def to_canonical_json(data: dict[str, str]) -> bytes:
    text = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return text.encode("utf-8")

def build_certificate_payload(subject: str, public_key_path:str,) -> dict[str, str]:
    public_key_pem = Path(public_key_path).read_text(encoding="utf-8")
    now = datetime.now(timezone.utc)

    return {
        "subject": subject,
        "issuer": "CA Local",
        "public_key_pem": public_key_pem,
        "not_before": now.isoformat(),
        "not_after": (now + timedelta(days=365)).isoformat(),
    }

def sign_payload(payload: dict[str, str], ca_private_key_path: str) -> str:
    ca_private_key = serialization.load_pem_private_key(
        Path(ca_private_key_path).read_bytes(),
        password=None,
    )

    signature = ca_private_key.sign(
        to_canonical_json(payload),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    return base64.b64encode(signature).decode("utf-8")

def issue_certificate(subject: str, public_key_path: str, ca_private_key_path: str, output_path: str) -> None:
    certificate = build_certificate_payload(subject, public_key_path)
    certificate["signature"] = sign_payload(certificate, ca_private_key_path)
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(certificate, indent=4, ensure_ascii=False), encoding="utf-8")
    print(f"Certificado de {subject} salvo em {destination}")

def verify_certificate(certificate_path: str, ca_public_key_path: str, expected_subject: str) -> bool:
    certificate = json.loads(Path(certificate_path).read_text(encoding="utf-8"))

    signature = base64.b64decode(certificate.pop("signature"), validate=True)
    ca_public_key = serialization.load_pem_public_key(
        Path(ca_public_key_path).read_bytes(),
    )

    try:
        ca_public_key.verify(
            signature,
            to_canonical_json(certificate),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
    except InvalidSignature:
        return False
    
    if certificate["subject"] != expected_subject:
        return False
    
    now = datetime.now(timezone.utc)
    not_before = datetime.fromisoformat(certificate["not_before"])
    not_after = datetime.fromisoformat(certificate["not_after"])
    if not (not_before <= now <= not_after):
        return False

    return True


def generate_key_pair(folder: str) -> None:
    key_dir = Path(folder)
    key_dir.mkdir(parents=True, exist_ok=True)

    private_path = key_dir / "private.pem"
    public_path = key_dir / "public.pem"

    if private_path.exists() or public_path.exists():
        raise FileExistsError(f"Já existem chaves em {key_dir}; não vou sobrescrevê-las.")

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072,
    )

    private_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    private_path.chmod(0o600)

    public_path.write_bytes(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    print(f"Chaves criadas em {key_dir}")


if __name__ == "__main__":
    for folder in ("ca_keys", "alice_keys", "bob_keys"):
        generate_key_pair(folder)