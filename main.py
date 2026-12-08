import argparse
import base64
import json
import os
import tempfile
import uuid
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag

from certificates import verify_certificate
from crypto_utils import (
    decrypt_message,
    encrypt_message,
    sha256_message,
    sign_message,
    unwrap_symmetric_key,
    verify_message_signature,
    wrap_symmetric_key,
)


ROOT_DIR = Path(__file__).resolve().parent
MESSAGES_DIR = ROOT_DIR / "mensagens"
CA_PUBLIC_KEY = ROOT_DIR / "ca_keys" / "public.pem"
USERS = {
    "Alice": {
        "private_key": ROOT_DIR / "alice_keys" / "private.pem",
        "certificate": ROOT_DIR / "alice_keys" / "certificate.json",
    },
    "Bob": {
        "private_key": ROOT_DIR / "bob_keys" / "private.pem",
        "certificate": ROOT_DIR / "bob_keys" / "certificate.json",
    },
}
PACKET_FIELDS = {
    "sender",
    "recipient",
    "nonce",
    "ciphertext",
    "wrapped_key",
    "sha256",
    "signature",
}


class PacketTamperedError(ValueError):
    """Raised when a packet fails structural or cryptographic integrity checks."""


def _validate_roles(sender: str, recipient: str) -> None:
    if sender not in USERS or recipient not in USERS or sender == recipient:
        raise ValueError("Remetente ou destinatário inválido.")


def _signature_payload(sender: str, recipient: str, message: str) -> str:
    return json.dumps(
        {"sender": sender, "recipient": recipient, "message": message},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _load_verified_certificate(username: str) -> dict[str, Any]:
    certificate_path = USERS[username]["certificate"]
    certificate = json.loads(certificate_path.read_text(encoding="utf-8"))
    if not isinstance(certificate, dict):
        raise ValueError(f"Certificado inválido para {username}.")
    if certificate.get("issuer") != "CA Local":
        raise ValueError(f"Emissor inválido no certificado de {username}.")
    if not verify_certificate(str(certificate_path), str(CA_PUBLIC_KEY), username):
        raise ValueError(f"Certificado inválido para {username}.")
    return certificate


def _certificate_public_key_pem(username: str) -> str:
    certificate = _load_verified_certificate(username)
    public_key_pem = certificate.get("public_key_pem")
    if not isinstance(public_key_pem, str):
        raise ValueError(f"Chave pública inválida no certificado de {username}.")
    return public_key_pem


def create_packet(sender: str, recipient: str, message: str) -> dict[str, str]:
    _validate_roles(sender, recipient)
    _certificate_public_key_pem(sender)
    recipient_public_key = _certificate_public_key_pem(recipient)

    key, nonce, ciphertext = encrypt_message(message)
    return {
        "sender": sender,
        "recipient": recipient,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "wrapped_key": base64.b64encode(
            wrap_symmetric_key(key, recipient_public_key)
        ).decode("ascii"),
        "sha256": sha256_message(message),
        "signature": base64.b64encode(
            sign_message(
                _signature_payload(sender, recipient, message),
                str(USERS[sender]["private_key"]),
            )
        ).decode("ascii"),
    }


def process_packet(packet: dict[str, Any], recipient: str) -> tuple[str, str]:
    if recipient not in USERS:
        raise ValueError("Destinatário local inválido.")
    if set(packet) != PACKET_FIELDS:
        raise PacketTamperedError("Estrutura do pacote alterada ou incompleta.")

    sender = packet["sender"]
    packet_recipient = packet["recipient"]
    if not isinstance(sender, str) or not isinstance(packet_recipient, str):
        raise PacketTamperedError("Identificação de remetente/destinatário inválida.")
    if sender not in USERS or packet_recipient not in USERS or sender == packet_recipient:
        raise PacketTamperedError("Remetente ou destinatário foi alterado.")
    if packet_recipient != recipient:
        raise ValueError("O pacote não foi endereçado a este usuário.")

    for field in ("nonce", "ciphertext", "wrapped_key", "sha256", "signature"):
        if not isinstance(packet[field], str):
            raise PacketTamperedError(f"Campo inválido ou alterado no pacote: {field}.")

    sender_certificate = USERS[sender]["certificate"]
    _load_verified_certificate(sender)

    try:
        nonce = base64.b64decode(packet["nonce"], validate=True)
        ciphertext = base64.b64decode(packet["ciphertext"], validate=True)
        wrapped_key = base64.b64decode(packet["wrapped_key"], validate=True)
        signature = base64.b64decode(packet["signature"], validate=True)
    except (ValueError, base64.binascii.Error) as error:
        raise PacketTamperedError("Campo Base64 inválido ou alterado no pacote.") from error

    try:
        key = unwrap_symmetric_key(
            wrapped_key,
            str(USERS[recipient]["private_key"]),
        )
    except ValueError as error:
        raise PacketTamperedError(
            "A chave simétrica protegida está inválida ou foi alterada."
        ) from error

    try:
        plaintext = decrypt_message(key, nonce, ciphertext)
    except (InvalidTag, ValueError) as error:
        raise PacketTamperedError(
            "A autenticação AES-GCM falhou; conteúdo ou nonce adulterado."
        ) from error

    if sha256_message(plaintext) != packet["sha256"]:
        raise PacketTamperedError("O resumo SHA-256 não confere; pacote adulterado.")
    if not verify_message_signature(
        _signature_payload(sender, recipient, plaintext),
        signature,
        str(sender_certificate),
        str(CA_PUBLIC_KEY),
        sender,
    ):
        raise PacketTamperedError("Assinatura digital inválida; pacote adulterado.")

    return sender, plaintext


def save_packet(
    packet: dict[str, str],
    messages_dir: Path = MESSAGES_DIR,
) -> Path:
    messages_dir.mkdir(parents=True, exist_ok=True)
    packet_id = uuid.uuid4().hex
    destination = messages_dir / f"pacote-{packet_id}.json"
    temporary_path: Path | None = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=messages_dir,
            prefix=".pacote-",
            suffix=".tmp",
            delete=False,
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
            json.dump(packet, temporary_file, ensure_ascii=False)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())
        temporary_path.replace(destination)
    except Exception:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        raise

    return destination


def load_pending_packets(
    recipient: str,
    messages_dir: Path = MESSAGES_DIR,
) -> list[tuple[Path, dict[str, Any]]]:
    if recipient not in USERS:
        raise ValueError("Destinatário local inválido.")
    if not messages_dir.exists():
        return []

    pending = []
    for path in sorted(messages_dir.glob("pacote-*.json")):
        try:
            packet_text = path.read_text(encoding="utf-8")
        except OSError as error:
            raise OSError(f"Não foi possível ler o pacote {path}: {error}") from error
        except UnicodeDecodeError as error:
            raise PacketTamperedError(
                f"Pacote {path.name} corrompido (codificação inválida)."
            ) from error
        try:
            packet = json.loads(packet_text)
        except json.JSONDecodeError as error:
            raise PacketTamperedError(
                f"Pacote {path.name} corrompido (JSON inválido)."
            ) from error
        if not isinstance(packet, dict):
            raise PacketTamperedError(
                f"Pacote {path.name} corrompido (JSON não é um objeto)."
            )
        if packet.get("recipient") == recipient:
            pending.append((path, packet))
    return pending


def archive_packet(path: Path, messages_dir: Path = MESSAGES_DIR) -> Path:
    archive_dir = messages_dir / "arquivadas"
    archive_dir.mkdir(parents=True, exist_ok=True)
    destination = archive_dir / path.name
    path.rename(destination)
    return destination


def send_message(sender: str, message: str, messages_dir: Path = MESSAGES_DIR) -> Path:
    recipient = "Bob" if sender == "Alice" else "Alice"
    packet = create_packet(sender, recipient, message)
    return save_packet(packet, messages_dir)


def check_inbox(recipient: str, messages_dir: Path = MESSAGES_DIR) -> None:
    try:
        packets = load_pending_packets(recipient, messages_dir)
    except PacketTamperedError as error:
        print(f"ALERTA: pacote adulterado ou corrompido; rejeitado: {error}")
        return
    except (OSError, ValueError) as error:
        print(f"Não foi possível verificar a caixa de entrada: {error}")
        return
    if not packets:
        print("Caixa de entrada vazia.")
        return

    for path, packet in packets:
        try:
            sender, plaintext = process_packet(packet, recipient)
            archive_packet(path, messages_dir)
        except PacketTamperedError as error:
            print(
                f"\nALERTA: pacote {path.name} adulterado ou corrompido. "
                f"Mensagem rejeitada: {error}"
            )
            continue
        except (InvalidTag, OSError, TypeError, ValueError) as error:
            print(f"\nPacote {path.name} rejeitado: {error}")
            continue
        print(f"\nMensagem de {sender}:\n{plaintext}")


def run_cli(username: str) -> None:
    peer = "Bob" if username == "Alice" else "Alice"
    print(f"Mensagens seguras — usuário: {username}")
    while True:
        print("\n1. Enviar mensagem")
        print("2. Verificar caixa de entrada")
        print("3. Sair")
        try:
            choice = input("Escolha uma opção: ").strip()
        except EOFError:
            print("\nEncerrando.")
            return

        if choice == "1":
            try:
                message = input(f"Mensagem para {peer}: ")
                packet_path = send_message(username, message)
            except (EOFError, OSError, ValueError, TypeError) as error:
                print(f"Não foi possível enviar a mensagem: {error}")
            else:
                print(f"Mensagem enviada para {peer} ({packet_path.name}).")
        elif choice == "2":
            check_inbox(username)
        elif choice == "3":
            print("Até logo.")
            return
        else:
            print("Opção inválida. Escolha 1, 2 ou 3.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Mensagens seguras locais")
    parser.add_argument("usuario", choices=tuple(USERS), help="Alice ou Bob")
    args = parser.parse_args()
    run_cli(args.usuario)


if __name__ == "__main__":
    main()
