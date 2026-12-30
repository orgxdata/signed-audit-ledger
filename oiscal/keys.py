"""Local Ed25519 key provisioner; use separate OS identities in real deployments."""
import os
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .core import new_key, public_key, canonical, require


def save_new(path, raw, mode=0o600):
    path=Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags=os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,'O_NOFOLLOW',0)
    fd=os.open(path,flags,mode)
    with os.fdopen(fd,'wb') as out:
        out.write(raw);out.flush();os.fsync(out.fileno())


def generate(private, public):
    require(not Path(private).exists() and not Path(public).exists(),'Refusing to overwrite key files')
    key=new_key()
    save_new(private,key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    save_new(public,canonical({'algorithm':'Ed25519','public':public_key(key)})+b'\n',0o644)
    return public_key(key)


def load_private(path):
    p=Path(path)
    require(not p.is_symlink(),'Symlink signing keys forbidden')
    if os.name=='posix': require(p.stat().st_mode & 0o077 == 0,'Private key permissions must be 0600 or stricter')
    key=serialization.load_pem_private_key(p.read_bytes(),password=None)
    require(isinstance(key,Ed25519PrivateKey),'Expected Ed25519 private key')
    return key
