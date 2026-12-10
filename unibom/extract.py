"""Evidence extraction from an unpacked device root filesystem (``<bundle>/rootfs``).

Everything here is static: no model is loaded, no pickle is executed, no binary is run.
Firmware unpacking itself is out of scope (see the limitations section of the paper).
"""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from email.parser import Parser
from pathlib import Path

MODEL_EXT = {".gguf", ".safetensors", ".onnx", ".pt", ".pth", ".pkl", ".ckpt", ".enc"}
PICKLE_EXT = {".pt", ".pth", ".pkl", ".ckpt", ".bin"}
# files that sit next to models; in a models/ folder they count only if their content is a model
SUPPORT_EXT = {".json", ".txt", ".md", ".py", ".pyc", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".jinja"}
DANGEROUS_MODULES = {
    "os", "posix", "nt", "subprocess", "builtins", "sys", "socket", "shutil", "pty", "importlib",
    "runpy", "webbrowser", "urllib", "requests", "ctypes", "commands", "pickle", "marshal",
}
SAFE_PICKLE_MODULES = {"collections", "numpy", "torch", "_codecs", "copyreg", "copy_reg"}   # imports seen in plain weight files
BIN_PATTERNS = [
    (re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]?)"), "openssl"),
    (re.compile(rb"BusyBox v(\d+\.\d+\.\d+)"), "busybox"),
]
CFG_SUFFIX = {".conf", ".cfg", ".ini", ".yaml", ".yml", ".toml"}
CRYPTO_KEYS = re.compile(
    r"^(tls_min_version|min_tls_version|ssl_protocols|tls_ciphers|ciphers|cipher_suites|cipher_mode|"
    r"integrity_hash|digest|hash_algorithm|model_digest|signature_algorithm|key_exchange|tls_groups|dh_params)$", re.I)
CFG_LINE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*[=:]\s*(.+?)\s*$")
EMPTY_VALUES = {"", "~", "null", "Null", "none", "None"}   # "no value"; the NULL cipher is written in capitals


@dataclass
class Pkg:
    eco: str
    name: str
    version: str
    license: str | None
    source: str


@dataclass
class BinStr:
    path: str
    name: str
    version: str


@dataclass
class ModelEv:
    path: str
    fmt: str
    size: int
    sha256: str
    meta: dict
    readable: bool
    unsafe: list[str] = field(default_factory=list)
    unknown_imports: list[str] = field(default_factory=list)
    note: str = ""
    shadow: bool = False
    templates: dict = field(default_factory=dict)        # GGUF chat templates, kept as plain text (never rendered)
    opset: int | None = None                             # ONNX default-domain opset
    external: list[str] = field(default_factory=list)    # ONNX external-data locations, as written in the file
    escaping_links: list[str] = field(default_factory=list)  # symlinks that leave the directory of an external-data model
    hardlinks: list[str] = field(default_factory=list)       # external-data files with more than one hard link
    custom_domains: list[str] = field(default_factory=list)  # operator domains outside ai.onnx / ai.onnx.ml
    imports: bool = False                                    # pickle: the stream contains an opcode that imports code


@dataclass
class CertEv:
    path: str
    subject: str
    issuer: str
    is_ca: bool
    self_signed: bool
    not_after: datetime
    key_type: str
    key_bits: int
    sig_hash: str


@dataclass
class CfgEv:
    path: str
    key: str
    value: str


@dataclass
class Evidence:
    packages: list[Pkg] = field(default_factory=list)
    binstrs: list[BinStr] = field(default_factory=list)
    models: list[ModelEv] = field(default_factory=list)
    certs: list[CertEv] = field(default_factory=list)
    cfgs: list[CfgEv] = field(default_factory=list)
    unparsed_certs: list[str] = field(default_factory=list)   # certificate files the library cannot read
    runtime_libs: set[str] = field(default_factory=set)       # runtimes seen only as a shared library
    has_dpkg: bool = False
    has_pip: bool = False
    has_opkg: bool = False


# ------------------------------------------------------------------ software
def _pip_license(msg) -> str | None:
    lic = msg.get("License-Expression") or msg.get("License")
    # some packages put the licence text here; its first line is a copyright notice, not a licence name
    if lic and lic.strip().upper() not in {"UNKNOWN", ""} and not lic.strip().lower().startswith("copyright"):
        return lic.strip().splitlines()[0]
    for c in msg.get_all("Classifier") or []:
        if c.startswith("License :: OSI Approved :: "):
            return c.split("::")[-1].strip()
    return None


def extract_software(root: Path, ev: Evidence) -> None:
    # Debian's python3-* packages often ship the metadata as one file, name.egg-info, instead of a directory
    single = [p for p in root.rglob("*.egg-info") if p.is_file() and not p.is_symlink()]
    for meta in list(root.rglob("*.dist-info/METADATA")) + list(root.rglob("*.egg-info/PKG-INFO")) + single:
        try:
            msg = Parser().parsestr(meta.read_text(errors="replace"), headersonly=True)
        except Exception:
            continue
        if msg["Name"] and msg["Version"]:
            ev.packages.append(Pkg("pypi", msg["Name"], msg["Version"], _pip_license(msg), str(meta.relative_to(root))))
            ev.has_pip = True
    status = root / "var/lib/dpkg/status"
    if status.is_file():
        ev.has_dpkg = True
        for para in status.read_text(errors="replace").split("\n\n"):
            f = {}
            for line in para.splitlines():
                if line and not line[0].isspace() and ":" in line:
                    k, v = line.split(":", 1)
                    f[k.strip()] = v.strip()
            state = f.get("Status", "install ok installed").split()[-1:]     # not "not-installed" or "half-installed"
            if f.get("Package") and f.get("Version") and state == ["installed"]:
                ev.packages.append(Pkg("deb", f["Package"], f["Version"], None, "var/lib/dpkg/status"))
    for rel_status in ("usr/lib/opkg/status", "var/lib/opkg/status"):
        ostat = root / rel_status
        if ostat.is_file() and not ostat.is_symlink():
            ev.has_opkg = True
            for para in ostat.read_text(errors="replace").split("\n\n"):
                f = {}
                for line in para.splitlines():
                    if line and not line[0].isspace() and ":" in line:
                        k, v = line.split(":", 1)
                        f[k.strip()] = v.strip()
                if f.get("Package") and f.get("Version"):
                    ev.packages.append(Pkg("opkg", f["Package"], f["Version"], None, rel_status))
    for p in root.rglob("libonnxruntime.so*"):       # installed without any package metadata
        if p.is_file() and not p.is_symlink():
            with p.open("rb") as fh:
                if fh.read(4) == b"\x7fELF":
                    ev.runtime_libs.add("onnxruntime")
    for p in root.rglob("*"):
        if not p.is_file() or p.is_symlink() or p.stat().st_size > 16_000_000:
            continue
        rel = str(p.relative_to(root))
        if "dist-info" in rel or "egg-info" in rel or p.suffix in {".pem", ".json", ".py"}:
            continue
        try:
            with p.open("rb") as fh:
                head = fh.read(4)
                if head != b"\x7fELF":
                    continue
                data = head + fh.read()
        except OSError:
            continue
        for rx, name in BIN_PATTERNS:
            m = rx.search(data)
            if m:
                ev.binstrs.append(BinStr(rel, name, m.group(1).decode()))


# -------------------------------------------------------------------- models
def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def pickle_globals(data: bytes) -> list[str]:
    """List the callables a pickle stream would import. Uses ``pickletools`` only (never loads)."""
    import pickletools

    strings: list[str] = []
    out: list[str] = []
    try:
        for op, arg, _ in pickletools.genops(data):
            n = op.name
            if n in {"SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8", "STRING", "BINSTRING", "SHORT_BINSTRING"}:
                strings.append(str(arg))
            elif n == "GLOBAL":
                mod, _, name = str(arg).partition(" ")
                out.append(f"{mod}.{name}")
            elif n == "STACK_GLOBAL" and len(strings) >= 2:
                out.append(f"{strings[-2]}.{strings[-1]}")
    except Exception:
        pass
    return out


def pickle_imports_anything(data: bytes) -> bool:
    """True if the stream has any opcode that imports or calls a named object, allowlisted or not."""
    import pickletools

    try:
        for op, _, _ in pickletools.genops(data):
            if op.name in {"GLOBAL", "STACK_GLOBAL", "INST", "OBJ", "EXT1", "EXT2", "EXT4"}:
                return True
    except Exception:
        pass
    return False


def _gguf_field(reader, key: str):
    f = reader.fields.get(key)
    if f is None:
        return None
    try:
        part = f.parts[f.data[0]]
        if f.types and f.types[0].name == "STRING":
            return bytes(part).decode("utf-8")
        return part.tolist()[0] if hasattr(part, "tolist") else part
    except Exception:
        return None


def _onnx_tensors(graph):
    """Every tensor of a graph, including those in attributes and subgraphs."""
    yield from graph.initializer
    for s in graph.sparse_initializer:
        yield s.values
        yield s.indices
    for node in graph.node:
        for a in node.attribute:
            if a.HasField("t"):
                yield a.t
            yield from a.tensors
            if a.HasField("g"):
                yield from _onnx_tensors(a.g)
            for g in a.graphs:
                yield from _onnx_tensors(g)


def _onnx_nodes(graph):
    """Every node of a graph, including those in subgraphs."""
    for node in graph.node:
        yield node
        for a in node.attribute:
            if a.HasField("g"):
                yield from _onnx_nodes(a.g)
            for g in a.graphs:
                yield from _onnx_nodes(g)


def _custom_domains(model) -> list[str]:
    """Operator domains used by nodes that are neither standard ONNX nor functions defined inside the model."""
    nodes = list(_onnx_nodes(model.graph)) + [n for f in model.functions for n in f.node]
    local = {f.domain for f in model.functions}
    return sorted({n.domain for n in nodes} - {"", "ai.onnx", "ai.onnx.ml"} - local)


def _hardlinked(root: Path, model: Path, locations: list[str]) -> list[str]:
    """External-data files inside rootfs that have more than one hard link. Symlinks are not followed."""
    out = []
    for loc in locations:
        norm = posixpath.normpath(loc)
        if norm.startswith(("/", "..")):
            continue                      # outside the model directory: reported as an unsafe location
        cur = model.parent
        for part in norm.split("/"):
            cur = cur / part
            if cur.is_symlink():
                break
        else:
            if cur.is_file() and cur.stat().st_nlink > 1:
                out.append(cur.relative_to(root).as_posix())
    return sorted(out)


def _link_escapes(rel_dir: str, link: Path, link_rel_dir: str) -> bool:
    """True if a symlink points outside ``rel_dir``. Decided from the link text; the target is never opened."""
    target = os.readlink(link)
    if target.startswith("/"):
        return True
    resolved = posixpath.normpath(posixpath.join(link_rel_dir, target))
    return not (resolved == rel_dir or resolved.startswith(rel_dir + "/") or (rel_dir == "." and not resolved.startswith("..")))


def _escaping_links(root: Path, model: Path, locations: list[str]) -> list[str]:
    """Symlinks in the model directory, or on the way to an external-data file, that leave the model directory."""
    base = model.parent
    rel_dir = base.relative_to(root).as_posix()
    candidates = {x for x in base.iterdir() if x.is_symlink()}
    for loc in locations:
        cur = base
        for part in posixpath.normpath(loc).split("/"):
            if part in ("", ".", ".."):
                break
            cur = cur / part
            if cur.is_symlink():
                candidates.add(cur)
                break
    return sorted(x.relative_to(root).as_posix() for x in candidates
                  if _link_escapes(rel_dir, x, x.parent.relative_to(root).as_posix()))


def _read_model(root: Path, p: Path, force: str | None = None) -> ModelEv:
    rel = str(p.relative_to(root))
    size = p.stat().st_size
    sha = _sha256(p)
    with p.open("rb") as fh:
        head = fh.read(16)
    suffix = {"gguf": ".gguf", "safetensors": ".safetensors", "onnx": ".onnx", "pickle": ".pkl"}.get(force or "", p.suffix.lower())
    if suffix == ".gguf" or head[:4] == b"GGUF":
        try:
            from gguf import GGUFReader

            r = GGUFReader(str(p))
            meta = {k: _gguf_field(r, k) for k in ("general.name", "general.architecture", "general.license",
                                                   "general.file_type", "tokenizer.chat_template", "tokenizer.ggml.model")}
            templates = {k: _gguf_field(r, k) for k in r.fields if k.startswith("tokenizer.chat_template")}
            return ModelEv(rel, "gguf", size, sha, {k: v for k, v in meta.items() if v}, True,
                           templates={k: v for k, v in templates.items() if isinstance(v, str)})
        except Exception as e:
            return ModelEv(rel, "gguf", size, sha, {}, False, note=f"gguf parse failed: {e}")
    if suffix == ".safetensors":
        try:
            n = int.from_bytes(head[:8], "little")
            if n <= 0 or n > min(size - 8, 100_000_000):
                raise ValueError("implausible header length")
            with p.open("rb") as fh:
                fh.seek(8)
                header = json.loads(fh.read(n))
            meta = header.get("__metadata__", {}) if isinstance(header, dict) else {}
            return ModelEv(rel, "safetensors", size, sha, dict(meta), True)
        except Exception as e:
            return ModelEv(rel, "safetensors", size, sha, {}, False, note=f"safetensors parse failed: {e}")
    if suffix == ".onnx":
        try:
            import onnx

            m = onnx.load(str(p), load_external_data=False)
            meta = {kv.key: kv.value for kv in m.metadata_props}
            if m.producer_name:
                meta["producer"] = m.producer_name
            opset = next((o.version for o in m.opset_import if o.domain in ("", "ai.onnx")), None)
            external = sorted({kv.value for t in _onnx_tensors(m.graph) if t.data_location == onnx.TensorProto.EXTERNAL
                               for kv in t.external_data if kv.key == "location"})
            return ModelEv(rel, "onnx", size, sha, meta, True, opset=opset, external=external,
                           escaping_links=_escaping_links(root, p, external) if external else [],
                           hardlinks=_hardlinked(root, p, external), custom_domains=_custom_domains(m))
        except Exception as e:
            return ModelEv(rel, "onnx", size, sha, {}, False, note=f"onnx parse failed: {e}")
    if suffix in PICKLE_EXT:
        try:
            data = p.read_bytes()
            if zipfile.is_zipfile(p):
                with zipfile.ZipFile(p) as z:
                    names = [n for n in z.namelist() if n.endswith("data.pkl")]
                    data = z.read(names[0]) if names else b""
            globs = pickle_globals(data)
            bad = sorted({g for g in globs if g.split(".")[0] in DANGEROUS_MODULES})
            unknown = sorted({g for g in globs if g.split(".")[0] not in DANGEROUS_MODULES
                              and g.split(".")[0] not in SAFE_PICKLE_MODULES})
            return ModelEv(rel, "pickle", size, sha, {}, True, unsafe=bad, unknown_imports=unknown,
                           imports=pickle_imports_anything(data))
        except Exception as e:
            return ModelEv(rel, "pickle", size, sha, {}, False, note=f"pickle scan failed: {e}")
    return ModelEv(rel, "unknown", size, sha, {}, False, note="unrecognised or encrypted content")


def _shadow_kind(p: Path) -> str | None:
    """Recognise model content by magic bytes in a file whose name gives no hint (header read only)."""
    try:
        size = p.stat().st_size
        if size < 8:
            return None
        with p.open("rb") as fh:
            head = fh.read(16)
    except OSError:
        return None
    if head[:4] == b"GGUF" and size >= 32:
        return "gguf"
    n = int.from_bytes(head[:8], "little")
    if size >= 32 and 0 < n < min(size - 8, 100_000_000) and head[8:9] == b"{":
        return "safetensors"
    if head[:1] == b"\x80" and 2 <= head[1] <= 5 and size <= 64_000_000:      # pickle protocol 2-5: must parse to STOP
        import pickletools
        try:
            ops = [op.name for op, _, _ in pickletools.genops(p.read_bytes())]
            if ops and ops[-1] == "STOP":
                return "pickle"
        except Exception:
            return None
    if head[:1] == b"\x08" and 1 <= head[1] <= 30 and head[2:3] in (b"\x12", b"\x1a", b"\x22", b"\x2a", b"\x32", b"\x3a", b"\x42") and size <= 200_000_000:   # ONNX ModelProto
        try:
            import onnx
            m = onnx.load(str(p), load_external_data=False)
            if len(m.graph.node) > 0:
                return "onnx"
        except Exception:
            return None
    return None


def _is_text(p: Path) -> bool:
    """True for a small file that is entirely UTF-8 text without control characters."""
    if p.stat().st_size > 1_000_000:
        return False
    try:
        text = p.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return False
    return bool(text) and not any(c < " " and c not in "\t\n\r\f" for c in text)


def extract_models(root: Path, ev: Evidence) -> None:
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        parts = p.relative_to(root).parts
        if any(x in {"site-packages", "dist-packages"} for x in parts):
            continue
        if p.suffix.lower() in MODEL_EXT or ("models" in parts[:-1] and p.suffix.lower() not in SUPPORT_EXT):
            m = _read_model(root, p)
            if not (m.fmt == "unknown" and _is_text(p)):    # encoding tables, settings and licence texts are not models
                ev.models.append(m)
        else:
            kind = _shadow_kind(p)
            if kind:
                m = _read_model(root, p, force=kind)
                if kind == "pickle" and not m.imports:      # plain data such as a parser's grammar cache
                    continue
                m.shadow = True
                ev.models.append(m)
    # a weights file referenced by an ONNX model is part of that model, not a model of its own
    sidecars = {posixpath.normpath(posixpath.join(posixpath.dirname(m.path), loc))
                for m in ev.models for loc in m.external if not loc.startswith("/")}
    # ".bin" is also a pickle extension, so raw weights in such a file parse as an empty "pickle"; a referenced .bin
    # that imports anything stays a model of its own and is reported
    ev.models = [m for m in ev.models if not (m.path in sidecars and (
        m.fmt == "unknown" or (m.fmt == "pickle" and m.path.lower().endswith(".bin") and not m.imports)))]


# -------------------------------------------------------------------- crypto
def extract_crypto(root: Path, ev: Evidence) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = str(p.relative_to(root))
        sniff = False
        if p.suffix.lower() not in {".pem", ".crt", ".cer"} and 0 < p.stat().st_size < 1_000_000:
            with p.open("rb") as fh:
                sniff = fh.read(27) == b"-----BEGIN CERTIFICATE-----"
        if p.suffix.lower() in {".pem", ".crt", ".cer"} or sniff:
            data = p.read_bytes()
            # a .pem file may hold only a key; .crt / .cer are certificates by name, so a DER one is reported too
            looks_like_cert = b"BEGIN CERTIFICATE" in data or (p.suffix.lower() != ".pem" and bool(data))
            try:
                certs = x509.load_pem_x509_certificates(data)
            except Exception:
                if looks_like_cert:
                    ev.unparsed_certs.append(rel)
                continue
            for c in certs:
                try:      # unsupported algorithms (for example SLH-DSA) raise here
                    pub = c.public_key()
                    sig_hash = c.signature_hash_algorithm
                    subject, issuer = c.subject.rfc4514_string(), c.issuer.rfc4514_string()
                    self_signed, not_after = c.subject == c.issuer, c.not_valid_after_utc
                except Exception:
                    if rel not in ev.unparsed_certs:
                        ev.unparsed_certs.append(rel)
                    continue
                if isinstance(pub, rsa.RSAPublicKey):
                    kt, kb = "RSA", pub.key_size
                elif isinstance(pub, ec.EllipticCurvePublicKey):
                    kt, kb = "EC", pub.curve.key_size
                elif isinstance(pub, ed25519.Ed25519PublicKey):
                    kt, kb = "Ed25519", 256
                else:
                    kt, kb = "other", 0
                try:
                    is_ca = c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                except Exception:
                    is_ca = False
                sig = sig_hash.name if sig_hash else "none"
                ev.certs.append(CertEv(rel, subject, issuer, is_ca, self_signed, not_after, kt, kb, sig))
        elif p.suffix.lower() == ".json" and rel.startswith("etc"):
            try:
                doc = json.loads(p.read_text(errors="replace"))
            except Exception:
                continue
            if isinstance(doc, dict):
                for k, v in doc.items():
                    if CRYPTO_KEYS.match(str(k)) and isinstance(v, (str, int, float)):
                        ev.cfgs.append(CfgEv(rel, str(k).lower(), str(v)))
        elif p.suffix.lower() in CFG_SUFFIX and rel.startswith("etc"):
            for line in p.read_text(errors="replace").splitlines():
                if line.lstrip().startswith("#"):
                    continue
                m = CFG_LINE.match(line)
                if m and CRYPTO_KEYS.match(m.group(1)):
                    value = m.group(2).strip().strip("'\"")
                    if value not in EMPTY_VALUES:
                        ev.cfgs.append(CfgEv(rel, m.group(1).lower(), value))


def scan(root: Path) -> Evidence:
    ev = Evidence()
    extract_software(root, ev)
    extract_models(root, ev)
    extract_crypto(root, ev)
    return ev
