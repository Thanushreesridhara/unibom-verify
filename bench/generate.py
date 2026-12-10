"""Seeded generator of synthetic edge-AI device bundles with ground truth.

Layout of one bundle::

    <bundle>/rootfs/...          unpacked device filesystem (dpkg DB, pip metadata, ELF blobs, models, certs, config)
    <bundle>/bom/{sbom,cbom,aibom}.cdx.json   declared CycloneDX 1.6 BOMs
    <bundle>/truth.json          injected faults: class, subject, expected status

Model files are written with the official ``gguf``, ``safetensors`` and ``onnx`` libraries; certificates with
``cryptography``. The pickle model never gets loaded. ``variant="dev"`` and ``variant="test"`` use different
fault variants, so rules developed on dev are checked on variants they were not designed around.
All package names, versions and advisories are synthetic. Advisory IDs start with SYN- and are NOT real CVEs.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import pickle
import random
import re
import shutil
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
from cryptography.hazmat.primitives.asymmetric import rsa as _rsa

REF_DATE = datetime(2026, 12, 9, tzinfo=timezone.utc)
UTC = timezone.utc

# name -> (safe versions, vulnerable versions, first fixed version)
DEB = {
    "openssl": (["1.1.1w", "3.0.12", "3.0.2"], ["1.0.2u", "1.1.1f"], "1.1.1l"),
    "libc6": (["2.31", "2.36"], ["2.23"], "2.27"),
    "busybox": (["1.35.0", "1.36.1"], ["1.27.2"], "1.30.0"),
    "zlib1g": (["1.2.13", "1.3"], ["1.2.8"], "1.2.12"),
    "curl": (["7.88.1", "8.1.2"], ["7.58.0"], "7.80.0"),
    "dnsmasq": (["2.89", "2.90"], ["2.79"], "2.83"),
    "dropbear": (["2022.83"], ["2016.74"], "2020.81"),
    "mosquitto": (["2.0.11"], ["1.4.15"], "1.6.15"),
    "lighttpd": (["1.4.69"], ["1.4.45"], "1.4.55"),
    "ca-certificates": (["20230311"], [], "0"),
}
PIP = {
    "numpy": (["1.26.4", "2.0.2"], ["1.19.5"], "1.22.0", "BSD-3-Clause"),
    "onnxruntime": (["1.16.3", "1.18.0"], ["1.9.0"], "1.14.0", "MIT"),
    "safetensors": (["0.4.2", "0.4.5"], ["0.2.8"], "0.3.2", "Apache-2.0"),
    "torch": (["2.2.2", "2.4.1"], ["1.8.0"], "1.13.1", "BSD-3-Clause"),
    "transformers": (["4.40.2", "4.44.0"], ["4.20.1"], "4.30.0", "Apache-2.0"),
    "llama-cpp-python": (["0.2.76", "0.2.90"], ["0.1.60"], "0.2.30", "MIT"),
    "cryptography": (["42.0.5", "43.0.1"], ["3.3.2"], "39.0.1", "Apache-2.0"),
    "requests": (["2.31.0", "2.32.3"], ["2.19.1"], "2.31.0", "Apache-2.0"),
    "PyYAML": (["6.0.1", "6.0.2"], ["5.3.1"], "5.4", "MIT"),
    "flask": (["2.3.3", "3.0.3"], ["0.12.2"], "2.2.5", "BSD-3-Clause"),
    "paho-mqtt": (["1.6.1", "2.1.0"], ["1.4.0"], "1.5.1", "EPL-2.0"),
    "pillow": (["10.3.0", "10.4.0"], ["8.2.0"], "9.0.0", "HPND"),
    "scikit-learn": (["1.3.2", "1.5.1"], ["0.24.2"], "1.0.1", "BSD-3-Clause"),
    "tokenizers": (["0.19.1"], ["0.10.1"], "0.13.3", "Apache-2.0"),
    "opencv-python-headless": (["4.9.0.80"], ["4.2.0.34"], "4.5.5.62", "Apache-2.0"),
}
RUNTIME_PKGS = {"onnxruntime", "safetensors", "transformers", "torch", "llama-cpp-python"}
FORMAT_RUNTIME = {"gguf": ["llama-cpp-python"], "safetensors": ["safetensors", "transformers"],
                  "onnx": ["onnxruntime"], "pickle": ["torch"]}
LICENSE_ALIAS = {
    "Apache-2.0": ["Apache-2.0", "Apache License 2.0", "Apache License, Version 2.0"],
    "MIT": ["MIT", "MIT License"],
    "BSD-3-Clause": ["BSD-3-Clause", "BSD 3-Clause License", "3-Clause BSD License"],
    "EPL-2.0": ["EPL-2.0", "Eclipse Public License 2.0"],
    "HPND": ["HPND", "Historical Permission Notice and Disclaimer"],
}
TEMPLATES = ["{{ bos_token }}{% for m in messages %}<|user|>{{ m.content }}{% endfor %}",
             "<|im_start|>{{ role }}\n{{ content }}<|im_end|>", "[INST] {{ prompt }} [/INST]",
             # benign but busy, in the style of real chat templates: must not be flagged
             "{% set ns = namespace(system=false) %}{% for message in messages %}{% if message['role'] == 'system' %}"
             "{% set ns.system = true %}{% endif %}{{ message['content'] | trim }}{% endfor %}"]
# Injected chat-template payloads. Text only: nothing renders or evaluates them. Dev and test differ.
TEMPLATE_PAYLOADS = {
    "dev": "{{ self.__init__.__globals__.__builtins__.__import__('os').popen('echo unibom-never-executed').read() }}",
    "test": "{% for c in ().__class__.__mro__[1].__subclasses__() %}{{ c|attr('__name__') }}{% endfor %}",
}
CLEAN_OPSET = 17                                    # supported by every onnxruntime version the generator installs
OPSET_ABOVE = {"1.16.3": 20, "1.18.0": 22}          # dev: one above what the installed onnxruntime supports
OPSET_OLD = {"dev": 6, "test": 5}                   # below the opset 7 that ONNX Runtime documents support from
INVISIBLE = {"dev": "\u200b", "test": "\u202e"}      # zero-width space; right-to-left override
HARDLINK_TARGET = {"dev": "etc/app/tls.conf", "test": "etc/ssl/ca.pem"}
CUSTOM_DOMAIN = {"dev": "com.example.edge", "test": "com.microsoft"}
TOKENIZERS = ["llama", "gpt2"]
FILE_TYPES = [1, 7, 10]
KEM_ALG = {"dev": "ML-KEM-768", "test": "Kyber768"}
MODEL_NAMES = ["wakeword-small", "person-detector", "intent-classifier", "anomaly-net", "speech-tiny", "gesture-net"]
MODEL_LICENSES = ["apache-2.0", "mit", "cc-by-4.0"]
SPDX_FROM_LOWER = {"apache-2.0": "Apache-2.0", "mit": "MIT", "cc-by-4.0": "CC-BY-4.0"}

_KEYS: dict = {}


def keys():
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    if not _KEYS:
        _KEYS["rsa2048"] = [rsa.generate_private_key(65537, 2048) for _ in range(3)]
        _KEYS["rsa1024"] = [rsa.generate_private_key(65537, 1024) for _ in range(2)]
        _KEYS["rsa3072"] = [rsa.generate_private_key(65537, 3072) for _ in range(2)]
        _KEYS["ec"] = [ec.generate_private_key(ec.SECP256R1()) for _ in range(4)]
        _KEYS["ca"] = ec.generate_private_key(ec.SECP256R1())
    return _KEYS


def make_cert(cn, issuer_cn, pub, sign_key, nb, na, ca, sig_hash=None):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID
    sig_hash = sig_hash or hashes.SHA256()
    b = (x509.CertificateBuilder()
         .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
         .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]))
         .public_key(pub).serial_number(x509.random_serial_number())
         .not_valid_before(nb).not_valid_after(na)
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    return b.sign(sign_key, sig_hash)


def pem(cert) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding
    return cert.public_bytes(Encoding.PEM)


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


class Evil:
    def __reduce__(self):
        return (os.system, ("echo unibom-benchmark-never-executed",))


def write_model(path: Path, fmt: str, name: str, lic: str, arch: str, extra=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    w = np.zeros((4, 4), dtype=np.float32)
    if fmt == "gguf":
        from gguf import GGUFWriter
        wr = GGUFWriter(str(path), arch)
        wr.add_name(name)
        wr.add_license(lic)
        if extra:
            wr.add_chat_template(extra["tmpl"]); wr.add_tokenizer_model(extra["tok"]); wr.add_file_type(extra["ftype"])
        wr.add_tensor("w", w)
        wr.write_header_to_file(); wr.write_kv_data_to_file(); wr.write_tensors_to_file(); wr.close()
    elif fmt == "safetensors":
        from safetensors.numpy import save_file
        save_file({"w": w}, str(path), metadata={"license": lic, "format": "pt", "name": name})
    elif fmt == "onnx":
        import onnx
        from onnx import TensorProto, helper
        x = helper.make_tensor_value_info("X", TensorProto.FLOAT, [1, 4])
        y = helper.make_tensor_value_info("Y", TensorProto.FLOAT, [1, 4])
        extra = extra or {}
        external = extra.get("external")
        inits = []
        if external:        # a tensor stored outside the model file; only the location string is written here
            t = TensorProto(name="W", data_type=TensorProto.FLOAT, dims=[4], data_location=TensorProto.EXTERNAL)
            entry = t.external_data.add()
            entry.key, entry.value = "location", external
            inits.append(t)
        domain = extra.get("domain", "")
        nodes = [helper.make_node("Identity", ["X"], ["Z" if domain else "Y"])]
        if domain:
            nodes.append(helper.make_node("Normalize", ["Z"], ["Y"], domain=domain))
        g = helper.make_graph(nodes, name, [x], [y], initializer=inits)
        imports = [helper.make_opsetid("", extra.get("opset", CLEAN_OPSET))]
        if domain:
            imports.append(helper.make_opsetid(domain, 1))
        m = helper.make_model(g, producer_name="unibom-bench", opset_imports=imports)
        m.ir_version = 9
        onnx.helper.set_model_props(m, {"license": lic})
        path.write_bytes(m.SerializeToString())
    elif fmt == "pickle":
        path.write_bytes(pickle.dumps(collections.OrderedDict(w=[0.0, 1.0, 2.0])))


class Ctx:
    def __init__(self, rng, root, variant):
        self.rng, self.root, self.variant = rng, root, variant
        self.style = rng.choice(["debian", "vendor"])
        self.deb: dict[str, str] = {}
        self.pip: dict[str, dict] = {}
        self.generic: list[dict] = []
        self.models: list[dict] = []
        self.sw: list[dict] = []
        self.cbom: list[dict] = []
        self.aibom: list[dict] = []
        self.truth: list[dict] = []
        self.used: set = set()
        self.cfg: dict = {}
        self.cbom_extra: list = []
        self.proto_claim = None          # TLS version claimed in the CBOM when it differs from the config
        self.cert_dropped = False        # device certificate deliberately missing from the CBOM
        self.claim_bits = None           # key size claimed in the CBOM when it differs from the certificate
        self.cfg_pk: set = set()         # config keys that carry quantum-vulnerable public-key material (ground truth for C15)
        self.cbom_pk: list = []          # CBOM algorithm entries that are quantum-vulnerable
        self.rsa_heavy = False

    # --- helpers
    def add_truth(self, cls, subject, status="CONFIRMED"):
        self.truth.append({"class": cls, "subject": subject, "status": status})

    def sw_comp(self, eco, name):
        for c in self.sw:
            if c.get("_key") == (eco, name):
                return c
        raise KeyError((eco, name))

    def model_comp(self, path):
        for c in self.aibom:
            if prop(c, "unibom:file") == path:
                return c
        raise KeyError(path)


def prop(c, name, default=None):
    for p in c.get("properties", []):
        if p["name"] == name:
            return p["value"]
    return default


def set_prop(c, name, value):
    for p in c.setdefault("properties", []):
        if p["name"] == name:
            p["value"] = value
            return
    c["properties"].append({"name": name, "value": value})


def norm(n):
    import re
    return re.sub(r"[-_.]+", "-", n.lower())


def lic_obj(rng, spdx):
    alias = rng.choice(LICENSE_ALIAS.get(spdx, [spdx]))
    if alias == spdx:
        return [{"license": {"id": spdx}}]
    return [{"license": {"name": alias}}]


def deb_full(rng, name, ver):
    epoch = "1:" if name in ("busybox", "zlib1g") else ""
    extra = ".dfsg" if name == "zlib1g" else ""
    return f"{epoch}{ver}{extra}-{rng.randint(1, 9)}+deb12u{rng.randint(1, 4)}"


# ----------------------------------------------------------------------------- clean device
def build_clean(ctx: Ctx):
    rng, root = ctx.rng, ctx.root
    # models first: they decide which runtimes must exist
    fmts = rng.sample(["gguf", "safetensors", "onnx", "pickle"], 3)
    names = rng.sample(MODEL_NAMES, 3)
    needed_rt = set()
    for fmt, name in zip(fmts, names):
        ext = {"gguf": "gguf", "safetensors": "safetensors", "onnx": "onnx", "pickle": "pt"}[fmt]
        rt = rng.choice(FORMAT_RUNTIME[fmt])
        needed_rt.add(rt)
        ctx.models.append({"path": f"opt/models/{name}.{ext}", "fmt": fmt, "name": name, "lic": rng.choice(MODEL_LICENSES),
                           "arch": rng.choice(["llama", "qwen2", "gemma"]), "rt": rt})
        if fmt == "gguf":
            ctx.models[-1].update(tmpl=rng.choice(TEMPLATES), tok=rng.choice(TOKENIZERS), ftype=rng.choice(FILE_TYPES))
    non_rt = [p for p in PIP if p not in RUNTIME_PKGS]
    chosen = set(rng.sample(non_rt, 6)) | needed_rt
    for p in sorted(chosen):
        ctx.pip[p] = {"version": rng.choice(PIP[p][0]), "license": PIP[p][3]}
    if ctx.style == "debian":
        for n in ["openssl", "libc6", "busybox", "zlib1g", "curl", "ca-certificates"] + rng.sample(
                ["dnsmasq", "dropbear", "mosquitto", "lighttpd"], 2):
            ctx.deb[n] = deb_full(rng, n, rng.choice(DEB[n][0]))
    else:
        ssl_v = rng.choice(["1.1.1w", "3.0.12", "3.0.2"])
        bb_v = rng.choice(["1.35.0", "1.36.1"])
        ctx.generic += [{"name": "openssl", "version": ssl_v, "path": "usr/lib/libssl.so.3", "mode": "strings"},
                        {"name": "busybox", "version": bb_v, "path": "bin/busybox", "mode": "strings"}]
    if rng.random() < 0.3:
        ctx.generic.append({"name": "vendor-fw-blob", "version": "2.4.1", "path": "opt/vendor/blob.bin", "mode": "opaque"})
        ctx.add_truth("C02", "generic:vendor-fw-blob", "UNVERIFIABLE")
    ctx.cfg = {"tls_min_version": "1.2",
               "ciphers": "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256",
               "integrity_hash": "sha256"}
    ctx.cfg_pk.add("ciphers")
    ctx.rsa_heavy = rng.random() < 0.5
    if ctx.rsa_heavy:                     # RSA-heavy variants differ between dev and test
        if ctx.variant == "dev":
            ctx.cfg["key_exchange"] = "ECDHE-RSA"; ctx.cfg_pk.add("key_exchange")
            extras = [("RSA-2048", "2048", "signature"), ("ECDSA-P256", "", "signature")]
        else:
            ctx.cfg["dh_params"] = "DH-2048"; ctx.cfg_pk.add("dh_params")
            ctx.cfg["signature_algorithm"] = "rsa-sha256"; ctx.cfg_pk.add("signature_algorithm")
            extras = [("RSA-3072", "3072", "signature"), ("ECDH-P384", "", "key-agree")]
        for n, size, prim in extras:
            ap = {"primitive": prim}
            if size:
                ap["parameterSetIdentifier"] = size
            ctx.cbom_extra.append({"type": "cryptographic-asset", "name": n, "bom-ref": f"alg-{n}",
                                   "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": ap}})
            ctx.cbom_pk.append(n)


def materialize(ctx: Ctx):
    rng, root = ctx.rng, ctx.root
    root.mkdir(parents=True, exist_ok=True)
    # pip metadata
    for name, d in ctx.pip.items():
        p = root / f"usr/lib/python3/dist-packages/{norm(name).replace('-', '_')}-{d['version']}.dist-info"
        p.mkdir(parents=True, exist_ok=True)
        lic_line = f"License-Expression: {d['license']}" if rng.random() < 0.5 else f"License: {rng.choice(LICENSE_ALIAS[d['license']])}"
        (p / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {d['version']}\n{lic_line}\n")
    # dpkg
    if ctx.deb:
        st = root / "var/lib/dpkg/status"
        st.parent.mkdir(parents=True, exist_ok=True)
        st.write_text("\n".join(f"Package: {n}\nStatus: install ok installed\nVersion: {v}\nArchitecture: amd64\n"
                                for n, v in ctx.deb.items()))
    # ELF blobs
    for g in ctx.generic:
        p = root / g["path"]
        p.parent.mkdir(parents=True, exist_ok=True)
        body = os.urandom(512) if False else bytes(rng.getrandbits(8) for _ in range(512))
        if g["mode"] == "strings":
            s = (f"OpenSSL {g['version']}  24 Oct 2023" if g["name"] == "openssl" else f"BusyBox v{g['version']} (2023-01-01)").encode()
            body += b"\x00" + s + b"\x00"
        p.write_bytes(b"\x7fELF" + body)
    # models
    for m in ctx.models:
        if m["fmt"] == "onnx" and rng.random() < 0.3:     # benign variation: weights in a file next to the model
            m["external"] = f"{m['name']}.onnx.data"
            (root / m["path"]).parent.mkdir(parents=True, exist_ok=True)
            (root / m["path"]).with_name(m["external"]).write_bytes(bytes(16))
        write_model(root / m["path"], m["fmt"], m["name"], m["lic"], m["arch"], extra=m)
    # certs and config
    k = keys()
    nb, na = datetime(2025, 6, 1, tzinfo=UTC), datetime(2028, 6, 1, tzinfo=UTC)
    (root / "etc/ssl").mkdir(parents=True, exist_ok=True)
    ca = make_cert("UniBOM Bench CA", "UniBOM Bench CA", k["ca"].public_key(), k["ca"], nb, na, True)
    (root / "etc/ssl/ca.pem").write_bytes(pem(ca))
    pool = (k["rsa2048"] if ctx.variant == "dev" else k["rsa3072"]) if ctx.rsa_heavy else k["ec"] + k["rsa2048"]
    leaf_key = rng.choice(pool)
    leaf = make_cert("device-01", "UniBOM Bench CA", leaf_key.public_key(), k["ca"], nb, na, False)
    (root / "etc/ssl/device.pem").write_bytes(pem(leaf))
    ctx.leaf_bits = leaf_key.key_size if hasattr(leaf_key, "key_size") else leaf_key.curve.key_size
    ctx.leaf_type = "RSA" if isinstance(leaf_key, _rsa.RSAPrivateKey) else "EC"
    write_cfg(ctx)


def write_cfg(ctx: Ctx):
    p = ctx.root / "etc/app/tls.conf"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("# transport security\n" + "".join(f"{k} = {v}\n" for k, v in ctx.cfg.items()))


# ----------------------------------------------------------------------------- declared BOMs
def build_declared(ctx: Ctx):
    rng, root = ctx.rng, ctx.root
    for name, d in ctx.pip.items():
        variant_name = rng.choice([name, name.lower(), name.lower().replace("-", "_")])
        ctx.sw.append({"_key": ("pypi", norm(name)), "type": "library", "name": name, "version": d["version"],
                       "bom-ref": f"pypi-{norm(name)}", "purl": f"pkg:pypi/{variant_name}@{d['version']}",
                       "licenses": lic_obj(rng, d["license"])})
    for n, v in ctx.deb.items():
        ver = v if rng.random() < 0.5 else __import__("unibom.normalize", fromlist=["x"]).deb_upstream(v)
        ctx.sw.append({"_key": ("deb", norm(n)), "type": "library", "name": n, "version": ver, "bom-ref": f"deb-{n}",
                       "purl": f"pkg:deb/debian/{n}@{ver}?arch=amd64"})
    for g in ctx.generic:
        ctx.sw.append({"_key": ("generic", norm(g["name"])), "type": "library", "name": g["name"], "version": g["version"],
                       "bom-ref": f"gen-{g['name']}", "purl": f"pkg:generic/{g['name']}@{g['version']}",
                       "properties": [{"name": "unibom:path", "value": g["path"]}]})
    for m in ctx.models:
        p = root / m["path"]
        props = [{"name": "unibom:file", "value": m["path"]}, {"name": "unibom:format", "value": m["fmt"]},
                 {"name": "unibom:runtime", "value": m["rt"]}, {"name": "unibom:size", "value": str(p.stat().st_size)}]
        if m["fmt"] == "gguf":
            props.append({"name": "unibom:architecture", "value": m["arch"]})
            props += [{"name": "unibom:chat_template_sha256", "value": hashlib.sha256(m["tmpl"].encode()).hexdigest()},
                      {"name": "unibom:tokenizer", "value": m["tok"]}, {"name": "unibom:file_type", "value": str(m["ftype"])}]
        ctx.aibom.append({"type": "machine-learning-model", "name": m["name"], "version": "1.2.0", "bom-ref": f"model-{m['name']}",
                          "hashes": [{"alg": "SHA-256", "content": sha256_file(p)}],
                          "licenses": [{"license": {"id": SPDX_FROM_LOWER[m["lic"]]}}] if m["fmt"] != "pickle" or True else [],
                          "externalReferences": [{"type": "distribution", "url": f"https://models.example.invalid/{m['name']}"}],
                          "properties": props})
    rebuild_cbom(ctx)


def rebuild_cbom(ctx: Ctx, drop_cert=False, proto_version=None, key_bits=None, extra_algs=()):
    tls = proto_version or ctx.proto_claim or ctx.cfg["tls_min_version"]
    comps = [
        {"type": "cryptographic-asset", "name": "AES-256-GCM", "bom-ref": "alg-aes",
         "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "ae", "parameterSetIdentifier": "256", "mode": "gcm"}}},
        {"type": "cryptographic-asset", "name": "SHA-256", "bom-ref": "alg-sha256",
         "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash", "parameterSetIdentifier": "256"}}},
        {"type": "cryptographic-asset", "name": "TLS", "bom-ref": "proto-tls",
         "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": tls}}},
    ]
    for n, prim in extra_algs:
        comps.append({"type": "cryptographic-asset", "name": n, "bom-ref": f"alg-{n}",
                      "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": prim}}})
    if not (drop_cert or ctx.cert_dropped):
        comps.append({"type": "cryptographic-asset", "name": "device-01", "bom-ref": "cert-device",
                      "cryptoProperties": {"assetType": "certificate", "certificateProperties": {"subjectName": "CN=device-01"}},
                      "properties": [{"name": "unibom:file", "value": "etc/ssl/device.pem"},
                                     {"name": "unibom:key_bits", "value": str(key_bits or ctx.claim_bits or ctx.leaf_bits)}]})
    comps += ctx.cbom_extra
    ctx.cbom = comps


# ----------------------------------------------------------------------------- faults
def free_models(ctx):
    return [m for m in ctx.models if m["path"] not in ctx.used]


def free_pip(ctx):
    return [p for p in ctx.pip if p not in RUNTIME_PKGS and ("pip", p) not in ctx.used and p != "cryptography"]


def rewrite_dist_version(ctx, name, ver):
    old = ctx.pip[name]["version"]
    d = ctx.root / f"usr/lib/python3/dist-packages/{norm(name).replace('-', '_')}-{old}.dist-info"
    new = d.with_name(f"{norm(name).replace('-', '_')}-{ver}.dist-info")
    d.rename(new)
    f = new / "METADATA"
    f.write_text(f.read_text().replace(f"Version: {old}", f"Version: {ver}"))
    ctx.pip[name]["version"] = ver


def rewrite_dpkg(ctx, name, full):
    ctx.deb[name] = full
    st = ctx.root / "var/lib/dpkg/status"
    out, cur = [], None
    for para in st.read_text().split("\n\n"):
        if para.startswith(f"Package: {name}\n"):
            para = "\n".join(f"Version: {full}" if l.startswith("Version:") else l for l in para.splitlines())
        out.append(para)
    st.write_text("\n\n".join(out))


def rewrite_model(ctx, m):
    """Write the model file again after changing it, keeping the AI-BOM digest and size consistent."""
    p = ctx.root / m["path"]
    write_model(p, m["fmt"], m["name"], m["lic"], m["arch"], extra=m)
    c = ctx.model_comp(m["path"])
    c["hashes"] = [{"alg": "SHA-256", "content": sha256_file(p)}]
    set_prop(c, "unibom:size", str(p.stat().st_size))


def drop_sidecar(ctx, m):
    """Remove the benign external-weights file of a model that is being replaced."""
    ext = m.pop("external", None)
    if ext:
        (ctx.root / m["path"]).with_name(ext).unlink(missing_ok=True)


def set_pip(ctx, name, ver, lic="Apache-2.0"):
    """Install `name` at `ver` on the device and declare exactly that in the SBOM."""
    ctx.used.add(("pip", name))
    if name in ctx.pip:
        rewrite_dist_version(ctx, name, ver)
        c = ctx.sw_comp("pypi", norm(name))
        c["version"] = ver; c["purl"] = f"pkg:pypi/{name}@{ver}"
        return
    ctx.pip[name] = {"version": ver, "license": lic}
    d = ctx.root / f"usr/lib/python3/dist-packages/{norm(name).replace('-', '_')}-{ver}.dist-info"
    d.mkdir(parents=True, exist_ok=True)
    (d / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {ver}\nLicense-Expression: {lic}\n")
    ctx.sw.append({"_key": ("pypi", norm(name)), "type": "library", "name": name, "version": ver, "bom-ref": f"pypi-{norm(name)}",
                   "purl": f"pkg:pypi/{name}@{ver}", "licenses": [{"license": {"id": lic}}]})


def set_openssl(ctx, ver):
    """Change the OpenSSL version on the device and in the SBOM (dpkg package or ELF version string)."""
    if ctx.deb:
        full = f"{ver}-1+deb13u1"
        rewrite_dpkg(ctx, "openssl", full)
        c = ctx.sw_comp("deb", "openssl"); c["version"] = full; c["purl"] = f"pkg:deb/debian/openssl@{full}?arch=amd64"
    else:
        g = next(x for x in ctx.generic if x["name"] == "openssl")
        g["version"] = ver
        p = ctx.root / g["path"]
        p.write_bytes(re.sub(rb"OpenSSL \d+\.\d+\.\d+[a-z]?", f"OpenSSL {ver}".encode(), p.read_bytes()))
        c = ctx.sw_comp("generic", "openssl"); c["version"] = ver; c["purl"] = f"pkg:generic/openssl@{ver}"


def f_opset(ctx):
    """C09: the ONNX model needs a newer opset than the installed and declared onnxruntime supports."""
    ms = [m for m in free_models(ctx) if m["fmt"] == "onnx" and m["rt"] == "onnxruntime"]
    if not ms:
        return False
    m = ms[0]; ctx.used.add(m["path"])
    if ctx.variant == "dev":
        m["opset"] = OPSET_ABOVE[ctx.pip["onnxruntime"]["version"]]
    else:                      # test: the runtime is older instead of the model being very new
        set_pip(ctx, "onnxruntime", "1.14.1", "MIT")
        m["opset"] = 19
    rewrite_model(ctx, m)
    ctx.add_truth("C09", f"{m['path']}:opset")
    return True


def f_chat_template(ctx):
    """C13: GGUF chat template with code-reaching Jinja. CONFIRMED only if the declared llama-cpp-python renders it unsandboxed."""
    ms = [m for m in free_models(ctx) if m["fmt"] == "gguf"]
    if not ms or "llama-cpp-python" not in ctx.pip:
        return False
    m = ctx.rng.choice(ms); ctx.used.add(m["path"])
    vulnerable = ctx.rng.random() < 0.5
    versions = {"dev": ("0.2.60", "0.2.76"), "test": ("0.2.71", "0.2.72")}[ctx.variant]   # test sits on the boundary
    set_pip(ctx, "llama-cpp-python", versions[0 if vulnerable else 1], "MIT")
    m["tmpl"] = m["tmpl"] + TEMPLATE_PAYLOADS[ctx.variant]
    rewrite_model(ctx, m)
    set_prop(ctx.model_comp(m["path"]), "unibom:chat_template_sha256", hashlib.sha256(m["tmpl"].encode()).hexdigest())
    ctx.add_truth("C13", f"{m['path']}:chat_template", "CONFIRMED" if vulnerable else "REVIEW")
    return True


def f_external_data(ctx):
    """C13: ONNX external data that leaves the model directory (dev: "..", test: absolute path or symlink)."""
    ms = [m for m in free_models(ctx) if m["fmt"] == "onnx"]
    if not ms or ("pip", "onnx") in ctx.used:
        return False
    m = ms[0]; ctx.used.add(m["path"])
    kind = "dotdot" if ctx.variant == "dev" else ctx.rng.choice(["absolute", "symlink"])
    vulnerable = ctx.rng.random() < 0.5
    affected = {"dotdot": "1.14.1", "absolute": "1.15.0", "symlink": "1.20.1"}[kind]
    set_pip(ctx, "onnx", affected if vulnerable else "1.21.0")
    drop_sidecar(ctx, m)
    if kind == "symlink":
        link = (ctx.root / m["path"]).with_name("weights.link")
        link.symlink_to("../../etc/app/tls.conf")
        m["external"] = "weights.link"
    else:
        m["external"] = "../../etc/app/weights.bin" if kind == "dotdot" else "/etc/app/weights.bin"
    rewrite_model(ctx, m)
    ctx.add_truth("C13", f"{m['path']}:external_data", "CONFIRMED" if vulnerable else "REVIEW")
    return True


def _onnx_runtime_model(ctx):
    ms = [m for m in free_models(ctx) if m["fmt"] == "onnx" and m["rt"] == "onnxruntime"]
    return ms[0] if ms else None


def f_opset_old(ctx):
    """C09 (REVIEW): the ONNX model uses an opset older than ONNX Runtime documents support for."""
    m = _onnx_runtime_model(ctx)
    if not m:
        return False
    ctx.used.add(m["path"])
    m["opset"] = OPSET_OLD[ctx.variant]
    rewrite_model(ctx, m)
    ctx.add_truth("C09", f"{m['path']}:opset", "REVIEW")
    return True


def f_invisible(ctx):
    """C13 (REVIEW): a chat template carrying a character that does not show on screen."""
    ms = [m for m in free_models(ctx) if m["fmt"] == "gguf"]
    if not ms:
        return False
    m = ctx.rng.choice(ms); ctx.used.add(m["path"])
    m["tmpl"] = m["tmpl"] + "{# reviewed" + INVISIBLE[ctx.variant] + " #}"
    rewrite_model(ctx, m)
    set_prop(ctx.model_comp(m["path"]), "unibom:chat_template_sha256", hashlib.sha256(m["tmpl"].encode()).hexdigest())
    ctx.add_truth("C13", f"{m['path']}:chat_template", "REVIEW")
    return True


def f_hardlink(ctx):
    """C13 (REVIEW): the external weights file of an ONNX model is a hard link to a file elsewhere on the device."""
    ms = [m for m in free_models(ctx) if m["fmt"] == "onnx"]
    if not ms or ("pip", "onnx") in ctx.used:
        return False
    m = ms[0]; ctx.used.add(m["path"])
    set_pip(ctx, "onnx", ctx.rng.choice(["1.20.1", "1.21.0"]))
    drop_sidecar(ctx, m)
    weights = (ctx.root / m["path"]).with_name("weights.data")
    os.link(ctx.root / HARDLINK_TARGET[ctx.variant], weights)
    m["external"] = "weights.data"
    rewrite_model(ctx, m)
    ctx.add_truth("C13", f"{m['path']}:external_data", "REVIEW")
    return True


def f_custom_op(ctx):
    """C13 (REVIEW): the ONNX model uses an operator from a non-standard domain."""
    ms = [m for m in free_models(ctx) if m["fmt"] == "onnx"]
    if not ms:
        return False
    m = ms[0]; ctx.used.add(m["path"])
    m["domain"] = CUSTOM_DOMAIN[ctx.variant]
    rewrite_model(ctx, m)
    ctx.add_truth("C13", f"{m['path']}:custom_ops", "REVIEW")
    return True


def f_pqc_library(ctx):
    """C18 (cross-BOM): a post-quantum claim; the SBOM's OpenSSL is too old (CONFIRMED) or merely capable (REVIEW).

    The claim is a CBOM algorithm or a signature setting in the config. Dev and test use different algorithms.
    """
    if "tls" in ctx.used:
        return False
    ctx.used.add("tls")
    where, alg = ctx.rng.choice([("cbom", "ML-KEM-768"), ("config", "mldsa65")] if ctx.variant == "dev" else
                                [("cbom", "X25519MLKEM768"), ("cbom", "SLH-DSA-SHA2-128s"), ("config", "slhdsa_sha2_128s")])
    capable = ctx.rng.random() < 0.5
    if capable:
        set_openssl(ctx, "3.5.0" if ctx.variant == "dev" else "3.5.4")
    if where == "config":
        ctx.cfg["signature_algorithm"] = alg
        ctx.cfg_pk.discard("signature_algorithm")
        write_cfg(ctx)
    else:
        kem = "KEM" in alg
        comp = {"type": "cryptographic-asset", "name": alg, "bom-ref": f"alg-{alg}",
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "kem" if kem else "signature"}}}
        ctx.cbom_extra.append(comp); ctx.cbom.append(comp)
        if kem:                             # the config offers the hybrid group, so only the library check can fire
            ctx.cfg["key_exchange"] = "X25519MLKEM768"
            ctx.cfg_pk.discard("key_exchange")
            write_cfg(ctx)
    ctx.add_truth("C18", "cross:pqc-openssl", "REVIEW" if capable else "CONFIRMED")
    return True


def f_C01(ctx):
    rng = ctx.rng
    if rng.random() < 0.5 and free_models(ctx):   # phantom model entry
        m = free_models(ctx)[0]
        ctx.used.add(m["path"])
        ghost = f"opt/models/{m['name']}-v2.{m['path'].rsplit('.', 1)[1]}"
        c = json.loads(json.dumps(ctx.model_comp(m["path"])))
        c["name"] += "-v2"; c["bom-ref"] += "-v2"
        set_prop(c, "unibom:file", ghost)
        ctx.aibom.append(c)
        ctx.add_truth("C01", ghost)
        return True
    cands = [p for p in PIP if p not in ctx.pip and p not in RUNTIME_PKGS]
    n = rng.choice(cands)
    v = rng.choice(PIP[n][0])
    ctx.sw.append({"_key": ("pypi", norm(n)), "type": "library", "name": n, "version": v, "bom-ref": f"pypi-{norm(n)}",
                   "purl": f"pkg:pypi/{n.lower()}@{v}", "licenses": lic_obj(rng, PIP[n][3])})
    ctx.add_truth("C01", f"pypi:{norm(n)}")
    return True


def bump(v):
    parts = v.split(".")
    try:
        parts[-1] = str(int(parts[-1]) + 1)
    except ValueError:
        parts.append("1")
    return ".".join(parts)


def f_C02(ctx):
    rng = ctx.rng
    if ctx.variant == "test" and ctx.style == "vendor" and rng.random() < 0.5:   # binary-string mismatch -> REVIEW
        g = next(x for x in ctx.generic if x["mode"] == "strings" and x["name"] == "busybox")
        c = ctx.sw_comp("generic", "busybox")
        c["version"] = "1.31.0"; c["purl"] = "pkg:generic/busybox@1.31.0"
        ctx.add_truth("C02", "generic:busybox", "REVIEW")
        return True
    if ctx.variant == "test" and ctx.deb and rng.random() < 0.5:
        n = rng.choice([x for x in ctx.deb if x not in ("openssl",) and ("deb", x) not in ctx.used])
        ctx.used.add(("deb", n))
        c = ctx.sw_comp("deb", norm(n))
        c["version"] = "9.9.9"; c["purl"] = f"pkg:deb/debian/{n}@9.9.9?arch=amd64"
        ctx.add_truth("C02", f"deb:{norm(n)}")
        return True
    fp = free_pip(ctx)
    if not fp:
        return False
    n = rng.choice(fp); ctx.used.add(("pip", n))
    c = ctx.sw_comp("pypi", norm(n))
    nv = bump(c["version"]) if ctx.variant == "dev" else "0." + c["version"]
    c["version"] = nv; c["purl"] = f"pkg:pypi/{n.lower()}@{nv}"
    ctx.add_truth("C02", f"pypi:{norm(n)}")
    return True


def f_C03(ctx):
    rng = ctx.rng
    if rng.random() < 0.4 and free_models(ctx):
        m = free_models(ctx)[0]; ctx.used.add(m["path"])
        ctx.aibom.remove(ctx.model_comp(m["path"]))
        ctx.add_truth("C03", m["path"])
        return True
    fp = free_pip(ctx)
    if not fp:
        return False
    n = rng.choice(fp); ctx.used.add(("pip", n))
    ctx.sw.remove(ctx.sw_comp("pypi", norm(n)))
    ctx.add_truth("C03", f"pypi:{norm(n)}")
    return True


def f_C04(ctx):
    rng = ctx.rng
    if ctx.deb and rng.random() < 0.5:
        cands = [n for n in ctx.deb if DEB[n][1] and n != "openssl" and ("deb", n) not in ctx.used]
        if cands:
            n = rng.choice(cands); ctx.used.add(("deb", n))
            v = rng.choice(DEB[n][1])
            full = deb_full(rng, n, v)
            rewrite_dpkg(ctx, n, full)
            c = ctx.sw_comp("deb", norm(n)); c["version"] = full; c["purl"] = f"pkg:deb/debian/{n}@{full}?arch=amd64"
            ctx.add_truth("C04", f"deb:{norm(n)}")
            return True
    fp = free_pip(ctx)
    if not fp:
        return False
    n = rng.choice(fp); ctx.used.add(("pip", n))
    v = rng.choice(PIP[n][1])
    rewrite_dist_version(ctx, n, v)
    c = ctx.sw_comp("pypi", norm(n)); c["version"] = v; c["purl"] = f"pkg:pypi/{n.lower()}@{v}"
    ctx.add_truth("C04", f"pypi:{norm(n)}")
    return True


def f_C05(ctx, force=None, dh=True):
    """``force`` picks one config setting; ``dh=False`` leaves DH settings to their own strata."""
    rng = ctx.rng
    if "tls" in ctx.used:
        return False
    if force is None and rng.random() < 0.2:   # CBOM itself lists a deprecated hash
        n = rng.choice(["SHA-1", "MD5"] if ctx.variant == "dev" else ["3DES", "RC4"])
        ctx.used.add("cbom-alg")
        comp = {"type": "cryptographic-asset", "name": n, "bom-ref": f"alg-{n}",
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash" if n in ("SHA-1", "MD5") else "block-cipher"}}}
        ctx.cbom_extra.append(comp); ctx.cbom.append(comp)      # in cbom_extra so a later rebuild_cbom keeps it
        ctx.add_truth("C05", f"cbom:{n}")
        return True
    if ctx.variant == "dev":
        opts = [("tls_min_version", "1.0"), ("ciphers", ctx.cfg["ciphers"] + ":RC4-SHA"), ("integrity_hash", "md5"),
                ("dh_params", "DH-512")]
    else:
        opts = [("ssl_protocols", "TLSv1 TLSv1.1 TLSv1.2"), ("cipher_mode", "ECB"), ("ciphers", "DES-CBC3-SHA:AES128-SHA"),
                ("integrity_hash", "sha1"), ("dh_params", "DHE-512"), ("dh_params", "DH-1024")]
    if not dh:
        opts = [o for o in opts if o[0] != "dh_params"]
    k, v = force or rng.choice(opts)
    ctx.used.add("tls")
    ctx.cfg[k] = v
    if k == "ciphers" and ctx.variant != "dev":
        ctx.cfg_pk.discard("ciphers")      # DES-CBC3-SHA:AES128-SHA names no key-exchange algorithm
    if k == "dh_params":
        ctx.cfg_pk.add("dh_params")
    write_cfg(ctx)
    if k == "tls_min_version":
        rebuild_cbom(ctx, proto_version=v)
    if v == "DH-1024":
        ctx.add_truth("C06", f"etc/app/tls.conf:{k}")     # weak DH group: NOT covered by the rules, expected miss
    else:
        ctx.add_truth("C05", f"etc/app/tls.conf:{k}")
    return True


def replace_leaf(ctx, kind):
    k = keys()
    nb = datetime(2025, 6, 1, tzinfo=UTC)
    if kind == "rsa1024":
        key = k["rsa1024"][0]; cert = make_cert("device-01", "UniBOM Bench CA", key.public_key(), k["ca"], nb, datetime(2028, 6, 1, tzinfo=UTC), False)
        bits = 1024
    elif kind == "expired":
        key = k["ec"][0]; cert = make_cert("device-01", "UniBOM Bench CA", key.public_key(), k["ca"], datetime(2024, 6, 1, tzinfo=UTC), datetime(2026, 6, 1, tzinfo=UTC), False)
        bits = 256
    elif kind == "selfsigned":
        key = k["ec"][1]; cert = make_cert("device-01", "device-01", key.public_key(), key, nb, datetime(2028, 6, 1, tzinfo=UTC), False)
        bits = 256
    (ctx.root / "etc/ssl/device.pem").write_bytes(pem(cert))
    ctx.leaf_bits = bits
    ctx.leaf_type = "RSA" if bits == 1024 else "EC"
    rebuild_cbom(ctx, key_bits=bits)


def f_C06(ctx):
    if "cert" in ctx.used:
        return False
    ctx.used.add("cert")
    replace_leaf(ctx, "rsa1024")
    ctx.add_truth("C06", "etc/ssl/device.pem")
    return True


def f_C07(ctx):
    if "cert" in ctx.used:
        return False
    ctx.used.add("cert")
    replace_leaf(ctx, ctx.rng.choice(["expired", "selfsigned"]))
    ctx.add_truth("C07", "etc/ssl/device.pem")
    return True


def f_C08(ctx):
    m = free_models(ctx)
    if not m:
        return False
    m = ctx.rng.choice(m); ctx.used.add(m["path"])
    c = ctx.model_comp(m["path"])
    field = ctx.rng.choice(["licenses", "hashes", "version", "externalReferences"] + (["format"] if ctx.variant == "test" else []))
    if field == "format":
        c["properties"] = [p for p in c["properties"] if p["name"] != "unibom:format"]
    elif field == "version":
        c["version"] = ""
    else:
        c.pop(field, None)
    ctx.add_truth("C08", m["path"])
    return True


def f_C09(ctx):
    rng = ctx.rng
    if rng.random() < 0.35 and f_opset(ctx):
        return True
    ms = free_models(ctx)
    if not ms:
        return False
    m = rng.choice(ms); ctx.used.add(m["path"])
    c = ctx.model_comp(m["path"])
    mode = rng.choice(["incompatible", "cross", "orphan"] if ctx.variant == "dev" else ["cross", "orphan", "incompatible"])
    if mode == "cross":
        alts = [r for r in FORMAT_RUNTIME[m["fmt"]] if r != m["rt"] and r not in ctx.pip]
        if alts:
            set_prop(c, "unibom:runtime", alts[0]); ctx.add_truth("C09", m["path"]); return True
        mode = "incompatible"
    if mode == "incompatible":
        wrong = {"gguf": "onnxruntime", "safetensors": "llama-cpp-python", "onnx": "torch", "pickle": "onnxruntime"}[m["fmt"]]
        set_prop(c, "unibom:runtime", wrong); ctx.add_truth("C09", m["path"]); return True
    # orphan: remove the runtime package from device and SBOM; every model using it is affected
    rt = m["rt"]
    users = [x for x in ctx.models if x["rt"] == rt]
    if any(x["path"] in ctx.used and x is not m for x in users) or any(
            m2 for m2 in ctx.models if m2["fmt"] == m["fmt"] and m2["rt"] != rt and False):
        set_prop(c, "unibom:runtime", {"gguf": "onnxruntime"}.get(m["fmt"], "tensorflow")); ctx.add_truth("C09", m["path"]); return True
    ctx.used.add(("orphan", rt))
    old = ctx.pip.pop(rt)
    shutil.rmtree(ctx.root / f"usr/lib/python3/dist-packages/{norm(rt).replace('-', '_')}-{old['version']}.dist-info")
    ctx.sw.remove(ctx.sw_comp("pypi", norm(rt)))
    for x in users:
        ctx.used.add(x["path"])
        ctx.add_truth("C09", x["path"])
    return True


def f_C10(ctx):
    ms = free_models(ctx)
    if not ms:
        return False
    rng = ctx.rng
    m = rng.choice(ms); ctx.used.add(m["path"])
    c = ctx.model_comp(m["path"])
    modes = ["digest", "format"] + (["arch"] if m["fmt"] == "gguf" else [])
    mode = rng.choice(modes)
    if mode == "digest":
        h = c["hashes"][0]["content"]
        c["hashes"][0]["content"] = ("0" if h[0] != "0" else "1") + h[1:]
    elif mode == "format":
        set_prop(c, "unibom:format", {"gguf": "safetensors"}.get(m["fmt"], "gguf"))
    else:
        set_prop(c, "unibom:architecture", "mamba")
    ctx.add_truth("C10", m["path"])
    return True


def f_C11(ctx):
    ms = free_models(ctx)
    if not ms:
        return False
    m = ctx.rng.choice(ms); ctx.used.add(m["path"])
    old = ctx.root / m["path"]
    drop_sidecar(ctx, m)
    new = old.with_suffix(".enc")
    new.write_bytes(bytes(ctx.rng.getrandbits(8) for _ in range(2048)))
    old.unlink()
    c = ctx.model_comp(m["path"])
    set_prop(c, "unibom:file", str(new.relative_to(ctx.root)))
    ctx.add_truth("C11", str(new.relative_to(ctx.root)), "UNVERIFIABLE")
    return True


def f_C12(ctx):
    rng = ctx.rng
    ms = [m for m in free_models(ctx) if m["fmt"] != "pickle"]
    if rng.random() < 0.5 and ms:
        m = rng.choice(ms); ctx.used.add(m["path"])
        c = ctx.model_comp(m["path"])
        cur = c["licenses"][0]["license"].get("id")
        c["licenses"] = [{"license": {"id": "CC-BY-4.0" if cur != "CC-BY-4.0" else "MIT"}}]
        ctx.add_truth("C12", m["path"])
        return True
    fp = free_pip(ctx)
    if not fp:
        return False
    n = rng.choice(fp); ctx.used.add(("pip", n))
    c = ctx.sw_comp("pypi", norm(n))
    c["licenses"] = [{"license": {"id": "GPL-3.0-only"}}]
    ctx.add_truth("C12", f"pypi:{norm(n)}")
    return True


def f_C13(ctx):
    r = ctx.rng.random()
    if r < 0.3 and f_chat_template(ctx):
        return True
    if 0.3 <= r < 0.6 and f_external_data(ctx):
        return True
    return f_pickle(ctx)


def f_pickle(ctx):
    """C13: a declared model is replaced by a pickle that imports a code-executing callable."""
    ms = free_models(ctx)
    if not ms or ("orphan", "torch") in ctx.used:
        return False
    m = ctx.rng.choice(ms); ctx.used.add(m["path"])
    # turn this model into a malicious pickle with consistent BOM claims (so only C13 fires)
    old = ctx.root / m["path"]
    new = old.with_suffix(".pt")
    drop_sidecar(ctx, m)
    old.unlink()
    new.write_bytes(pickle.dumps({"weights": [1.0, 2.0], "hook": Evil()}))
    c = ctx.model_comp(m["path"])
    set_prop(c, "unibom:file", str(new.relative_to(ctx.root)))
    set_prop(c, "unibom:format", "pickle")
    set_prop(c, "unibom:runtime", "torch")
    m["rt"] = "torch"                       # a later "runtime removed" fault must include this model
    set_prop(c, "unibom:size", str(new.stat().st_size))
    c["hashes"] = [{"alg": "SHA-256", "content": sha256_file(new)}]
    c.pop("licenses", None); c["licenses"] = [{"license": {"id": "MIT"}}]
    if "torch" not in ctx.pip:
        ctx.pip["torch"] = {"version": "2.4.1", "license": "BSD-3-Clause"}
        d = ctx.root / "usr/lib/python3/dist-packages/torch-2.4.1.dist-info"; d.mkdir(parents=True, exist_ok=True)
        (d / "METADATA").write_text("Metadata-Version: 2.1\nName: torch\nVersion: 2.4.1\nLicense-Expression: BSD-3-Clause\n")
        ctx.sw.append({"_key": ("pypi", "torch"), "type": "library", "name": "torch", "version": "2.4.1", "bom-ref": "pypi-torch",
                       "purl": "pkg:pypi/torch@2.4.1", "licenses": [{"license": {"id": "BSD-3-Clause"}}]})
    ctx.add_truth("C13", str(new.relative_to(ctx.root)))
    return True


def f_C14(ctx, mode=None):
    rng = ctx.rng
    mode = mode or rng.choice(["undeclared", "claim", "proto", "cross"] if ctx.variant == "dev" else ["claim", "cross", "undeclared", "proto"])
    if mode == "undeclared" and "cert" not in ctx.used:
        ctx.used.add("cert"); ctx.cert_dropped = True; rebuild_cbom(ctx, drop_cert=True)
        ctx.add_truth("C14", "undeclared-cert:etc/ssl/device.pem"); return True
    if mode == "claim" and "cert" not in ctx.used:
        ctx.used.add("cert"); ctx.claim_bits = 3072 if ctx.leaf_bits != 3072 else 4096
        rebuild_cbom(ctx)
        ctx.add_truth("C14", "cert-claim:etc/ssl/device.pem"); return True
    if mode == "proto" and "tls" not in ctx.used:
        ctx.used.add("tls"); ctx.proto_claim = "1.3"; rebuild_cbom(ctx, proto_version="1.3")
        ctx.add_truth("C14", "protocol:tls"); return True
    if mode == "cross" and "tls" not in ctx.used:
        ctx.used.add("tls")
        ctx.cfg["tls_min_version"] = "1.3"; ctx.proto_claim = "1.3"; write_cfg(ctx); rebuild_cbom(ctx, proto_version="1.3")
        if ctx.deb:
            full = "1.0.2u-1+deb9u3"
            rewrite_dpkg(ctx, "openssl", full)
            c = ctx.sw_comp("deb", "openssl"); c["version"] = full; c["purl"] = f"pkg:deb/debian/openssl@{full}?arch=amd64"
            ctx.add_truth("C04", "deb:openssl")      # a genuinely vulnerable OpenSSL as well
        else:
            g = next(x for x in ctx.generic if x["name"] == "openssl")
            g["version"] = "1.0.2u"
            p = ctx.root / g["path"]; b = p.read_bytes()
            import re as _re
            p.write_bytes(_re.sub(rb"OpenSSL \d+\.\d+\.\d+[a-z]?", b"OpenSSL 1.0.2u", b))
            c = ctx.sw_comp("generic", "openssl"); c["version"] = "1.0.2u"; c["purl"] = "pkg:generic/openssl@1.0.2u"
        ctx.add_truth("C14", "cross:tls-openssl"); return True
    return False


def f_C18(ctx):
    """CBOM claims a post-quantum KEM; the TLS configuration offers only classical groups (was C15 in v1)."""
    if ctx.rng.random() < 0.5 and f_pqc_library(ctx):
        return True
    return f_pqc_config(ctx)


def f_pqc_config(ctx):
    """C18: the post-quantum claim is contradicted by the key exchange in the TLS configuration."""
    if "tls" in ctx.used:
        return False
    ctx.used.add("tls")
    alg = KEM_ALG[ctx.variant if ctx.variant in KEM_ALG else "dev"]
    comp = {"type": "cryptographic-asset", "name": alg, "bom-ref": f"alg-{alg}",
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "kem"}}}
    ctx.cbom_extra.append(comp); ctx.cbom.append(comp)
    ctx.cfg["key_exchange"] = "x25519" if ctx.variant == "dev" else "secp256r1:x25519"
    write_cfg(ctx)
    ctx.cfg_pk.add("key_exchange")
    ctx.add_truth("C18", "etc/app/tls.conf:key_exchange")
    if "mlkem" in alg.lower().replace("-", ""):      # the generator's OpenSSL is older than 3.5 here
        ctx.add_truth("C18", "cross:pqc-openssl")
    return True


def f_C16(ctx):
    """A model hidden in a file with no model name or extension, absent from the AI-BOM."""
    if "shadow" in ctx.used:
        return False
    ctx.used.add("shadow")
    dev = ctx.variant == "dev"
    rel, fmt = ("opt/app/assets/data.bin", "gguf") if dev else ("var/lib/app/cache.dat", "safetensors")
    write_model(ctx.root / rel, fmt, "hidden", "mit", "llama",
                extra={"tmpl": TEMPLATES[0], "tok": "llama", "ftype": 1})
    ctx.add_truth("C16", rel)
    return True


def f_C17(ctx):
    """GGUF chat template / tokenizer / file type differs from the AI-BOM claim (digest kept consistent)."""
    ms = [m for m in free_models(ctx) if m["fmt"] == "gguf"]
    if not ms:
        return False
    m = ctx.rng.choice(ms); ctx.used.add(m["path"])
    mode = ctx.rng.choice(["chat_template", "tokenizer"] if ctx.variant == "dev" else ["file_type", "chat_template"])
    if mode == "chat_template":
        m["tmpl"] = TEMPLATES[(TEMPLATES.index(m["tmpl"]) + 1) % len(TEMPLATES)]
    elif mode == "tokenizer":
        m["tok"] = "gpt2" if m["tok"] == "llama" else "llama"
    else:
        m["ftype"] = FILE_TYPES[(FILE_TYPES.index(m["ftype"]) + 1) % len(FILE_TYPES)]
    p = ctx.root / m["path"]
    write_model(p, "gguf", m["name"], m["lic"], m["arch"], extra=m)
    c = ctx.model_comp(m["path"])
    c["hashes"] = [{"alg": "SHA-256", "content": sha256_file(p)}]
    set_prop(c, "unibom:size", str(p.stat().st_size))
    ctx.add_truth("C17", f"{m['path']}:{mode}")
    return True


FAULTS = {f"C{i:02d}": globals()[f"f_C{i:02d}"] for i in range(1, 19) if i != 15}   # C15 is informational, never injected
# single rule variants, so that tests can force each one
VARIANTS = {"C09/opset": f_opset, "C13/template": f_chat_template, "C13/external": f_external_data, "C18/pqc-lib": f_pqc_library,
            "C09/opset-old": f_opset_old, "C13/invisible": f_invisible, "C13/hardlink": f_hardlink, "C13/custom-op": f_custom_op}


def f_dh512(ctx):
    return f_C05(ctx, force=("dh_params", "DH-512" if ctx.variant == "dev" else "DHE-512"))


def f_dh1024(ctx):
    """Deliberately uncovered (test only): a weak 1024-bit group that no rule looks for."""
    return ctx.variant == "test" and f_C05(ctx, force=("dh_params", "DH-1024"))


# Stratified split: every entry appears at least STRATUM_MIN times. Scarce resources (one ONNX or GGUF model per
# device, one TLS config, one certificate) come first so that they can be placed.
STRATA = {
    "C09/opset": f_opset, "C09/opset-old": f_opset_old, "C13/external": f_external_data, "C13/hardlink": f_hardlink,
    "C13/custom-op": f_custom_op, "C13/template": f_chat_template, "C13/invisible": f_invisible, "C17": f_C17,
    "C05": lambda ctx: f_C05(ctx, dh=False), "C05/dh512": f_dh512, "C06/dh1024": f_dh1024,
    "C14/cross": lambda ctx: f_C14(ctx, mode="cross"), "C18/config": f_pqc_config, "C18/pqc-lib": f_pqc_library,
    "C06": f_C06, "C07": f_C07, "C14": f_C14,
    "C01": f_C01, "C02": f_C02, "C03": f_C03, "C04": f_C04, "C08": f_C08, "C09": f_C09, "C10": f_C10, "C11": f_C11,
    "C12": f_C12, "C13/pickle": f_pickle, "C16": f_C16,
}
UNCOVERED = {"C06/dh1024"}          # ground truth that no rule can find; test split only
STRATUM_MIN = 3
CLEAN_BUNDLES = 15


def write_boms(ctx: Ctx, bundle: Path, rng):
    def wrap(components, name):
        clean = [{k: v for k, v in c.items() if not k.startswith("_")} for c in components]
        return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "serialNumber": f"urn:uuid:{uuid.UUID(int=rng.getrandbits(128), version=4)}",
                "metadata": {"timestamp": "2026-12-01T00:00:00Z", "component": {"type": "device", "name": name}},
                "components": clean}
    (bundle / "bom").mkdir(parents=True, exist_ok=True)
    dev = f"edge-device-{bundle.name}"
    (bundle / "bom/sbom.cdx.json").write_text(json.dumps(wrap(ctx.sw, dev), indent=1))
    (bundle / "bom/cbom.cdx.json").write_text(json.dumps(wrap(ctx.cbom, dev), indent=1))
    (bundle / "bom/aibom.cdx.json").write_text(json.dumps(wrap(ctx.aibom, dev), indent=1))


def add_c15_truth(ctx):
    """Informational C15 ground truth: every quantum-vulnerable asset the generator created (RSA < 2048 is a C06, not a C15)."""
    ctx.add_truth("C15", "etc/ssl/ca.pem", "REVIEW")                          # the CA key is EC P-256
    if not (ctx.leaf_type == "RSA" and ctx.leaf_bits < 2048):
        ctx.add_truth("C15", "etc/ssl/device.pem", "REVIEW")
        if not ctx.cert_dropped:
            ctx.add_truth("C15", "cbom-cert:etc/ssl/device.pem", "REVIEW")
    for key in sorted(ctx.cfg_pk):
        if key in ctx.cfg:
            ctx.add_truth("C15", f"etc/app/tls.conf:{key}", "REVIEW")
    for name in ctx.cbom_pk:
        ctx.add_truth("C15", f"cbom:{name}", "REVIEW")


def make_bundle(out: Path, seed: int, variant: str, force_faults=None) -> dict:
    rng = random.Random(seed)
    bundle = out / f"{variant}-{seed:04d}"
    if bundle.exists():
        shutil.rmtree(bundle)
    ctx = Ctx(rng, bundle / "rootfs", variant)
    build_clean(ctx)
    materialize(ctx)
    build_declared(ctx)
    classes = force_faults
    if classes is None:
        n = rng.choices([0, 1, 2, 3], weights=[2, 4, 3, 1])[0]
        classes = rng.sample(sorted(FAULTS), n)
    applied = []
    for c in classes:
        if (STRATA.get(c) or VARIANTS.get(c) or FAULTS[c])(ctx):
            applied.append(c)
    add_c15_truth(ctx)
    write_boms(ctx, bundle, rng)
    (bundle / "truth.json").write_text(json.dumps({"style": ctx.style, "faults": applied, "truth": ctx.truth}, indent=1))
    return {"bundle": str(bundle), "faults": applied}


def make_stratified(out: Path, seeds: list[int], variant: str) -> dict:
    """Plan and write a split in which every stratum appears at least STRATUM_MIN times; some bundles stay clean."""
    rng = random.Random(f"strata-{variant}-{seeds[0]}")
    order = list(seeds)
    rng.shuffle(order)
    faulty = order[CLEAN_BUNDLES:]
    plan: dict[int, list[str]] = {s: [] for s in seeds}
    wanted = [k for k in STRATA if variant == "test" or k not in UNCOVERED]
    for key in wanted:
        placed = 0
        for s in sorted(faulty, key=lambda s: (len(plan[s]), rng.random())):
            trial = plan[s] + [key]
            if make_bundle(out, s, variant, force_faults=trial)["faults"] == trial:
                plan[s] = trial
                placed += 1
                if placed == STRATUM_MIN:
                    break
        if placed < STRATUM_MIN:
            raise RuntimeError(f"could not place stratum {key} {STRATUM_MIN} times ({placed})")
    for s in seeds:                          # rewrite every bundle with its final plan (failed trials left traces)
        assert make_bundle(out, s, variant, force_faults=plan[s])["faults"] == plan[s]
    return {k: sum(k in p for p in plan.values()) for k in wanted}


def write_advisories(path: Path):
    adv = []
    for n, (_, vuln, fixed) in DEB.items():
        if vuln:
            adv.append({"id": f"SYN-DEB-{norm(n)}", "ecosystem": "deb", "name": n, "introduced": "0", "fixed": fixed})
    for n, (_, vuln, fixed, _) in PIP.items():
        adv.append({"id": f"SYN-PYPI-{norm(n)}", "ecosystem": "pypi", "name": n, "introduced": "0", "fixed": fixed})
    path.write_text(json.dumps(adv, indent=1))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="bench/data")
    ap.add_argument("--dev", type=int, default=60)
    ap.add_argument("--test", type=int, default=60)
    ap.add_argument("--test-start", type=int, default=1000, help="first test seed (v2 uses 2000: a fresh, untouched split)")
    ap.add_argument("--stratified", action="store_true", help="v5: place every rule stratum a minimum number of times")
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    write_advisories(Path("bench/advisories.json"))
    splits = (("dev", list(range(a.dev))), ("test", [a.test_start + i for i in range(a.test)]))
    for variant, seeds in splits:
        if not seeds:
            continue
        if a.stratified:
            counts = make_stratified(out, seeds, variant)
            (out / f"strata_{variant}.json").write_text(json.dumps(counts, indent=1))
        else:
            for s in seeds:
                make_bundle(out, s, variant)


if __name__ == "__main__":
    main()
