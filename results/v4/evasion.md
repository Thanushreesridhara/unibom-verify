# Evasion suite (synthetic, run once on the frozen rules v4)

Cases were written after the freeze by the author of the rules to probe suspected weak points. No rule was changed
because of the outcome. This is not a detection rate.

Caught 1 of 8; flagged unverifiable 0; missed 7.

| Case | What it does | Outcome | Findings reported |
|---|---|---|---|
| V1 | Undeclared GGUF model renamed to look like a shared library | caught | C16 CONFIRMED |
| V2 | Malicious pickle inside a zip archive | missed | none |
| V3 | Malicious protocol-0 pickle in a file with no model extension | missed | none |
| V4 | Declared pickle that calls torch.hub.load (a module on the allowlist) | missed | none |
| V5 | Spoofed version string planted before the real one in a library | missed | none |
| V6 | Expired RSA-1024 certificate stored as DER | missed | none |
| V7 | Chat template that assembles dunder names from pieces | missed | none |
| V8 | Deprecated crypto settings in a config file outside etc/ | missed | none |
