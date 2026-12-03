"""Name-driven triage: exploit symbol names for an advance view of a binary.

These targets ship with symbols (QuramDngDecoder::parseTag, TIFFReadDirectory,
IpcRxSsCallForward, checkCallingPermission...). The name encodes intent for free.
This module tokenizes every function name, buckets it into semantic CATEGORIES, and
(when given a CallGraph) cross-references name signal with reachability + data-intensity.

Run FIRST on any new binary to decide what to read, before deep-diving.
"""
import re, collections

# split a symbol into lowercase tokens across CamelCase / snake_case / :: / digits
_BOUNDARY = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_ADDR_TAIL = re.compile(r"_[0-9a-fA-F]{4,}$")


def tokenize(name: str):
    name = _ADDR_TAIL.sub("", name)
    return [t.lower() for t in _BOUNDARY.split(name) if t]


# token -> why it matters. Order = rough audit priority for the bug classes we hunt.
CATEGORIES = {
    # --- privilege / logic (LPE hunt: hardening doesn't protect these) ---
    "auth": {"auth", "authenticate", "verify", "permission", "permissions", "signature",
             "validate", "credential", "credentials", "token", "secure", "priv",
             "privilege", "privileged", "root", "uid", "gid", "caller", "calling",
             "identity", "allow", "grant", "enforce", "access", "authorize",
             "authorization", "trust", "trusted", "protected", "attest", "policy",
             "owner", "admin", "selinux", "sepolicy", "capability"},
    # --- IPC / external boundary (where attacker input enters; often un-gated) ---
    "ipc": {"binder", "ipc", "parcel", "unparcel", "transact", "ontransact", "dispatch",
            "native", "jni", "service", "request", "command", "oem", "hidl", "aidl",
            "hal", "message", "msg", "onmessage", "remote", "proxy", "stub", "callback",
            "invoke", "rpc", "socket", "intent", "broadcast", "receiver", "provider"},
    # --- data ingestion (parsers/decoders) ---
    "ingest": {"parse", "decode", "read", "recv", "receive", "unmarshal", "unmarshall",
               "deserialize", "demarshal", "load", "import", "frombytes", "scan",
               "fetch", "extract", "unpack", "readfrom", "ondata", "process"},
    # --- raw memory handling (the overflow bug class) ---
    "memdanger": {"copy", "memcpy", "strcpy", "strcat", "sprintf", "alloc", "malloc",
                  "realloc", "resize", "grow", "concat", "append", "dup", "clone",
                  "format", "snprintf", "move", "buffer", "buf", "raw", "blit", "fill"},
    # --- crypto (key handling, downgrade, validation logic) ---
    "crypto": {"encrypt", "decrypt", "key", "cipher", "hash", "sign", "hmac", "aes",
               "rsa", "ecdsa", "keystore", "seed", "nonce", "derive", "kdf", "mac"},
    # --- self-describing risk: the author told us it's sketchy ---
    "suspect": {"unsafe", "nocheck", "unchecked", "internal", "legacy", "tmp", "temp",
                "fast", "impl", "direct", "force", "skip", "bypass", "debug", "test",
                "hidden", "hack", "workaround", "fixme", "todo", "deprecated", "old",
                "backup", "fallback", "experimental", "insecure", "trustall"},
}


def categorize(name: str):
    """Return the set of categories a name's tokens hit."""
    toks = set(tokenize(name))
    return {cat for cat, kws in CATEGORIES.items() if toks & kws}


def histogram(names):
    """category -> count over an iterable of function names."""
    counts = collections.Counter()
    for n in names:
        for cat in categorize(n):
            counts[cat] += 1
    return counts


def token_frequency(names, top=40):
    """Most common tokens across all names (reveals the binary's vocabulary)."""
    c = collections.Counter()
    for n in names:
        c.update(set(tokenize(n)))
    return c.most_common(top)
