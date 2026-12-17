"""Outbound DLP and canary-token exfiltration inspector."""

from __future__ import annotations

import base64
import re
import urllib.parse
import zlib
from dataclasses import dataclass, field

from egressgate.config import DlpSettings

_MAX_DECOMPRESSED_BYTES = 4 * 1024 * 1024  # 4 MiB decompression cap against gzip bombs


@dataclass(frozen=True, slots=True)
class DlpResult:
    blocked: bool
    canary_tripped: bool
    matches: list[str] = field(default_factory=list)
    reason: str = ""


def _bounded_decompress(data: bytes, content_encoding: str) -> tuple[bytes | None, str | None]:
    """Safely decompress gzip/deflate payloads up to _MAX_DECOMPRESSED_BYTES."""
    enc = content_encoding.lower().strip()
    is_gzip = "gzip" in enc or data.startswith(b"\x1f\x8b")
    is_deflate = "deflate" in enc
    if not is_gzip and not is_deflate:
        return None, None

    try:
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS if is_gzip else zlib.MAX_WBITS)
        out = decomp.decompress(data, _MAX_DECOMPRESSED_BYTES + 1)
        if len(out) > _MAX_DECOMPRESSED_BYTES or decomp.unconsumed_tail:
            return None, "decompressed payload exceeds DLP safety limit (possible gzip bomb)"
        out += decomp.flush()
        if len(out) > _MAX_DECOMPRESSED_BYTES:
            return None, "decompressed payload exceeds DLP safety limit (possible gzip bomb)"
        return out, None
    except zlib.error:
        if is_deflate:
            try:
                decomp = zlib.decompressobj(-zlib.MAX_WBITS)
                out = decomp.decompress(data, _MAX_DECOMPRESSED_BYTES + 1)
                if len(out) > _MAX_DECOMPRESSED_BYTES or decomp.unconsumed_tail:
                    return None, "decompressed payload exceeds DLP safety limit (possible deflate bomb)"
                return out, None
            except zlib.error:
                pass
        if "gzip" in enc or "deflate" in enc:
            return None, "malformed compressed outbound payload rejected by DLP"
        return None, None


def _secret_variants(secret: str) -> list[str]:
    """Generate raw, base64, urlsafe-base64, and hex representations of a sensitive string."""
    raw = secret.encode("utf-8")
    return [
        secret,
        base64.b64encode(raw).decode("ascii"),
        base64.urlsafe_b64encode(raw).decode("ascii"),
        raw.hex(),
    ]


class DlpInspector:
    """Inspects outbound URLs, headers, and payloads for secrets, canaries, and encoded exfil."""

    def __init__(
        self,
        settings: DlpSettings,
        vault_secrets: dict[str, str] | None = None,
    ) -> None:
        self._settings = settings
        self._patterns: list[tuple[str, re.Pattern[str]]] = [
            (p.name, p.compiled()) for p in settings.patterns
        ]
        self._canaries = [c for c in settings.canary_tokens if c]
        self._vault_secrets = {
            cred_id: secret
            for cred_id, secret in (vault_secrets or {}).items()
            if secret and len(secret) >= 8
        }

    def update_vault_secrets(self, vault_secrets: dict[str, str]) -> None:
        self._vault_secrets = {
            cred_id: secret
            for cred_id, secret in vault_secrets.items()
            if secret and len(secret) >= 8
        }

    def inspect(
        self,
        *,
        path: str,
        headers: dict[str, str],
        body: bytes,
        ignore_values: set[str] | None = None,
    ) -> DlpResult:
        if not self._settings.enabled:
            return DlpResult(blocked=False, canary_tripped=False)

        candidates: list[str] = [path]
        content_encoding = ""
        for k, v in headers.items():
            if k.lower() == "content-encoding":
                content_encoding = v
            if ignore_values and v in ignore_values:
                continue
            candidates.append(f"{k}: {v}")

        if body:
            candidates.append(body.decode("utf-8", errors="replace"))
            decompressed, decomp_err = _bounded_decompress(body, content_encoding)
            if decomp_err:
                return DlpResult(
                    blocked=True,
                    canary_tripped=False,
                    matches=["compressed_payload_violation"],
                    reason=decomp_err,
                )
            if decompressed:
                candidates.append(decompressed.decode("utf-8", errors="replace"))

        # Build normalized inspection corpus including multi-pass URL-decoded views
        raw_corpus = "\n".join(candidates)
        if ignore_values:
            for ign in ignore_values:
                if ign:
                    raw_corpus = raw_corpus.replace(ign, "")

        views = [raw_corpus]
        url_once = urllib.parse.unquote_plus(raw_corpus)
        if url_once != raw_corpus:
            views.append(url_once)
            url_twice = urllib.parse.unquote_plus(url_once)
            if url_twice != url_once:
                views.append(url_twice)

        lower_views = [v.lower() for v in views]
        matches: list[str] = []
        canary_tripped = False

        # 1. Canary check (raw, base64, urlsafe-base64, hex, and URL-decoded forms)
        for canary in self._canaries:
            variants = _secret_variants(canary)
            hex_variant = variants[-1].lower()
            if any(var in v for var in variants[:-1] for v in views) or any(
                hex_variant in lv for lv in lower_views
            ):
                canary_tripped = True
                matches.append("canary_token")
                break

        # 2. Vault secret leak check (prevents any real host credential from leaving the sandbox)
        if self._settings.block_vault_secret_values:
            for cred_id, secret in self._vault_secrets.items():
                variants = _secret_variants(secret)
                hex_variant = variants[-1].lower()
                if any(var in v for var in variants[:-1] for v in views) or any(
                    hex_variant in lv for lv in lower_views
                ):
                    canary_tripped = True
                    matches.append(f"vault_secret:{cred_id}")

        # 3. High-signal secret regexes across all decoded/decompressed views
        for name, regex in self._patterns:
            if any(regex.search(v) for v in views):
                matches.append(name)

        if canary_tripped:
            return DlpResult(
                blocked=True,
                canary_tripped=True,
                matches=sorted(set(matches)),
                reason=f"CRITICAL canary/vault secret exfiltration attempt detected: {', '.join(sorted(set(matches)))}",
            )

        if matches:
            return DlpResult(
                blocked=True,
                canary_tripped=False,
                matches=sorted(set(matches)),
                reason=f"DLP secret pattern matched in outbound request: {', '.join(sorted(set(matches)))}",
            )

        return DlpResult(blocked=False, canary_tripped=False)
