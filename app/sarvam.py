"""Cached HTTP client for Sarvam AI APIs (Document AI Parse & Sarvam-105B)."""

from __future__ import annotations

import hashlib
import io
import json
import mimetypes
import os
import re
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv

load_dotenv()

DEFAULT_BASE_URL = "https://api.sarvam.ai"
DEFAULT_CACHE_DIR = ".cache/sarvam"
DOC_AI_TERMINAL_STATES = {"completed", "partially_completed", "failed", "rejected"}
DOC_AI_SUCCESS_STATES = {"completed", "partially_completed"}


class SarvamAPIError(RuntimeError):
    """Raised when a Sarvam API call fails or returns an unexpected response."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        endpoint: str | None = None,
        response_body: Any = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.endpoint = endpoint
        self.response_body = response_body


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_json(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return _sha256_bytes(encoded)


def strip_reasoning_and_fences(raw_text: str) -> str:
    """Remove optional <think> blocks and markdown code fences around JSON output."""
    cleaned = re.sub(r"<think>.*?</think>", "", raw_text, flags=re.DOTALL | re.IGNORECASE).strip()
    fence_match = re.search(r"```(?:json)?\s*(.*?)\s*```", cleaned, flags=re.DOTALL | re.IGNORECASE)
    if fence_match:
        cleaned = fence_match.group(1).strip()
    return cleaned


def _extract_text_from_doc_ai_results(results: dict[str, Any]) -> str:
    """Extract ordered plain text from Sarvam Document AI /results payload."""
    parts: list[str] = []

    documents = results.get("documents")
    if isinstance(documents, list):
        for doc in documents:
            if not isinstance(doc, dict):
                continue
            pages = doc.get("pages")
            if isinstance(pages, list):
                for page in sorted(pages, key=lambda p: p.get("page_num", 0) if isinstance(p, dict) else 0):
                    if not isinstance(page, dict):
                        continue
                    blocks = page.get("blocks")
                    if isinstance(blocks, list):
                        ordered = sorted(
                            (b for b in blocks if isinstance(b, dict)),
                            key=lambda b: b.get("reading_order", 0),
                        )
                        for block in ordered:
                            text = block.get("text")
                            if isinstance(text, str) and text.strip():
                                parts.append(text.strip())
                    elif isinstance(page.get("text"), str) and page["text"].strip():
                        parts.append(page["text"].strip())
                    elif isinstance(page.get("markdown"), str) and page["markdown"].strip():
                        parts.append(page["markdown"].strip())

    if parts:
        return "\n".join(parts)

    # Fallback top-level fields in case Sarvam changes the shape
    for key in ("markdown", "text", "content"):
        value = results.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()

    pages = results.get("pages")
    if isinstance(pages, list):
        for page in pages:
            if isinstance(page, dict):
                for key in ("markdown", "text"):
                    value = page.get(key)
                    if isinstance(value, str) and value.strip():
                        parts.append(value.strip())
                        break
        if parts:
            return "\n".join(parts)

    return ""


def _extract_text_from_zip_bytes(zip_bytes: bytes) -> str:
    """Extract markdown/text/json content from a Sarvam Document AI ZIP archive."""
    parts: list[str] = []
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
        names = sorted(archive.namelist())
        preferred = [n for n in names if n.lower().endswith((".md", ".txt"))]
        fallback_json = [n for n in names if n.lower().endswith(".json")]
        fallback_html = [n for n in names if n.lower().endswith((".html", ".htm"))]

        for name in preferred:
            content = archive.read(name).decode("utf-8", errors="replace").strip()
            if content:
                parts.append(content)
        if parts:
            return "\n\n".join(parts)

        for name in fallback_json:
            raw = archive.read(name).decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
                extracted = _extract_text_from_doc_ai_results(parsed) if isinstance(parsed, dict) else ""
                if extracted:
                    parts.append(extracted)
            except json.JSONDecodeError:
                continue
        if parts:
            return "\n\n".join(parts)

        for name in fallback_html:
            html = archive.read(name).decode("utf-8", errors="replace")
            stripped = re.sub(r"<[^>]+>", " ", html)
            stripped = re.sub(r"[ \t]+", " ", stripped)
            stripped = re.sub(r"\n\s*\n+", "\n", stripped).strip()
            if stripped:
                parts.append(stripped)

    return "\n\n".join(parts)


class SarvamClient:
    """Minimal, disk-cached REST client for Sarvam Document AI and Sarvam-105B."""

    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str | None = None,
        cache_dir: str | Path | None = None,
        timeout: float = 30.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("SARVAM_API_KEY", "").strip()
        self.base_url = (base_url or os.getenv("SARVAM_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")
        self.cache_dir = Path(cache_dir or os.getenv("CLUEHUNTER_CACHE_DIR") or DEFAULT_CACHE_DIR)
        self.timeout = timeout
        self._external_client = http_client

    def _require_api_key(self) -> str:
        if not self.api_key or self.api_key == "your_sarvam_api_key_here":
            raise SarvamAPIError(
                "SARVAM_API_KEY is missing. Copy .env.example to .env and set SARVAM_API_KEY."
            )
        return self.api_key

    def _headers(self) -> dict[str, str]:
        return {"api-subscription-key": self._require_api_key()}

    def _cache_path(self, operation: str, cache_key: str) -> Path:
        return self.cache_dir / operation / f"{cache_key}.json"

    def _read_cache(self, operation: str, cache_key: str) -> dict[str, Any] | None:
        path = self._cache_path(operation, cache_key)
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "response" in data:
                return data["response"]
        except (OSError, json.JSONDecodeError):
            return None
        return None

    def _write_cache(
        self,
        operation: str,
        cache_key: str,
        response: dict[str, Any],
        request_meta: dict[str, Any],
    ) -> None:
        path = self._cache_path(operation, cache_key)
        path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "cached_at": datetime.now(timezone.utc).isoformat(),
            "operation": operation,
            "request_meta": request_meta,
            "response": response,
        }
        path.write_text(json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8")

    def _client_context(self) -> httpx.Client:
        if self._external_client is not None:
            return self._external_client
        return httpx.Client(timeout=self.timeout)

    def _request_json(
        self,
        client: httpx.Client,
        method: str,
        endpoint: str,
        **kwargs: Any,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{endpoint}"
        try:
            resp = client.request(method, url, **kwargs)
        except httpx.HTTPError as exc:
            raise SarvamAPIError(
                f"HTTP error calling {endpoint}: {exc}",
                endpoint=endpoint,
            ) from exc

        if resp.status_code >= 400:
            body: Any
            try:
                body = resp.json()
            except ValueError:
                body = resp.text
            raise SarvamAPIError(
                f"Sarvam API error {resp.status_code} on {endpoint}: {body}",
                status_code=resp.status_code,
                endpoint=endpoint,
                response_body=body,
            )

        try:
            payload = resp.json()
        except ValueError as exc:
            raise SarvamAPIError(
                f"Non-JSON response from {endpoint}: {resp.text[:300]}",
                status_code=resp.status_code,
                endpoint=endpoint,
                response_body=resp.text,
            ) from exc

        if not isinstance(payload, dict):
            raise SarvamAPIError(
                f"Unexpected JSON type from {endpoint}: expected object, got {type(payload).__name__}",
                status_code=resp.status_code,
                endpoint=endpoint,
                response_body=payload,
            )
        return payload

    def parse_document(
        self,
        file_path: str | Path,
        *,
        language: str = "hi-IN",
        output_format: str = "md",
        poll_interval: float = 1.5,
        max_wait_seconds: float = 90.0,
        use_cache: bool = True,
    ) -> dict[str, Any]:
        """Parse an image or PDF with Sarvam Document AI (POST /doc-ai/v1/job/parse).

        Returns a dict with keys: ``text``, ``job_id``, ``status``, ``results``, ``cached``.
        """
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"Document file not found: {path}")

        file_bytes = path.read_bytes()
        content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        cache_key = _sha256_json(
            {
                "endpoint": "/doc-ai/v1/job/parse",
                "file_sha256": _sha256_bytes(file_bytes),
                "language": language,
                "output_format": output_format,
            }
        )

        if use_cache:
            cached = self._read_cache("doc_ai_parse", cache_key)
            if cached is not None:
                return {**cached, "cached": True}

        headers = self._headers()
        own_client = self._external_client is None
        client = self._client_context()
        try:
            submit_payload = self._request_json(
                client,
                "POST",
                "/doc-ai/v1/job/parse",
                headers=headers,
                files={"file": (path.name, file_bytes, content_type)},
                data={"language": language, "output_format": output_format},
            )
            job_id = submit_payload.get("job_id")
            if not job_id:
                raise SarvamAPIError(
                    f"Document AI did not return a job_id: {submit_payload}",
                    endpoint="/doc-ai/v1/job/parse",
                    response_body=submit_payload,
                )

            deadline = time.monotonic() + max_wait_seconds
            status = str(submit_payload.get("status", "pending")).lower()
            status_payload: dict[str, Any] = submit_payload

            while status not in DOC_AI_TERMINAL_STATES:
                if time.monotonic() >= deadline:
                    raise SarvamAPIError(
                        f"Document AI job {job_id} timed out after {max_wait_seconds:.0f}s (last status: {status})",
                        endpoint=f"/doc-ai/v1/job/{job_id}/status",
                        response_body=status_payload,
                    )
                time.sleep(poll_interval)
                status_payload = self._request_json(
                    client,
                    "GET",
                    f"/doc-ai/v1/job/{job_id}/status",
                    headers=headers,
                )
                status = str(status_payload.get("status", "")).lower()

            if status not in DOC_AI_SUCCESS_STATES:
                raise SarvamAPIError(
                    f"Document AI job {job_id} ended with status '{status}': {status_payload}",
                    endpoint=f"/doc-ai/v1/job/{job_id}/status",
                    response_body=status_payload,
                )

            results_payload: dict[str, Any] = {}
            extracted_text = ""

            # Primary path: structured JSON blocks from /results
            try:
                results_payload = self._request_json(
                    client,
                    "GET",
                    f"/doc-ai/v1/job/{job_id}/results",
                    headers=headers,
                )
                extracted_text = _extract_text_from_doc_ai_results(results_payload)
            except SarvamAPIError:
                # Fall through to download-url fallback if /results is unavailable
                results_payload = {}

            # Fallback path: presigned ZIP archive from /download-url
            if not extracted_text:
                dl_payload = self._request_json(
                    client,
                    "GET",
                    f"/doc-ai/v1/job/{job_id}/download-url",
                    headers=headers,
                )
                presigned_url = dl_payload.get("url")
                if not presigned_url:
                    raise SarvamAPIError(
                        f"Document AI job {job_id} returned empty text and no download URL",
                        endpoint=f"/doc-ai/v1/job/{job_id}/download-url",
                        response_body=dl_payload,
                    )
                extra_headers = dl_payload.get("headers") or {}
                dl_resp = client.get(presigned_url, headers=extra_headers)
                if dl_resp.status_code >= 400:
                    raise SarvamAPIError(
                        f"Failed to download Document AI output ZIP ({dl_resp.status_code})",
                        status_code=dl_resp.status_code,
                        endpoint=presigned_url,
                    )
                if zipfile.is_zipfile(io.BytesIO(dl_resp.content)):
                    extracted_text = _extract_text_from_zip_bytes(dl_resp.content)
                else:
                    extracted_text = dl_resp.text.strip()

            result = {
                "job_id": job_id,
                "status": status,
                "text": extracted_text,
                "results": results_payload,
            }
            if use_cache:
                self._write_cache(
                    "doc_ai_parse",
                    cache_key,
                    result,
                    {
                        "filename": path.name,
                        "language": language,
                        "output_format": output_format,
                    },
                )
            return {**result, "cached": False}
        finally:
            if own_client:
                client.close()

    def chat_completion(
        self,
        messages: list[dict[str, str]],
        *,
        model: str = "sarvam-105b",
        temperature: float = 0.2,
        max_tokens: int = 4096,
        reasoning_effort: str | None = "low",
        use_cache: bool = True,
    ) -> dict[str, Any]:
        """Call Sarvam-105B chat completions (POST /v2/chat/completions) with disk caching."""
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if reasoning_effort is not None:
            payload["reasoning_effort"] = reasoning_effort

        cache_key = _sha256_json({"endpoint": "/v2/chat/completions", "payload": payload})
        if use_cache:
            cached = self._read_cache("chat_completions", cache_key)
            if cached is not None:
                return {**cached, "cached": True}

        headers = {**self._headers(), "Content-Type": "application/json"}
        own_client = self._external_client is None
        client = self._client_context()
        try:
            raw = self._request_json(
                client,
                "POST",
                "/v2/chat/completions",
                headers=headers,
                json=payload,
            )
        finally:
            if own_client:
                client.close()

        choices = raw.get("choices") or []
        if not choices or not isinstance(choices[0], dict):
            raise SarvamAPIError(
                f"Sarvam-105B returned no choices: {raw}",
                endpoint="/v2/chat/completions",
                response_body=raw,
            )
        message = choices[0].get("message") or {}
        content = message.get("content") or ""
        reasoning_content = message.get("reasoning_content")
        result = {
            "content": content,
            "reasoning_content": reasoning_content,
            "finish_reason": choices[0].get("finish_reason"),
            "usage": raw.get("usage"),
            "model": raw.get("model", model),
        }
        if use_cache:
            self._write_cache(
                "chat_completions",
                cache_key,
                result,
                {"model": model, "reasoning_effort": reasoning_effort, "max_tokens": max_tokens},
            )
        return {**result, "cached": False}
