"""Cached HTTP client for Sarvam AI APIs.

Covers all six Sarvam products used by ClueHunter:
1. Document AI Parse  (POST /doc-ai/v1/job/parse)
2. Saaras v4 STT      (POST /speech-to-text)
3. Sarvam-105B        (POST /v2/chat/completions)
4. Sarvam Prism       (POST /v2/systemone)
5. Sarvam Translate   (POST /translate)
6. Bulbul TTS         (POST /text-to-speech)
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import mimetypes
import os
import re
import subprocess
import threading
import time
import wave
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv

from app.languages import SPOKEN_VOICES, normalize_language_code

load_dotenv()

DEFAULT_BASE_URL = "https://api.sarvam.ai"
DEFAULT_CACHE_DIR = ".cache/sarvam"
DOC_AI_TERMINAL_STATES = {"completed", "partially_completed", "failed", "rejected"}
DOC_AI_SUCCESS_STATES = {"completed", "partially_completed"}
SAARAS_MAX_DURATION_SECONDS = 30.0
SAARAS_MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB safety cap
DOC_AI_MAX_FILE_BYTES = 15 * 1024 * 1024  # 15 MB safety cap
SUPPORTED_DOC_EXTENSIONS = {".png", ".jpg", ".jpeg", ".pdf"}
SUPPORTED_AUDIO_EXTENSIONS = {".wav", ".mp3", ".ogg", ".flac", ".m4a", ".aac", ".opus", ".webm"}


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


def probe_audio_duration_seconds(file_path: Path) -> float | None:
    """Return audio duration in seconds using pure-Python ``mutagen`` / ``wave``, falling back to ``ffprobe``.

    Avoids requiring ``ffmpeg`` inside slim Docker images while supporting WAV, MP3, OGG, Opus, M4A, and FLAC.
    """
    if file_path.suffix.lower() == ".wav":
        try:
            with wave.open(str(file_path), "rb") as wf:
                rate = wf.getframerate()
                frames = wf.getnframes()
                if rate > 0:
                    return frames / float(rate)
        except Exception:  # hostile headers also raise EOFError and struct.error
            pass

    try:
        from mutagen import File as MutagenFile  # type: ignore[import-untyped]

        audio = MutagenFile(str(file_path))
        if audio is not None and getattr(audio, "info", None) is not None:
            length = getattr(audio.info, "length", None)
            if isinstance(length, (int, float)):
                return float(length)
    except Exception:
        pass

    try:
        proc = subprocess.run(
            [
                "ffprobe",
                "-v",
                "error",
                "-show_entries",
                "format=duration",
                "-of",
                "default=noprint_wrappers=1:nokey=1",
                str(file_path),
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return float(proc.stdout.strip())
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return None


def _validate_upload_file(
    path: Path,
    *,
    kind: str,
    allowed_extensions: set[str],
    max_bytes: int,
) -> bytes:
    """Validate file existence, extension, non-emptiness, and max size before paid API upload."""
    if not path.is_file():
        raise FileNotFoundError(f"{kind} file not found: {path}")

    ext = path.suffix.lower()
    if ext not in allowed_extensions:
        raise ValueError(
            f"Unsupported {kind.lower()} extension '{ext or '(none)'}' for {path.name}. "
            f"Supported: {', '.join(sorted(allowed_extensions))}"
        )

    size = path.stat().st_size
    if size <= 0:
        raise ValueError(f"{kind} file is empty (0 bytes): {path.name}")
    if size > max_bytes:
        raise ValueError(
            f"{kind} file {path.name} is {size / (1024 * 1024):.1f} MB; "
            f"maximum allowed is {max_bytes / (1024 * 1024):.0f} MB."
        )
    return path.read_bytes()


_CLUE_IN_DESCRIPTION_RE = re.compile(r"\d{4}|@|[A-Za-z0-9-]\.[A-Za-z]{2}")


def _without_descriptions(blocks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop what Document AI says about an icon or photo, such as "This is a thumbs up sign": nobody wrote that.

    Kept when it holds a number, an address or a website, or when hardly any other text was found.
    """
    written = [b for b in blocks if b.get("layout_tag") != "image"]
    if sum(len(str(b.get("text") or "").split()) for b in written) < 8:
        return blocks
    return [b for b in blocks if b.get("layout_tag") != "image" or _CLUE_IN_DESCRIPTION_RE.search(str(b.get("text") or ""))]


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
                            _without_descriptions([b for b in blocks if isinstance(b, dict)]),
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


def _extract_doc_ai_confidence(results: dict[str, Any]) -> float | None:
    """Compute mean block confidence (0.0-1.0) from Document AI /results when reported."""
    scores: list[float] = []
    documents = results.get("documents")
    if isinstance(documents, list):
        for doc in documents:
            if not isinstance(doc, dict):
                continue
            for page in doc.get("pages") or []:
                if not isinstance(page, dict):
                    continue
                for block in page.get("blocks") or []:
                    if not isinstance(block, dict):
                        continue
                    conf = block.get("confidence")
                    if isinstance(conf, (int, float)) and 0.0 <= float(conf) <= 1.0:
                        scores.append(float(conf))
    if not scores:
        return None
    return round(sum(scores) / len(scores), 4)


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
    """Disk-cached REST client for Sarvam Document AI, Saaras v4, Sarvam-105B, Translate, and Bulbul."""

    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str | None = None,
        cache_dir: str | Path | None = None,
        timeout: float = 30.0,
        http_client: httpx.Client | None = None,
        use_cache: bool = True,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("SARVAM_API_KEY", "").strip()
        self.base_url = (base_url or os.getenv("SARVAM_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")
        self.cache_dir = Path(cache_dir or os.getenv("CLUEHUNTER_CACHE_DIR") or DEFAULT_CACHE_DIR)
        self.timeout = timeout
        self.use_cache = use_cache
        self._external_client = http_client
        self._pooled_client: httpx.Client | None = None
        self._client_lock = threading.Lock()

    def close(self) -> None:
        """Close the internal keep-alive HTTP connection pool if opened."""
        with self._client_lock:
            if self._pooled_client is not None:
                self._pooled_client.close()
                self._pooled_client = None

    def __enter__(self) -> SarvamClient:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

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
        with self._client_lock:
            if self._pooled_client is None or self._pooled_client.is_closed:
                self._pooled_client = httpx.Client(
                    timeout=self.timeout,
                    limits=httpx.Limits(max_connections=10, max_keepalive_connections=5),
                )
            return self._pooled_client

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
        poll_interval: float | None = None,
        max_wait_seconds: float = 90.0,
        use_cache: bool = True,
    ) -> dict[str, Any]:
        """Parse an image or PDF with Sarvam Document AI (POST /doc-ai/v1/job/parse).

        Uses adaptive polling (0.5s -> 0.75s -> 1.0s -> 1.5s) by default unless ``poll_interval``
        is explicitly specified.
        """
        path = Path(file_path)
        file_bytes = _validate_upload_file(
            path,
            kind="Document",
            allowed_extensions=SUPPORTED_DOC_EXTENSIONS,
            max_bytes=DOC_AI_MAX_FILE_BYTES,
        )

        norm_lang = normalize_language_code(language)
        content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        cache_key = _sha256_json(
            {
                "endpoint": "/doc-ai/v1/job/parse",
                "file_sha256": _sha256_bytes(file_bytes),
                "language": norm_lang,
                "output_format": output_format,
            }
        )

        effective_cache = self.use_cache and use_cache
        if effective_cache:
            cached = self._read_cache("doc_ai_parse", cache_key)
            if cached is not None:
                if "ocr_confidence" not in cached and isinstance(cached.get("results"), dict):
                    cached = {**cached, "ocr_confidence": _extract_doc_ai_confidence(cached["results"])}
                return {**cached, "cached": True}

        headers = self._headers()
        client = self._client_context()
        submit_payload = self._request_json(
            client,
            "POST",
            "/doc-ai/v1/job/parse",
            headers=headers,
            files={"file": (path.name, file_bytes, content_type)},
            data={"language": norm_lang, "output_format": output_format},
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
        adaptive_schedule = (0.5, 0.75, 1.0, 1.5)
        poll_step = 0

        while status not in DOC_AI_TERMINAL_STATES:
            if time.monotonic() >= deadline:
                raise SarvamAPIError(
                    f"Document AI job {job_id} timed out after {max_wait_seconds:.0f}s (last status: {status})",
                    endpoint=f"/doc-ai/v1/job/{job_id}/status",
                    response_body=status_payload,
                )
            sleep_for = (
                poll_interval
                if poll_interval is not None
                else adaptive_schedule[min(poll_step, len(adaptive_schedule) - 1)]
            )
            poll_step += 1
            if sleep_for > 0:
                time.sleep(sleep_for)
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

        try:
            results_payload = self._request_json(
                client,
                "GET",
                f"/doc-ai/v1/job/{job_id}/results",
                headers=headers,
            )
            extracted_text = _extract_text_from_doc_ai_results(results_payload)
        except SarvamAPIError:
            results_payload = {}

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
            "ocr_confidence": _extract_doc_ai_confidence(results_payload),
            "results": results_payload,
        }
        if effective_cache:
            self._write_cache(
                "doc_ai_parse",
                cache_key,
                result,
                {
                    "filename": path.name,
                    "language": norm_lang,
                    "output_format": output_format,
                },
            )
        return {**result, "cached": False}

    def transcribe_audio(
        self,
        file_path: str | Path,
        *,
        language_code: str = "unknown",
        model: str = "saaras:v4",
        mode: str = "transcribe",
        max_duration_seconds: float = SAARAS_MAX_DURATION_SECONDS,
        use_cache: bool = True,
    ) -> dict[str, Any]:
        """Transcribe a short call recording (<= 30s) via Sarvam Saaras v4 (POST /speech-to-text)."""
        path = Path(file_path)
        file_bytes = _validate_upload_file(
            path,
            kind="Audio",
            allowed_extensions=SUPPORTED_AUDIO_EXTENSIONS,
            max_bytes=SAARAS_MAX_FILE_BYTES,
        )

        duration = probe_audio_duration_seconds(path)
        if path.suffix.lower() == ".wav" and duration is None:
            raise ValueError(f"Audio file {path.name} is not a readable WAV stream.")
        if duration is not None:
            if duration <= 0.0:
                raise ValueError(f"Audio clip {path.name} has zero duration (0.0s).")
            if duration > max_duration_seconds:
                raise ValueError(
                    f"Audio clip {path.name} is {duration:.1f}s long; Saaras REST accepts at most "
                    f"{max_duration_seconds:.0f}s per request."
                )

        norm_lang = (
            "unknown"
            if language_code.strip().lower() in {"", "unknown", "auto"}
            else normalize_language_code(language_code)
        )
        content_type = mimetypes.guess_type(path.name)[0] or "audio/wav"

        cache_key = _sha256_json(
            {
                "endpoint": "/speech-to-text",
                "file_sha256": _sha256_bytes(file_bytes),
                "model": model,
                "mode": mode,
                "language_code": norm_lang,
            }
        )
        effective_cache = self.use_cache and use_cache
        if effective_cache:
            cached = self._read_cache("speech_to_text", cache_key)
            if cached is not None:
                return {**cached, "cached": True}

        headers = self._headers()
        form_data: dict[str, str] = {
            "model": model,
            "mode": mode,
            "language_code": norm_lang,
        }

        client = self._client_context()
        raw = self._request_json(
            client,
            "POST",
            "/speech-to-text",
            headers=headers,
            files={"file": (path.name, file_bytes, content_type)},
            data=form_data,
        )

        transcript = str(raw.get("transcript") or "").strip()
        detected_lang = str(raw.get("language_code") or (norm_lang if norm_lang != "unknown" else "hi-IN"))
        result = {
            "request_id": raw.get("request_id"),
            "transcript": transcript,
            "empty_transcript": not bool(transcript),
            "language_code": detected_lang,
            "language_probability": raw.get("language_probability"),
            "duration_seconds": duration,
            "model": model,
            "mode": mode,
        }
        if effective_cache:
            self._write_cache(
                "speech_to_text",
                cache_key,
                result,
                {"filename": path.name, "language_code": norm_lang, "model": model, "mode": mode},
            )
        return {**result, "cached": False}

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
        effective_cache = self.use_cache and use_cache
        if effective_cache:
            cached = self._read_cache("chat_completions", cache_key)
            if cached is not None:
                return {**cached, "cached": True}

        headers = {**self._headers(), "Content-Type": "application/json"}
        client = self._client_context()
        raw = self._request_json(
            client,
            "POST",
            "/v2/chat/completions",
            headers=headers,
            json=payload,
        )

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
        if effective_cache:
            self._write_cache(
                "chat_completions",
                cache_key,
                result,
                {"model": model, "reasoning_effort": reasoning_effort, "max_tokens": max_tokens},
            )
        return {**result, "cached": False}

    def decide(self, state: dict[str, Any], questions: dict[str, Any], *, model: str = "sarvam-prism") -> dict[str, Any]:
        """Ask a decision model typed questions about ``state`` (POST /v2/systemone). Returns the answers by question."""
        raw = self._request_json(
            self._client_context(),
            "POST",
            "/v2/systemone",
            headers={**self._headers(), "Content-Type": "application/json"},
            json={"model": model, "state": state, "questions": questions},
            timeout=10.0,
        )
        answers = raw.get("answers")
        return answers if isinstance(answers, dict) else {}

    def _translate_cache_key(
        self,
        cleaned_text: str,
        *,
        norm_source: str,
        norm_target: str,
        model: str,
        mode: str,
    ) -> str:
        payload = {
            "input": cleaned_text,
            "source_language_code": norm_source,
            "target_language_code": norm_target,
            "model": model,
            "mode": mode,
        }
        return _sha256_json({"endpoint": "/translate", "payload": payload})

    def has_cached_translation(
        self,
        text: str,
        *,
        target_language_code: str,
        source_language_code: str = "en-IN",
        model: str = "sarvam-translate:v1",
        mode: str = "formal",
    ) -> bool:
        """Return True if a translation for ``text`` is already in the local disk cache."""
        if not self.use_cache or not text.strip():
            return False
        norm_target = normalize_language_code(target_language_code)
        norm_source = (
            "auto"
            if source_language_code.strip().lower() == "auto"
            else normalize_language_code(source_language_code)
        )
        if norm_source == norm_target:
            return True
        key = self._translate_cache_key(
            text.strip(), norm_source=norm_source, norm_target=norm_target, model=model, mode=mode
        )
        return self._read_cache("translate", key) is not None

    def translate_text(
        self,
        text: str,
        *,
        target_language_code: str,
        source_language_code: str = "en-IN",
        model: str = "sarvam-translate:v1",
        mode: str = "formal",
        use_cache: bool = True,
    ) -> dict[str, Any]:
        """Translate final campaign warnings via Sarvam Translate (POST /translate)."""
        cleaned = text.strip()
        if not cleaned:
            raise ValueError("Cannot translate empty text")

        norm_target = normalize_language_code(target_language_code)
        norm_source = (
            "auto"
            if source_language_code.strip().lower() == "auto"
            else normalize_language_code(source_language_code)
        )
        if norm_source == norm_target:
            return {
                "translated_text": cleaned,
                "source_language_code": norm_source,
                "target_language_code": norm_target,
                "model": model,
                "cached": True,
            }

        payload = {
            "input": cleaned,
            "source_language_code": norm_source,
            "target_language_code": norm_target,
            "model": model,
            "mode": mode,
        }
        cache_key = self._translate_cache_key(
            cleaned, norm_source=norm_source, norm_target=norm_target, model=model, mode=mode
        )
        effective_cache = self.use_cache and use_cache
        if effective_cache:
            cached = self._read_cache("translate", cache_key)
            if cached is not None:
                return {**cached, "cached": True}

        headers = {**self._headers(), "Content-Type": "application/json"}
        client = self._client_context()
        raw = self._request_json(
            client,
            "POST",
            "/translate",
            headers=headers,
            json=payload,
        )

        translated = str(raw.get("translated_text") or "").strip()
        if not translated:
            raise SarvamAPIError(
                f"Sarvam Translate returned empty translated_text: {raw}",
                endpoint="/translate",
                response_body=raw,
            )
        result = {
            "request_id": raw.get("request_id"),
            "translated_text": translated,
            "source_language_code": raw.get("source_language_code", norm_source),
            "target_language_code": norm_target,
            "model": model,
        }
        if effective_cache:
            self._write_cache(
                "translate",
                cache_key,
                result,
                {"source_language_code": norm_source, "target_language_code": norm_target, "model": model},
            )
        return {**result, "cached": False}

    def has_cached_speech(
        self,
        text: str,
        *,
        language_code: str = "hi-IN",
        model: str = "bulbul:v4-flash",
        speaker: str | None = None,
        pace: float = 1.0,
        speech_sample_rate: int = 16000,
        output_audio_codec: str = "wav",
    ) -> bool:
        """Return True if a Bulbul TTS audio payload is already present in local disk cache."""
        if not self.use_cache or not text.strip():
            return False
        norm_lang = normalize_language_code(language_code)
        payload = {
            "text": text.strip(),
            "language_code": norm_lang,
            "model": model,
            "speaker": speaker or SPOKEN_VOICES[norm_lang],
            "pace": pace,
            "speech_sample_rate": speech_sample_rate,
            "output_audio_codec": output_audio_codec,
        }
        cache_key = _sha256_json({"endpoint": "/text-to-speech", "payload": payload})
        cached = self._read_cache("text_to_speech", cache_key)
        return bool(cached and cached.get("audio_base64"))

    def synthesize_speech(
        self,
        text: str,
        *,
        language_code: str = "hi-IN",
        model: str = "bulbul:v4-flash",
        speaker: str | None = None,
        pace: float = 1.0,
        speech_sample_rate: int = 16000,
        output_audio_codec: str = "wav",
        use_cache: bool = True,
    ) -> dict[str, Any]:
        """Generate spoken audio via Sarvam Bulbul TTS (POST /text-to-speech), in the language's own voice by default."""
        cleaned = text.strip()
        if not cleaned:
            raise ValueError("Cannot synthesize empty text")

        norm_lang = normalize_language_code(language_code)
        speaker = speaker or SPOKEN_VOICES[norm_lang]
        payload: dict[str, Any] = {
            "text": cleaned,
            "language_code": norm_lang,
            "model": model,
            "speaker": speaker,
            "pace": pace,
            "speech_sample_rate": speech_sample_rate,
            "output_audio_codec": output_audio_codec,
        }
        cache_key = _sha256_json({"endpoint": "/text-to-speech", "payload": payload})
        effective_cache = self.use_cache and use_cache
        if effective_cache:
            cached = self._read_cache("text_to_speech", cache_key)
            if cached is not None and cached.get("audio_base64"):
                return {
                    **cached,
                    "audio_bytes": base64.b64decode(cached["audio_base64"]),
                    "cached": True,
                }

        headers = {**self._headers(), "Content-Type": "application/json"}
        client = self._client_context()
        raw = self._request_json(
            client,
            "POST",
            "/text-to-speech",
            headers=headers,
            json=payload,
        )

        audios = raw.get("audios") or []
        if not audios or not isinstance(audios[0], str):
            raise SarvamAPIError(
                f"Bulbul TTS returned no audio payload: {raw}",
                endpoint="/text-to-speech",
                response_body=raw,
            )
        audio_b64 = audios[0]
        audio_bytes = base64.b64decode(audio_b64)
        cache_record = {
            "request_id": raw.get("request_id"),
            "language_code": norm_lang,
            "model": model,
            "speaker": speaker,
            "codec": output_audio_codec,
            "audio_base64": audio_b64,
        }
        if effective_cache:
            self._write_cache(
                "text_to_speech",
                cache_key,
                cache_record,
                {"language_code": norm_lang, "model": model, "speaker": speaker},
            )
        return {**cache_record, "audio_bytes": audio_bytes, "cached": False}
