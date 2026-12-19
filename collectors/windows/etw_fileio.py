"""Process-aware Windows file events from Microsoft-Windows-Kernel-File ETW.

The ETW event header supplies the originating PID. FileKey/FileObject values
are correlated with name events; paths are never inferred from timing.
"""
from __future__ import annotations

import ctypes
import fnmatch
import os
import uuid
from pathlib import Path

from nativerelay.model import Event, EventType, Process, Resource

KERNEL_FILE_PROVIDER = "{edd08927-9cc4-4e65-b970-c2560fb5c289}"
KERNEL_FILE_KEYWORDS = 0x1FF0
KERNEL_FILE_EVENT_IDS = (10, 11, 12, 14, 16, 26, 27, 29, 30)


def _as_key(value):
    if value is None:
        return None
    if isinstance(value, int):
        return value
    value = str(value).strip()
    try:
        return int(value, 0)
    except ValueError:
        try:
            return int(value, 10)
        except ValueError:
            return value.casefold()


def normalize_kernel_file_path(value: str, device_map: dict[str, str]) -> str | None:
    """Convert ETW NT device paths to drive paths without guessing unmapped paths."""
    if not value:
        return None
    path = str(value)
    if os.name != "nt" and os.path.isabs(path):
        return path
    path = path.replace("/", "\\")
    if path.startswith("\\??\\UNC\\"):
        return "\\\\" + path[8:]
    if path.startswith("\\Device\\Mup\\"):
        return "\\\\" + path[len("\\Device\\Mup\\"):]
    for prefix in ("\\??\\", "\\\\?\\"):
        if path.startswith(prefix):
            path = path[len(prefix):]
            break
    lowered = path.casefold()
    for device, drive in sorted(device_map.items(), key=lambda item: len(item[0]), reverse=True):
        prefix = device.rstrip("\\")
        if lowered == prefix.casefold():
            return drive
        if lowered.startswith(prefix.casefold() + "\\"):
            return drive.rstrip("\\") + path[len(prefix):]
    if len(path) >= 3 and path[1:3] == ":\\":
        return path
    if os.name != "nt" and os.path.isabs(path):
        return path
    return None



def decode_kernel_file_payload(event_id: int, version: int, header_flags: int, payload: bytes) -> dict:
    """Decode only the fixed Kernel-File fields needed for path correlation.

    This deliberately avoids TDH map expansion: some Kernel-File analytic
    events expose expensive/unstable event maps. Raw ETW payload layouts are
    versioned and documented by the provider manifest.
    """
    pointer_size = 4 if header_flags & 0x20 else 8

    def pointer(offset):
        end = offset + pointer_size
        if offset < 0 or end > len(payload):
            raise ValueError(f"truncated Kernel-File pointer at offset {offset}")
        return int.from_bytes(payload[offset:end], "little")

    def uint32(offset):
        end = offset + 4
        if offset < 0 or end > len(payload):
            raise ValueError(f"truncated Kernel-File uint32 at offset {offset}")
        return int.from_bytes(payload[offset:end], "little")

    def wide_string(offset):
        if offset < 0 or offset > len(payload):
            raise ValueError(f"truncated Kernel-File string at offset {offset}")
        raw = payload[offset:]
        if len(raw) % 2:
            raw = raw[:-1]
        return raw.decode("utf-16le", errors="replace").split("\x00", 1)[0]

    p = pointer_size
    if event_id in (10, 11):
        return {"FileKey": pointer(0), "FileName": wide_string(p)}
    if event_id == 12:
        if version >= 1:
            return {
                "FileObject": pointer(p),
                "IssuingThreadId": uint32(2 * p),
                "FileName": wide_string(2 * p + 16),
            }
        return {
            "FileObject": pointer(2 * p),
            "IssuingThreadId": pointer(p),
            "FileName": wide_string(3 * p + 12),
        }
    if event_id == 14:
        if version >= 1:
            return {"FileObject": pointer(p), "FileKey": pointer(2 * p)}
        return {"FileObject": pointer(2 * p), "FileKey": pointer(3 * p)}
    if event_id == 16:
        if version >= 1:
            return {
                "FileObject": pointer(8 + p),
                "FileKey": pointer(8 + 2 * p),
                "IssuingThreadId": uint32(8 + 3 * p),
            }
        return {
            "FileObject": pointer(8 + 2 * p),
            "FileKey": pointer(8 + 3 * p),
            "IssuingThreadId": pointer(8 + p),
        }
    if event_id == 29:
        if version >= 1:
            return {
                "FileObject": pointer(p), "FileKey": pointer(2 * p),
                "IssuingThreadId": uint32(4 * p),
                "InfoClass": uint32(4 * p + 4),
            }
        return {
            "FileObject": pointer(2 * p), "FileKey": pointer(3 * p),
            "IssuingThreadId": pointer(p),
            "InfoClass": uint32(5 * p),
        }
    if event_id in (26, 27):
        if version >= 1:
            return {
                "FileObject": pointer(p), "FileKey": pointer(2 * p),
                "IssuingThreadId": uint32(4 * p),
                "FilePath": wide_string(4 * p + 8),
            }
        return {
            "FileObject": pointer(2 * p), "FileKey": pointer(3 * p),
            "IssuingThreadId": pointer(p),
            "FilePath": wide_string(5 * p + 4),
        }
    if event_id == 30:
        if version >= 1:
            return {
                "FileObject": pointer(p),
                "IssuingThreadId": uint32(2 * p),
                "FileName": wide_string(2 * p + 16),
            }
        return {
            "FileObject": pointer(2 * p),
            "IssuingThreadId": pointer(p),
            "FileName": wide_string(3 * p + 12),
        }
    return {}


def _canonicalize_path(path: str) -> str:
    """Resolve Windows 8.3 aliases while retaining a usable path for deleted files."""
    if os.name != "nt":
        return os.path.abspath(path)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_long = kernel32.GetLongPathNameW
    get_long.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint]
    get_long.restype = ctypes.c_uint
    buffer = ctypes.create_unicode_buffer(32768)
    length = get_long(path, buffer, len(buffer))
    if length:
        if length >= len(buffer):
            buffer = ctypes.create_unicode_buffer(length + 1)
            length = get_long(path, buffer, len(buffer))
        if length:
            return buffer.value
    parent = os.path.dirname(path)
    if parent and parent != path:
        long_parent = _canonicalize_path(parent)
        if os.path.normcase(long_parent) != os.path.normcase(parent):
            return os.path.join(long_parent, os.path.basename(path))
    return os.path.abspath(path)



def _short_path(path: str) -> str | None:
    if os.name != "nt":
        return None
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_short = kernel32.GetShortPathNameW
    get_short.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint]
    get_short.restype = ctypes.c_uint
    buffer = ctypes.create_unicode_buffer(32768)
    length = get_short(path, buffer, len(buffer))
    if not length:
        return None
    if length >= len(buffer):
        buffer = ctypes.create_unicode_buffer(length + 1)
        length = get_short(path, buffer, len(buffer))
    return buffer.value if length else None


def _is_within(path: str, scope: str) -> bool:
    try:
        return os.path.commonpath((scope, path)) == scope
    except ValueError:
        return False


def _query_dos_device_map() -> dict[str, str]:
    if os.name != "nt":
        return {}
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    query = kernel32.QueryDosDeviceW
    query.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint]
    query.restype = ctypes.c_uint
    result = {}
    for code in range(ord("A"), ord("Z") + 1):
        drive = chr(code) + ":"
        buffer = ctypes.create_unicode_buffer(32768)
        if query(drive, buffer, len(buffer)):
            device = buffer.value
            if device:
                result[device] = drive + "\\"
    return result


class KernelFileEventDecoder:
    """Normalizes decoded Kernel-File ETW records and correlates file identities."""

    def __init__(self, collector, *, device_map=None):
        self.collector = collector
        self.device_map = dict(device_map if device_map is not None else _query_dos_device_map())
        path_filter = collector._path_filter
        self.scope = os.path.normcase(_canonicalize_path(path_filter.scope))
        self.scope_aliases = {self.scope, os.path.normcase(os.path.abspath(path_filter.scope))}
        short_scope = _short_path(path_filter.scope)
        if short_scope:
            self.scope_aliases.add(os.path.normcase(os.path.abspath(short_scope)))
        self.internal_paths = {
            os.path.normcase(_canonicalize_path(path)) for path in collector._internal_paths
        }
        # FileKey and FileObject are distinct identity domains. Keep their
        # path indexes separate so an equal numeric pointer cannot overwrite
        # an unrelated open-file mapping.
        self.file_key_paths: dict[object, str] = {}
        self.file_object_paths: dict[object, str] = {}
        self.pending_renames: set[object] = set()
        self.stats = {
            "events": {}, "versions": {}, "unresolved": 0, "out_of_scope": 0,
            "emitted": {}, "out_of_scope_samples": [],
            "name_samples": [], "write_samples": [],
            "scope_name_events": {}, "scope_name_samples": [],
            "scope_write_events": {}, "scope_write_samples": [],
        }
        collector.health["etw_stats"] = self.stats

    def _is_scope_path(self, path):
        if not path:
            return False
        normalized = os.path.normcase(os.path.abspath(_canonicalize_path(path)))
        return any(_is_within(normalized, alias) for alias in self.scope_aliases)

    def _record_scope_sample(self, bucket, event_id, sample):
        counts = self.stats[bucket + "_events"]
        key = str(int(event_id))
        counts[key] = counts.get(key, 0) + 1
        samples = self.stats[bucket + "_samples"]
        if len(samples) < 32:
            samples.append(sample)

    def handle(self, event_id: int, record: dict) -> None:
        self.stats["events"][event_id] = self.stats["events"].get(event_id, 0) + 1
        header = record.get("EventHeader") or {}
        pid = int(header.get("ProcessId") or 0)
        if event_id in (10, 12):
            raw_path = record.get("FileName") or record.get("OpenPath")
            path = self._resolve(raw_path)
            samples = self.stats["name_samples"]
            sample = {
                "event_id": int(event_id), "pid": pid,
                "raw_path": str(raw_path) if raw_path else None,
                "resolved_path": path,
                "file_key": str(record.get("FileKey")) if record.get("FileKey") is not None else None,
                "file_object": str(record.get("FileObject")) if record.get("FileObject") is not None else None,
            }
            if len(samples) < 24:
                samples.append(sample)
            if self._is_scope_path(path):
                self._record_scope_sample("scope_name", event_id, sample)
            if path:
                if event_id == 10:
                    # NameCreate/NameDelete use FileKey in this provider's manifest.
                    file_key = _as_key(record.get("FileKey"))
                    previous_path = (
                        self.file_key_paths.get(file_key)
                        if file_key is not None else None
                    )
                    if (file_key is not None and file_key in self.pending_renames
                            and previous_path
                            and os.path.normcase(previous_path) != os.path.normcase(path)):
                        self._emit(EventType.FILE_RENAMED, pid, path, event_id)
                        self.pending_renames.discard(file_key)
                    if file_key is not None:
                        self.file_key_paths[file_key] = path
                else:
                    # Create events identify the opened object, not the FileKey.
                    file_object = _as_key(record.get("FileObject"))
                    if file_object is not None:
                        self.file_object_paths[file_object] = path
                if (len(self.file_key_paths) + len(self.file_object_paths)) > 100000:
                    if self.file_key_paths:
                        self.file_key_paths.pop(next(iter(self.file_key_paths)))
                    elif self.file_object_paths:
                        self.file_object_paths.pop(next(iter(self.file_object_paths)))
            return
        if event_id == 11:
            self._forget(record.get("FileKey"), self.file_key_paths)
            return
        if event_id == 14:
            self._forget(record.get("FileKey"), self.file_key_paths)
            self._forget(record.get("FileObject"), self.file_object_paths)
            key = _as_key(record.get("FileKey"))
            if key is not None:
                self.pending_renames.discard(key)
            return
        if event_id == 29:
            key = _as_key(record.get("FileKey"))
            if key is not None and key in self.file_key_paths:
                self.pending_renames.add(key)
            return
        if event_id == 16:
            # Kernel-File writes may be attributed to System (PID 4).
            # Use the issuing thread to recover the originating process.
            if pid == 4:
                pid = self._write_actor_pid(record.get("IssuingThreadId"))
            path = None
            matched_key = None
            file_key = _as_key(record.get("FileKey"))
            file_object = _as_key(record.get("FileObject"))
            if file_key is not None and file_key in self.file_key_paths:
                path = self.file_key_paths[file_key]
                matched_key = file_key
            elif file_object is not None and file_object in self.file_object_paths:
                path = self.file_object_paths[file_object]
                matched_key = file_object
            samples = self.stats["write_samples"]
            sample = {
                "event_id": 16, "pid": pid,
                "header_pid": int(header.get("ProcessId") or 0),
                "issuing_thread_id": record.get("IssuingThreadId"),
                "file_key": str(record.get("FileKey")) if record.get("FileKey") is not None else None,
                "file_object": str(record.get("FileObject")) if record.get("FileObject") is not None else None,
                "matched_key": str(matched_key) if matched_key is not None else None,
                "resolved_path": path,
            }
            if len(samples) < 24:
                samples.append(sample)
            if self._is_scope_path(path):
                self._record_scope_sample("scope_write", event_id, sample)
            if path:
                self._emit(EventType.FILE_MODIFIED, pid, path, event_id)
            return
        if event_id == 26:
            if pid == 4:
                pid = self._write_actor_pid(record.get("IssuingThreadId"))
            self._emit(EventType.FILE_DELETED, pid, record.get("FilePath"), event_id)
            return
        if event_id == 27:
            if pid == 4:
                pid = self._write_actor_pid(record.get("IssuingThreadId"))
            self._emit(EventType.FILE_RENAMED, pid, record.get("FilePath"), event_id)
            return
        if event_id == 30:
            # CreateNewFile carries the first name and FileObject for a newly
            # created file. Writes can follow before a NameCreate/FileKey
            # record is observed, so seed the FileObject index here as well.
            path = self._resolve(record.get("FileName"))
            if self._is_scope_path(path):
                self._record_scope_sample("scope_name", event_id, {
                    "event_id": int(event_id), "pid": pid,
                    "raw_path": record.get("FileName"), "resolved_path": path,
                    "file_key": str(record.get("FileKey")) if record.get("FileKey") is not None else None,
                    "file_object": str(record.get("FileObject")) if record.get("FileObject") is not None else None,
                })
            file_object = _as_key(record.get("FileObject"))
            if path and file_object is not None:
                self.file_object_paths[file_object] = path
            if pid == 4:
                pid = self._write_actor_pid(record.get("IssuingThreadId"))
            self._emit(EventType.FILE_CREATED, pid, path, event_id)

    def _write_actor_pid(self, raw_thread_id):
        try:
            thread_id = int(raw_thread_id or 0)
        except (TypeError, ValueError):
            return 0
        if thread_id <= 0:
            return 0
        # Thread IDs can be reused. Resolve the live thread for this event
        # instead of retaining a PID mapping beyond the thread's lifetime.
        return int(self._resolve_thread_pid(thread_id) or 0)

    @staticmethod
    def _resolve_thread_pid(thread_id):
        if os.name != "nt":
            return None
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        open_thread = kernel32.OpenThread
        open_thread.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        open_thread.restype = ctypes.c_void_p
        get_pid = kernel32.GetProcessIdOfThread
        get_pid.argtypes = [ctypes.c_void_p]
        get_pid.restype = ctypes.c_uint32
        close_handle = kernel32.CloseHandle
        close_handle.argtypes = [ctypes.c_void_p]
        close_handle.restype = ctypes.c_int
        handle = open_thread(0x0800, 0, thread_id)
        if not handle:
            return None
        try:
            return int(get_pid(handle) or 0) or None
        finally:
            close_handle(handle)

    @staticmethod
    def _forget(raw_key, mapping):
        key = _as_key(raw_key)
        if key is not None:
            mapping.pop(key, None)

    def _resolve(self, raw_path):
        return normalize_kernel_file_path(raw_path, self.device_map)

    def _emit(self, event_type, pid, raw_path, event_id):
        if pid <= 0:
            return
        path = self._resolve(raw_path) if raw_path else None
        if not path:
            self.stats["unresolved"] += 1
            return
        # Canonicalize before checking scope. A raw ETW path may use an 8.3
        # alias while the collector scope is stored in its long form (or vice
        # versa). Checking once against aliases and then again against only
        # the canonical scope can reject a path that was already accepted.
        path = _canonicalize_path(path)
        normalized = os.path.normcase(os.path.abspath(path))
        matched_scope = next(
            (alias for alias in sorted(self.scope_aliases, key=len, reverse=True)
             if _is_within(normalized, alias)),
            None,
        )
        if matched_scope is None:
            self.stats["out_of_scope"] += 1
            # Keep only a small bounded sample so CI/runtime health can reveal
            # path-translation and scope mismatches without flooding output.
            samples = self.stats["out_of_scope_samples"]
            if len(samples) < 12:
                samples.append({
                    "event_id": int(event_id),
                    "pid": int(pid),
                    "resolved_path": path,
                    "normalized_path": normalized,
                    "scope": self.scope,
                    "scope_aliases": sorted(self.scope_aliases),
                })
            return
        collector = self.collector
        if not collector.include_self_events and normalized in self.internal_paths:
            return
        candidate = Path(path)
        path_filter = collector._path_filter
        full_path = os.fspath(candidate)
        name = os.path.basename(full_path)
        if path_filter.include_patterns and not any(
            fnmatch.fnmatch(full_path, pattern) or fnmatch.fnmatch(name, pattern)
            for pattern in path_filter.include_patterns
        ):
            return
        if any(
            fnmatch.fnmatch(full_path, pattern) or fnmatch.fnmatch(name, pattern)
            for pattern in path_filter.exclude_patterns
        ):
            return
        if not collector.recursive and os.path.normcase(os.path.dirname(normalized)) != self.scope:
            return
        # Keep ETW's event-header PID attached only to the ETW observation.
        # The directory watcher may suppress a later duplicate, but its own
        # PID 0 notification is never enriched by temporal/path guessing.
        published = collector._publish(
            Event(
                event_type, collector.platform, collector.name,
                Process(pid=pid), Resource("file", str(candidate)),
                metadata={"observedBy": "kernel_etw", "providerEventId": int(event_id)},
            ),
            etw_file_key=(event_type, normalized),
        )
        if published:
            self.stats["emitted"][event_type.value] = self.stats["emitted"].get(event_type.value, 0) + 1


class WindowsKernelFileIoSource:
    """Owns one real-time ETW session for the Windows Kernel-File provider."""

    def __init__(self, collector):
        self.collector = collector
        self.decoder = KernelFileEventDecoder(collector)
        self.trace = None

    def start(self):
        if os.name != "nt":
            raise OSError("Kernel-File ETW is available only on Windows")
        from nativerelay._vendor.pywintrace.etw import ETW, GUID, ProviderInfo
        from nativerelay._vendor.pywintrace.etw.common import RETURN_RAW_DATA_ONLY

        provider = ProviderInfo(
            "Microsoft-Windows-Kernel-File",
            GUID(KERNEL_FILE_PROVIDER),
            level=5,
            any_keywords=KERNEL_FILE_KEYWORDS,
        )
        self.trace = ETW(
            session_name=f"NativeRelay-FileIO-{os.getpid()}-{uuid.uuid4().hex[:10]}",
            providers=[provider],
            event_callback=self._on_event,
            event_id_filters=list(KERNEL_FILE_EVENT_IDS),
            ignore_exists_error=False,
            callback_data_flag=RETURN_RAW_DATA_ONLY,
        )
        try:
            self.trace.start()
            consumer = getattr(self.trace, "consumer", None)
            ready = getattr(consumer, "process_ready", None)
            if ready is not None and not ready.wait(timeout=5):
                raise TimeoutError("Kernel-File ETW consumer did not enter ProcessTrace")
        except Exception:
            self.stop()
            raise

    def _on_event(self, item):
        try:
            event_id, record = item
            header = record.get("EventHeader") or {}
            descriptor = header.get("EventDescriptor") or {}
            raw_payload = record.get("UserData")
            version = int(descriptor.get("Version") or 0)
            versions = self.decoder.stats["versions"]
            version_key = f"{int(event_id)}:{version}"
            versions[version_key] = versions.get(version_key, 0) + 1
            if isinstance(raw_payload, (bytes, bytearray)):
                record.update(decode_kernel_file_payload(
                    int(event_id), version,
                    int(header.get("Flags") or 0), bytes(raw_payload),
                ))
            self.decoder.handle(int(event_id), record)
        except Exception as exc:
            self.collector.health["errors"].append(f"Kernel-File ETW event decode: {exc}")

    def stop(self):
        trace = self.trace
        self.trace = None
        if trace is None:
            return
        provider = getattr(trace, "provider", None)
        consumer = getattr(trace, "consumer", None)
        thread = getattr(consumer, "process_thread", None) if consumer is not None else None
        try:
            if consumer is not None:
                consumer.end_capture.set()
                handle = getattr(consumer, "trace_handle", None)
                if handle is not None:
                    from nativerelay._vendor.pywintrace.etw import etw as etw_api
                    handle_value = getattr(handle, "value", handle)
                    if handle_value != etw_api.et.INVALID_PROCESSTRACE_HANDLE:
                        etw_api.et.CloseTrace(handle)
                if thread is not None:
                    thread.join(timeout=5)
        finally:
            if provider is not None:
                provider.stop()
            trace.running = False
        if thread is not None and thread.is_alive():
            raise TimeoutError("Kernel-File ETW consumer did not stop within five seconds")
