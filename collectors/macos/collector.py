"""macOS filesystem event collector using Apple's FSEvents API.

FSEvents provides recursive path-based change notifications. It does not
provide actor PID attribution or file-open events. Process lifecycle events
remain explicitly unsupported until NativeRelay ships an entitled Endpoint
Security client.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import errno
import fnmatch
import os
import platform
import threading
from dataclasses import replace
from pathlib import Path
from typing import Callable

from nativerelay.collector import Collector
from nativerelay.model import Capability, CollectorStatus, Event, EventType, Process, Resource
from nativerelay.stream import EventStream

# FSEventStreamCreateFlags
FSEVENT_STREAM_NO_DEFER = 0x00000002
FSEVENT_STREAM_FILE_EVENTS = 0x00000010

# FSEventStreamEventFlags
FSEVENT_MUST_SCAN_SUBDIRS = 0x00000001
FSEVENT_USER_DROPPED = 0x00000002
FSEVENT_KERNEL_DROPPED = 0x00000004
FSEVENT_IDS_WRAPPED = 0x00000008
FSEVENT_ROOT_CHANGED = 0x00000020
FSEVENT_ITEM_CREATED = 0x00000100
FSEVENT_ITEM_REMOVED = 0x00000200
FSEVENT_ITEM_INODE_META_MOD = 0x00000400
FSEVENT_ITEM_RENAMED = 0x00000800
FSEVENT_ITEM_MODIFIED = 0x00001000
FSEVENT_ITEM_FINDER_INFO_MOD = 0x00002000
FSEVENT_ITEM_CHANGE_OWNER = 0x00004000
FSEVENT_ITEM_XATTR_MOD = 0x00008000
FSEVENT_ITEM_IS_FILE = 0x00010000
FSEVENT_ITEM_IS_DIR = 0x00020000
FSEVENT_ITEM_IS_SYMLINK = 0x00040000

FSEVENT_LOSS_FLAGS = (
    FSEVENT_MUST_SCAN_SUBDIRS | FSEVENT_USER_DROPPED |
    FSEVENT_KERNEL_DROPPED | FSEVENT_IDS_WRAPPED
)
FSEVENT_MODIFY_FLAGS = (
    FSEVENT_ITEM_MODIFIED | FSEVENT_ITEM_INODE_META_MOD |
    FSEVENT_ITEM_FINDER_INFO_MOD | FSEVENT_ITEM_CHANGE_OWNER |
    FSEVENT_ITEM_XATTR_MOD
)

# FSEvents returns a C array of UTF-8 paths unless UseCFTypes is requested.
_FSEVENT_CALLBACK = ctypes.CFUNCTYPE(
    None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_char_p), ctypes.POINTER(ctypes.c_uint32),
    ctypes.POINTER(ctypes.c_uint64),
)


class _FSEventsSource:
    """Small ctypes binding around CoreServices FSEvents and CoreFoundation."""

    def __init__(self):
        if platform.system() != "Darwin":
            raise OSError("FSEvents is available only on macOS")
        core_services = ctypes.util.find_library("CoreServices") or (
            "/System/Library/Frameworks/CoreServices.framework/CoreServices"
        )
        core_foundation = ctypes.util.find_library("CoreFoundation") or (
            "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
        )
        self._fsevents = ctypes.CDLL(core_services)
        self._cf = ctypes.CDLL(core_foundation)
        self._configure_functions()
        self._stream = None
        self._paths = None
        self._path_string = None
        self._mode = None
        self._run_loop = None
        self._thread = None
        self._ready = threading.Event()
        self._stop_requested = threading.Event()
        self._error = None
        self._started = False
        self._consumer = None
        self._callback = _FSEVENT_CALLBACK(self._dispatch)

    def _configure_functions(self):
        cf = self._cf
        cf.CFStringCreateWithCString.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32,
        ]
        cf.CFStringCreateWithCString.restype = ctypes.c_void_p
        cf.CFArrayCreate.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_long, ctypes.c_void_p,
        ]
        cf.CFArrayCreate.restype = ctypes.c_void_p
        cf.CFRelease.argtypes = [ctypes.c_void_p]
        cf.CFRelease.restype = None
        cf.CFRunLoopGetCurrent.argtypes = []
        cf.CFRunLoopGetCurrent.restype = ctypes.c_void_p
        cf.CFRunLoopRunInMode.argtypes = [ctypes.c_void_p, ctypes.c_double, ctypes.c_bool]
        cf.CFRunLoopRunInMode.restype = ctypes.c_int
        cf.CFRunLoopStop.argtypes = [ctypes.c_void_p]
        cf.CFRunLoopStop.restype = None
        cf.CFRunLoopWakeUp.argtypes = [ctypes.c_void_p]
        cf.CFRunLoopWakeUp.restype = None

        fs = self._fsevents
        fs.FSEventStreamCreate.argtypes = [
            ctypes.c_void_p, _FSEVENT_CALLBACK, ctypes.c_void_p,
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_double,
            ctypes.c_uint32,
        ]
        fs.FSEventStreamCreate.restype = ctypes.c_void_p
        fs.FSEventStreamScheduleWithRunLoop.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ]
        fs.FSEventStreamScheduleWithRunLoop.restype = None
        fs.FSEventStreamStart.argtypes = [ctypes.c_void_p]
        fs.FSEventStreamStart.restype = ctypes.c_bool
        fs.FSEventStreamStop.argtypes = [ctypes.c_void_p]
        fs.FSEventStreamStop.restype = None
        fs.FSEventStreamInvalidate.argtypes = [ctypes.c_void_p]
        fs.FSEventStreamInvalidate.restype = None
        fs.FSEventStreamRelease.argtypes = [ctypes.c_void_p]
        fs.FSEventStreamRelease.restype = None

    def start(self, path: Path, consumer: Callable[[str, int, int], None]):
        self._consumer = consumer
        # kCFStringEncodingUTF8
        encoding_utf8 = 0x08000100
        self._path_string = self._cf.CFStringCreateWithCString(
            None, os.fsencode(path), encoding_utf8,
        )
        if not self._path_string:
            raise OSError("CoreFoundation could not create the watched path")
        values = (ctypes.c_void_p * 1)(self._path_string)
        # Keep the array and string alive until after FSEventStreamRelease.
        self._paths = self._cf.CFArrayCreate(None, values, 1, None)
        if not self._paths:
            self._release_cf_objects()
            raise OSError("CoreFoundation could not create the watched-path array")
        self._mode = self._cf.CFStringCreateWithCString(
            None, b"kCFRunLoopDefaultMode", encoding_utf8,
        )
        if not self._mode:
            self._release_cf_objects()
            raise OSError("CoreFoundation could not create the run-loop mode")
        self._stream = self._fsevents.FSEventStreamCreate(
            None, self._callback, None, self._paths,
            ctypes.c_uint64(0xFFFFFFFFFFFFFFFF), 0.25,
            FSEVENT_STREAM_FILE_EVENTS | FSEVENT_STREAM_NO_DEFER,
        )
        if not self._stream:
            self._release_cf_objects()
            raise OSError("FSEventStreamCreate returned NULL")
        self._thread = threading.Thread(
            target=self._run_loop_thread, daemon=True, name="nativerelay-fsevents",
        )
        self._thread.start()
        if not self._ready.wait(5):
            self.stop()
            raise TimeoutError("FSEvents did not start before the startup deadline")
        if self._error is not None:
            error = self._error
            self.stop()
            raise error

    def _run_loop_thread(self):
        try:
            self._run_loop = self._cf.CFRunLoopGetCurrent()
            if not self._run_loop:
                raise OSError("CFRunLoopGetCurrent returned NULL")
            self._fsevents.FSEventStreamScheduleWithRunLoop(
                self._stream, self._run_loop, self._mode,
            )
            if not self._fsevents.FSEventStreamStart(self._stream):
                raise OSError("FSEventStreamStart failed")
            self._started = True
        except Exception as exc:
            self._error = exc
            self._ready.set()
            return
        self._ready.set()
        try:
            # A bounded run avoids a stop-before-run race and lets shutdown
            # complete even if no filesystem event arrives to wake the loop.
            while not self._stop_requested.is_set():
                self._cf.CFRunLoopRunInMode(self._mode, 0.5, True)
        finally:
            self._release_stream()

    def _dispatch(self, _stream, _context, count, paths, flags, event_ids):
        consumer = self._consumer
        if consumer is None:
            return
        for index in range(count):
            raw_path = paths[index]
            if raw_path is None:
                continue
            try:
                consumer(
                    os.fsdecode(raw_path), int(flags[index]), int(event_ids[index]),
                )
            except Exception:
                # Keep exceptions from crossing the native callback boundary.
                continue

    def stop(self):
        self._stop_requested.set()
        run_loop = self._run_loop
        if run_loop:
            self._cf.CFRunLoopStop(run_loop)
            self._cf.CFRunLoopWakeUp(run_loop)
        thread = self._thread
        if thread and thread is not threading.current_thread():
            thread.join(timeout=3)
        if self._stream and (not thread or not thread.is_alive()):
            self._release_stream()
        elif self._stream and not self._started:
            self._release_stream()

    def _release_stream(self):
        stream, self._stream = self._stream, None
        if stream:
            if self._started:
                self._fsevents.FSEventStreamStop(stream)
                self._started = False
            self._fsevents.FSEventStreamInvalidate(stream)
            self._fsevents.FSEventStreamRelease(stream)
        self._release_cf_objects()

    def _release_cf_objects(self):
        for name in ("_paths", "_path_string", "_mode"):
            value = getattr(self, name, None)
            if value:
                self._cf.CFRelease(value)
                setattr(self, name, None)


class _PathFilter:
    def __init__(self, scope: Path, include_patterns=None, exclude_patterns=None):
        self.scope = scope
        self.include_patterns = include_patterns or []
        self.exclude_patterns = exclude_patterns or []

    def matches(self, path: Path) -> bool:
        try:
            path.relative_to(self.scope)
        except ValueError:
            return False
        if self.include_patterns and not any(
            fnmatch.fnmatch(str(path), pattern) or fnmatch.fnmatch(path.name, pattern)
            for pattern in self.include_patterns
        ):
            return False
        return not any(
            fnmatch.fnmatch(str(path), pattern) or fnmatch.fnmatch(path.name, pattern)
            for pattern in self.exclude_patterns
        )


class DarwinCollector(Collector):
    """macOS collector for recursive FSEvents file-change observations."""

    name = "macos-fsevents"
    platform = "darwin"

    def __init__(self, scope: str, *, include_command: bool = False,
                 include_paths=None, exclude_paths=None):
        if platform.system() != "Darwin":
            raise OSError("DarwinCollector is available only on macOS")
        self.scope = Path(scope).resolve(strict=True)
        if not self.scope.is_dir():
            raise ValueError("scope must be an existing directory")
        # Accepted for the shared CLI constructor contract. FSEvents does not
        # expose process command lines or actor PIDs.
        self.include_command = include_command
        self._path_filter = _PathFilter(self.scope, include_paths, exclude_paths)
        self._stream = None
        self._source = None
        self._lock = threading.Lock()
        self._sequence = 0
        self._last_losses = {}
        self._last_loss_generation = 0
        self.health = {
            "process": CollectorStatus.UNSUPPORTED.value,
            "filesystem": "not_started",
            "file_attribution": "unavailable",
            "dropped": 0,
            "errors": [],
        }
        self._caps = self._initial_capabilities()

    def _initial_capabilities(self):
        supported = {
            EventType.FILE_CREATED, EventType.FILE_MODIFIED,
            EventType.FILE_DELETED, EventType.FILE_RENAMED,
        }
        file_reason = "FSEvents path-based file change notifications"
        process_reason = (
            "Process lifecycle requires an Apple-approved Endpoint Security "
            "entitlement and user-approved Full Disk Access; this Python "
            "collector does not claim that capability."
        )
        values = []
        for event_type in EventType:
            if event_type in supported:
                values.append(Capability(
                    event_type, CollectorStatus.SUPPORTED, file_reason,
                    str(self.scope), "none; FSEvents does not report actor PIDs",
                ))
            elif event_type in (EventType.PROCESS_STARTED, EventType.PROCESS_EXITED):
                values.append(Capability(
                    event_type, CollectorStatus.UNSUPPORTED, process_reason,
                    "host process table", "Endpoint Security entitlement required",
                ))
            else:
                values.append(Capability(
                    event_type, CollectorStatus.UNSUPPORTED,
                    "FSEvents does not report file-open operations.",
                    str(self.scope), "not available",
                ))
        return tuple(values)

    @property
    def capabilities(self):
        return self._caps

    @property
    def status(self):
        losses = self._stream.losses if self._stream is not None else self._last_losses
        generation = (
            self._stream.loss_generation if self._stream is not None
            else self._last_loss_generation
        )
        return {
            **self.health, "errors": list(self.health["errors"]),
            "losses": losses, "loss_generation": generation,
        }

    def start(self, stream: EventStream):
        if self._stream is not None:
            raise RuntimeError("collector already started")
        self._stream = stream
        self._sequence = 0
        self.health = {
            "process": CollectorStatus.UNSUPPORTED.value,
            "filesystem": "starting",
            "file_attribution": "unavailable",
            "dropped": 0,
            "errors": [],
        }
        self._caps = self._initial_capabilities()
        try:
            self._source = _FSEventsSource()
            self._source.start(self.scope, self._handle_fsevent)
        except Exception as exc:
            self._source = None
            self._failure("filesystem", exc)
            return
        self.health["filesystem"] = CollectorStatus.AVAILABLE.value
        self._set_status(
            (EventType.FILE_CREATED, EventType.FILE_MODIFIED,
             EventType.FILE_DELETED, EventType.FILE_RENAMED),
            CollectorStatus.AVAILABLE,
            f"FSEvents recursive file notifications for {self.scope}; actor PID attribution is unavailable",
            attribution="none",
        )

    def stop(self):
        if self._stream is None:
            return
        source, self._source = self._source, None
        if source is not None:
            source.stop()
        self._last_losses = self._stream.losses
        self._last_loss_generation = self._stream.loss_generation
        self._stream.close()
        self._stream = None

    def _failure(self, subsystem, exc):
        denied = (
            isinstance(exc, PermissionError)
            or getattr(exc, "errno", None) in (errno.EPERM, errno.EACCES)
        )
        state = CollectorStatus.PERMISSION_DENIED if denied else CollectorStatus.UNAVAILABLE
        self.health[subsystem] = state.value
        self.health["errors"].append(f"{subsystem}: {exc}")
        affected = (
            EventType.FILE_CREATED, EventType.FILE_MODIFIED,
            EventType.FILE_DELETED, EventType.FILE_RENAMED,
        )
        self._set_status(affected, state, str(exc), attribution="none")

    def _set_status(self, event_types, status, reason, *, attribution=None):
        self._caps = tuple(
            Capability(
                capability.event_type,
                status if capability.event_type in event_types else capability.status,
                reason if capability.event_type in event_types else capability.reason,
                capability.scope,
                attribution or capability.attribution,
            )
            for capability in self._caps
        )

    def _handle_fsevent(self, raw_path: str, flags: int, event_id: int):
        if flags & FSEVENT_LOSS_FLAGS:
            reason = "fsevents_" + (
                "kernel_dropped" if flags & FSEVENT_KERNEL_DROPPED else
                "user_dropped" if flags & FSEVENT_USER_DROPPED else
                "event_ids_wrapped" if flags & FSEVENT_IDS_WRAPPED else
                "must_scan_subdirs"
            )
            self._record_native_loss(reason)
        if flags & FSEVENT_ROOT_CHANGED:
            self._record_native_loss("fsevents_root_changed")
        path = Path(os.path.abspath(raw_path))
        if path == self.scope or not self._path_filter.matches(path):
            return
        events = []
        if flags & FSEVENT_ITEM_CREATED:
            events.append(EventType.FILE_CREATED)
        if flags & FSEVENT_ITEM_REMOVED:
            events.append(EventType.FILE_DELETED)
        if flags & FSEVENT_ITEM_RENAMED:
            events.append(EventType.FILE_RENAMED)
        if flags & FSEVENT_MODIFY_FLAGS:
            events.append(EventType.FILE_MODIFIED)
        for event_type in events:
            metadata = {
                "observedBy": "fsevents",
                "fseventId": event_id,
                "eventFlags": flags,
                "actorAttribution": "unavailable",
            }
            if event_type == EventType.FILE_RENAMED:
                metadata["renamePathSemantics"] = (
                    "FSEvents reports the observed path; the previous path is not provided"
                )
            self._publish(Event(
                event_type, self.platform, self.name, Process(0),
                Resource("file", str(path)), metadata=metadata,
            ))

    def _publish(self, event):
        with self._lock:
            sequenced = replace(event, sequence=self._sequence)
            self._sequence += 1
            if self._stream is not None and not self._stream.publish(sequenced):
                self.health["dropped"] += 1

    def _record_native_loss(self, reason):
        with self._lock:
            sequence = self._sequence
            self._sequence += 1
            stream = self._stream
        if stream is not None:
            stream.report_loss(self.name, reason, count=None, sequence=sequence)
