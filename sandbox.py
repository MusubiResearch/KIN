"""Linux-only, fixed entry points. No caller-supplied commands or sandbox opt-out."""

import hashlib
import json
import os
import socket
import stat
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

BWRAP = "/usr/bin/bwrap"
BASE = [
    "--unshare-all",
    "--unshare-user",
    "--disable-userns",
    "--new-session",
    "--die-with-parent",
    "--cap-drop",
    "ALL",
    "--clearenv",
    "--hostname",
    "kin",
]


def _gate_command(gate: Path):
    libs = Path("/usr/lib/x86_64-linux-gnu")
    if not (libs / "libc.so.6").exists():
        libs = Path("/usr/lib")
    return [
        "/usr/bin/prlimit",
        "--as=134217728",
        "--cpu=2",
        "--core=0",
        "--nofile=64",
        "--",
        BWRAP,
        *BASE,
        "--ro-bind",
        "/lib64/ld-linux-x86-64.so.2",
        "/lib64/ld-linux-x86-64.so.2",
        "--ro-bind",
        str(libs / "libc.so.6"),
        "/lib/libc.so.6",
        "--ro-bind",
        str(libs / "libgcc_s.so.1"),
        "/lib/libgcc_s.so.1",
        "--setenv",
        "LD_LIBRARY_PATH",
        "/lib",
        "--ro-bind",
        str(gate),
        "/gate",
        "--remount-ro",
        "/",
        "--chdir",
        "/",
        "--",
        "/gate",
    ]


def decide(gate, envelope):
    raw = json.dumps(envelope, ensure_ascii=True).encode()
    if len(raw) > 16384:
        raise ValueError("Oversized envelope")
    result = subprocess.run(
        _gate_command(gate),
        input=raw,
        capture_output=True,
        timeout=3,
        check=True,
        env={},
        cwd="/",
    )
    return json.loads(result.stdout)


def _model_command(ipc, model, gpu, embedding=False):
    home = Path.home()
    runtime = home / ("src/llama.cpp/build/bin" if gpu else ".local/opt/llama-cpp")
    server = home / ".local/bin/llama-server" if gpu else runtime / "bin/llama-server"
    args = [
        "/usr/bin/prlimit",
        "--core=0",
        "--nofile=512",
        "--",
        BWRAP,
        *BASE,
        "--ro-bind",
        "/usr/lib",
        "/usr/lib",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib",
        "/lib64",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--size",
        "67108864",
        "--tmpfs",
        "/tmp",
        "--chdir",
        "/tmp",
        "--setenv",
        "HOME",
        "/tmp",
        "--setenv",
        "LANG",
        "C.UTF-8",
        "--setenv",
        "LD_LIBRARY_PATH",
        "/runtime:/runtime/lib:/runtime/bin:/cuda",
        "--ro-bind",
        str(runtime),
        "/runtime",
        *(["--ro-bind", str(server), "/server"] if gpu else []),
        "--ro-bind",
        str(home / "AI/Models" / (model + ".gguf")),
        "/model.gguf",
        "--bind",
        ipc,
        "/ipc",
    ]
    if not gpu:
        args += ["--setenv", "GGML_BACKEND_PATH", "/runtime/lib/ggml/libggml-cpu-haswell.so"]
    if gpu:
        args += ["--ro-bind", "/sys", "/sys", "--ro-bind", "/opt/cuda/lib64", "/cuda"]
    if gpu and not embedding:
        for device in ("/dev/nvidia0", "/dev/nvidia-uvm", "/dev/nvidiactl"):
            args += ["--dev-bind", device, device]
    return args + [
        "--remount-ro",
        "/",
        "--",
        "/server" if gpu else "/runtime/bin/llama-server",
        "--offline",
        "--host",
        "/ipc/model.sock",
        "-m",
        "/model.gguf",
        "-a",
        model,
        "-ngl",
        "99" if gpu and not embedding else "0",
        "-c",
        "512" if embedding else "4096" if gpu else "8192",
        "-t",
        "4",
        "-np",
        "1",
        *(
            ["--embedding", "--pooling", "cls", "-b", "512", "-ub", "512"]
            if embedding
            else ["--jinja"]
        ),
    ]


@contextmanager
def inference(*, embedding=False):
    profiles = {
        "nova": ("LFM2.5-1.2B-Instruct-Q4_K_M", True),
        "vector": ("Qwen3.5-4B-UD-Q4_K_XL", False),
    }
    model, gpu = profiles[socket.gethostname()]
    if embedding:
        model = "bge-small-en-v1.5-f16"
        with (Path.home() / "AI/Models" / (model + ".gguf")).open("rb") as source:
            if (
                hashlib.file_digest(source, "sha256").hexdigest()
                != "f0b2fef971e8366438bfd2d9aefea1b0115919389448806d290237f638bae999"
            ):
                raise ValueError("Unexpected embedding model")
    with tempfile.TemporaryDirectory(prefix="kin-", dir="/tmp") as root:
        ipc = os.path.join(root, "ipc")
        os.mkdir(ipc, 0o700)
        incoming = os.path.join(ipc, "model.sock")
        path = os.path.join(root, "model.sock")
        with subprocess.Popen(
            _model_command(ipc, model, gpu, embedding),
            env={},
            cwd="/",
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as proc:
            try:
                for _ in range(450):
                    if proc.poll() is not None:
                        raise RuntimeError("Sandboxed llama-server exited during startup")
                    # Move the socket outside the writable mount before any host connection.
                    if not os.path.lexists(path) and os.path.lexists(incoming):
                        os.rename(incoming, path)
                        if not stat.S_ISSOCK(os.lstat(path).st_mode):
                            raise RuntimeError("Invalid model socket")
                    if os.path.exists(path):
                        with socket.socket(socket.AF_UNIX) as sock:
                            sock.settimeout(1)
                            try:
                                sock.connect(path)
                                sock.sendall(b"GET /health HTTP/1.0\r\nHost: localhost\r\n\r\n")
                                if b" 200 " in sock.recv(80).split(b"\r\n")[0]:
                                    break
                            except OSError:
                                pass
                    time.sleep(0.2)
                else:
                    raise TimeoutError("Sandboxed model did not become ready")
                yield model, path
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        proc.kill()


def _test_filter(handle):
    """Export a native syscall allowlist. Tests need no sockets or child processes."""
    import ctypes
    import errno

    lib = ctypes.CDLL("libseccomp.so.2")
    ptr = ctypes.c_void_p
    integer = ctypes.c_int
    uint = ctypes.c_uint
    lib.seccomp_init.argtypes = [uint]
    lib.seccomp_init.restype = ptr
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_rule_add.argtypes = [ptr, uint, integer, uint]
    lib.seccomp_export_bpf.argtypes = [ptr, integer]
    lib.seccomp_release.argtypes = [ptr]
    lib.seccomp_release.restype = None
    ctx = lib.seccomp_init(0x00050000 | errno.EPERM)
    if not ctx:
        raise RuntimeError("Seccomp not available")
    allow = """read write readv writev close open openat access faccessat faccessat2 getdents64
        stat fstat lstat newfstatat statx fstatfs statfs readlink readlinkat lseek pread64
        getcwd chdir ioctl fcntl brk mmap munmap mremap mprotect madvise arch_prctl
        getuid geteuid getgid getegid getpid getppid gettid getrandom uname sysinfo
        clock_gettime gettimeofday clock_nanosleep nanosleep time times getrusage
        rt_sigaction rt_sigprocmask rt_sigreturn sigaltstack set_tid_address set_robust_list
        rseq futex sched_getaffinity sched_yield prlimit64 getrlimit execve exit exit_group
        poll ppoll pselect6 select dup dup2 dup3 wait4 waitid"""
    try:
        for name in allow.split():
            number = lib.seccomp_syscall_resolve_name(name.encode())
            if number < 0 or lib.seccomp_rule_add(ctx, 0x7FFF0000, number, 0):
                raise RuntimeError("Cannot install test policy")
        if lib.seccomp_export_bpf(ctx, handle.fileno()):
            raise RuntimeError("Cannot export test policy")
        handle.seek(0)
    finally:
        lib.seccomp_release(ctx)


def run_tests(files):
    """Run a fixed Python test command on copied source in an isolated namespace."""
    with (
        tempfile.TemporaryDirectory(prefix="kin-tests-", dir="/tmp") as tmp,
        tempfile.TemporaryFile() as policy,
        tempfile.TemporaryFile() as output,
    ):
        _test_filter(policy)
        for key, text in files.items():
            path = Path(key)
            if path.is_absolute() or ".." in path.parts or not path.name:
                raise ValueError("Invalid source path")
            dest = Path(tmp) / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(text.encode())
        loader = ["--ro-bind", "/lib64/ld-linux-x86-64.so.2", "/lib64/ld-linux-x86-64.so.2"]
        cmd = [
            "/usr/bin/prlimit",
            "--core=0",
            "--as=402653184",
            "--cpu=5",
            "--nofile=64",
            "--fsize=32768",
            "--",
            BWRAP,
            *BASE,
            "--ro-bind",
            "/usr/lib",
            "/usr/lib",
            "--symlink",
            "usr/lib",
            "/lib",
            *loader,
            "--ro-bind",
            "/usr/bin/python3",
            "/usr/bin/python3",
            "--ro-bind",
            tmp,
            "/work",
            "--chdir",
            "/work",
            "--remount-ro",
            "/",
            "--seccomp",
            str(policy.fileno()),
            "--",
            "/usr/bin/python3",
            "-ISB",
            "-m",
            "unittest",
            "discover",
            "-s",
            "/work",
            "-v",
        ]
        result = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
            pass_fds=(policy.fileno(),),
            cwd="/",
            env={},
            timeout=9,
            check=False,
        )
        output.seek(0)
        raw = output.read(32768)
        text = raw.decode("utf-8", errors="replace")
        return {
            "exit_code": result.returncode,
            "untrusted_output": text[-1800:],
            "truncated": len(text) > 1800,
        }
