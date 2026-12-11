"""Function-capabilities verifier: API calls the function makes.

A capability ("create process", "send data on socket") is behaviour; its
proof would need the behaviour to be observed. What can be checked exactly is
narrower: whether the function's own code calls an API that the capability
needs. The function's instructions come from its local graph (direct
transfers from the entry); a call is resolved to an import through its PLT
stub or GOT slot (ELF, x86).

``capabilities.api`` (subclaim: one capability, ``locator.capability``)
    PASS when the function calls an API listed for the capability's
    namespace or name (the witness is the call). Otherwise ABSTAIN:
    ``NO_API_EVIDENCE`` (a rule exists but no listed API is called here --
    the API may be reached through a helper or resolved at run time),
    ``NO_RULE`` (the capability is not about an API: constants, loops,
    byte patterns). Never FAIL.
"""
import xbin

import vtable
from vcheck import open_binary
from velf import ElfFacts
from vreceipt import Clock, abstain, receipt

CATEGORY = "function_capabilities"
VERSION = "1"
CHECK = "capabilities.api"
PROP = "the function calls an API this capability needs"

RULES = [
    (("process/create", "create process", "spawn", "execute", "run program"),
     {"fork", "vfork", "execve", "execv", "execvp", "execvpe", "execl", "execlp", "execle", "posix_spawn",
      "posix_spawnp", "system", "popen", "clone", "CreateProcessA", "CreateProcessW", "ShellExecuteA",
      "ShellExecuteW", "WinExec"}),
    (("process/terminate", "terminate process", "kill"), {"kill", "TerminateProcess", "ExitProcess", "raise", "abort", "exit", "_exit",
                                                         "_Exit", "quick_exit"}),
    (("socket", "network", "connect", "send data", "receive data", "tcp", "udp", "dns", "resolve"),
     {"socket", "connect", "bind", "listen", "accept", "accept4", "send", "recv", "sendto", "recvfrom", "sendmsg",
      "recvmsg", "getaddrinfo", "gethostbyname", "WSAStartup", "WSASocketA", "WSASocketW", "InternetOpenA",
      "InternetOpenW", "HttpSendRequestA", "HttpSendRequestW"}),
    (("file-system/read", "read file", "read data from file", "open file"),
     {"open", "open64", "openat", "fopen", "fopen64", "read", "pread", "pread64", "fread", "fgets", "getline",
      "mmap", "CreateFileA", "CreateFileW", "ReadFile"}),
    (("file-system/write", "write file", "create file", "write data to file"),
     {"open", "open64", "openat", "creat", "fopen", "fopen64", "write", "pwrite", "pwrite64", "fwrite", "fputs",
      "fprintf", "CreateFileA", "CreateFileW", "WriteFile"}),
    (("file-system/delete", "delete file", "remove file"), {"unlink", "unlinkat", "remove", "rmdir",
                                                           "DeleteFileA", "DeleteFileW"}),
    (("file-system/move", "move file", "rename"), {"rename", "renameat", "MoveFileA", "MoveFileW"}),
    (("directory", "enumerate files", "list files"), {"opendir", "readdir", "readdir64", "scandir", "nftw",
                                                      "FindFirstFileA", "FindFirstFileW", "FindNextFileA"}),
    (("environment", "environment variable"), {"getenv", "secure_getenv", "setenv", "putenv", "unsetenv",
                                               "GetEnvironmentVariableA", "GetEnvironmentVariableW"}),
    (("thread", "create thread"), {"pthread_create", "CreateThread", "CreateRemoteThread", "clone"}),
    (("runtime-linking", "link function at runtime", "load library", "dynamic"),
     {"dlopen", "dlsym", "dlmopen", "LoadLibraryA", "LoadLibraryW", "GetProcAddress"}),
    (("memory/allocate", "allocate", "memory protection", "rwx"),
     {"mmap", "mmap64", "mprotect", "VirtualAlloc", "VirtualProtect", "VirtualAllocEx"}),
    (("time", "sleep", "delay", "timestamp"), {"time", "gettimeofday", "clock_gettime", "sleep", "usleep",
                                               "nanosleep", "Sleep", "GetTickCount", "GetSystemTime"}),
    (("console", "write to console", "print"), {"printf", "puts", "putchar", "fputs", "fprintf", "vprintf",
                                                "__printf_chk", "__fprintf_chk", "write", "WriteConsoleA"}),
    (("random", "generate random"), {"rand", "random", "srand", "srandom", "getrandom", "arc4random",
                                     "CryptGenRandom", "BCryptGenRandom"}),
    (("encrypt", "decrypt", "cipher", "aes", "rsa"),
     {"EVP_EncryptInit_ex", "EVP_DecryptInit_ex", "EVP_CipherInit_ex", "AES_encrypt", "AES_set_encrypt_key",
      "RSA_public_encrypt", "CryptEncrypt", "CryptDecrypt", "BCryptEncrypt"}),
    (("hash", "sha", "md5", "digest"), {"EVP_DigestInit_ex", "SHA1", "SHA256", "MD5", "SHA256_Init",
                                        "MD5_Init", "CryptCreateHash", "BCryptHash"}),
    (("compress", "decompress", "zlib"), {"deflate", "inflate", "compress", "uncompress", "deflateInit_",
                                          "inflateInit_", "BZ2_bzCompress"}),
    (("user", "privilege", "uid"), {"setuid", "setgid", "seteuid", "getuid", "geteuid", "setresuid"}),
    (("debug", "ptrace", "anti-debug"), {"ptrace", "IsDebuggerPresent", "CheckRemoteDebuggerPresent"}),
]


def _apis_for(cap):
    text = " ".join(str(cap.get(k) or "") for k in ("namespace", "name")).lower()
    apis = set()
    for keys, names in RULES:
        if any(k in text for k in keys):
            apis |= names
    return apis


class ImportCalls:
    """Resolve call/jump targets to import names (PLT stubs and GOT slots)."""

    def __init__(self, facts, dec):
        facts.resolve_plt(dec)
        self.stub = {v["plt"]: n for n, v in facts.imports.items() if v["plt"] is not None}
        self.slot = {s: n for n, v in facts.imports.items() for s in v["slots"]}

    def calls(self, dec, entry):
        g = vtable.local_graph(dec, entry)
        out = {}
        for pc, insn in sorted(g.insns.items()):
            if not (insn.is_call() or insn.is_jump()):
                continue
            t = insn.direct_target()
            name = self.stub.get(t) if t is not None else None
            if name is None and insn.ops and insn.ops[0].kind == "mem" and insn.ops[0].base == "rip":
                name = self.slot.get(insn.next + insn.ops[0].disp)
            if name:
                out.setdefault(name, insn.text())
        return out, g


def check_capabilities(entry, candidates, calls, graph_note):
    clock = Clock()
    out = []
    for hid, data in candidates:
        for cap in ((data or {}).get("capabilities") or [])[:32]:
            cap = cap if isinstance(cap, dict) else {"name": str(cap)}
            name = str(cap.get("name", "")).strip()
            locator = {"capability": name.lower()}
            apis = _apis_for(cap)
            common = dict(scope="subclaim", locator=locator, coverage=graph_note,
                          inputs={"entry": entry, "capability": name, "namespace": cap.get("namespace")})
            if not apis:
                out.append((hid, "ABSTAIN", abstain(CHECK, VERSION, PROP, "NO_RULE",
                                                    f"`{name}` is not tied to an API call; its evidence is code "
                                                    "patterns this verifier does not check", method="decode",
                                                    **common)))
                continue
            hit = sorted(n for n in calls if n in apis)
            if hit:
                out.append((hid, "PASS", receipt(
                    CHECK, VERSION, PROP, "decode", "support",
                    f"the function calls {', '.join(hit[:3])} (`{calls[hit[0]]}`), an API `{name}` needs",
                    "CALLS_API", witness={n: calls[n] for n in hit[:6]}, **common)))
            else:
                out.append((hid, "ABSTAIN", abstain(
                    CHECK, VERSION, PROP, "NO_API_EVIDENCE",
                    f"no call to an API `{name}` needs ({', '.join(sorted(apis)[:4])}, ...) in the function's own "
                    "code; it may go through a helper or a pointer resolved at run time", method="decode",
                    **common)))
    for _, _, r in out:
        r["cost"] = clock.cost()
    return out


@xbin.plugin(name="capability_validator", category=CATEGORY, display_name="Capability Validator",
             description="Supports claimed capabilities with the API calls the function makes; never refutes.",
             is_validator=True)
class CapabilityValidator:
    def __init__(self):
        self.calls = {}

    def on_verify(self, task):
        hyps = task.hypotheses[:max(1, task.max_candidates)]
        img, dec, _, problem = open_binary(task.binary_id, task.binary_path)
        if img is None or img.kind != "elf" or dec is None or img.arch not in ("x86_64", "x86"):
            reason = problem or ("UNSUPPORTED_ISA", f"import calls are resolved on x86 ELF only ({img.arch})")
            r = abstain(CHECK, VERSION, PROP, reason[0], reason[1])
            for h in hyps:
                task.submit(h["id"], "ABSTAIN", r)
            return
        if task.binary_id not in self.calls:
            self.calls = {task.binary_id: ImportCalls(ElfFacts.open(task.binary_path), dec)}
        entry = int(task.item_key, 16)
        calls, g = self.calls[task.binary_id].calls(dec, entry)
        note = {"instructions": len(g.insns), "api_calls": sorted(calls)[:16],
                "graph_complete": not g.unresolved and not g.truncated}
        for hid, verdict, r in check_capabilities(entry, [(h["id"], h.get("data")) for h in hyps], calls, note):
            task.submit(hid, verdict, r)


if __name__ == "__main__":
    xbin.start_worker()
