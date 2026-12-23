#!/usr/bin/env python3
"""
Phase 2 Task F: measure the real instruction count of each algorithm's
signing function, under QEMU-ARM + gdb, for use in t_sign estimation
(see analysis/risk_model.py).

Breaks at the signing function's entry, reads $lr (the true top-level
return address for a leaf `bl` call), then single-steps and counts until
$pc equals that return address -- i.e. until the function has actually
returned, regardless of how many internal calls it makes. Run under
WSL/Linux:
    wsl -d Ubuntu -- python3 harness/count_instructions.py
"""
import os
import socket
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN_DIR = os.path.join(REPO, "tools", "arm_bin")

TARGETS = {
    "rsa_crt":    {"bin": "rsa_crt_sign", "args": [],       "sym": "main"},
    "ecdsa_det":  {"bin": "ecdsa_sign",   "args": ["det"],   "sym": "mbedtls_ecdsa_sign_det_ext"},
    "ed25519_det": {"bin": "ed25519_sign", "args": [],       "sym": "crypto_sign_detached"},
    "mldsa_det":  {"bin": "mldsa_sign",   "args": ["det"],   "sym": "PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature"},
}


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def count_instructions(target_key, max_steps=2_000_000):
    t = TARGETS[target_key]
    binpath = os.path.join(BIN_DIR, t["bin"])
    port = free_port()
    outpath = f"/tmp/cnt_{os.getpid()}_{port}.out"

    with open(outpath, "w") as outf:
        qemu = subprocess.Popen(["qemu-arm", "-g", str(port), binpath] + t["args"],
                                 stdout=outf, stderr=subprocess.STDOUT)
    time.sleep(0.15)

    py_script = f"""
import gdb
gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("target remote :{port}")
gdb.execute("break {t['sym']}")
gdb.execute("continue")
ret_addr = int(gdb.parse_and_eval("$lr")) & 0xfffffffe  # clear Thumb bit for comparison
count = 0
while count < {max_steps}:
    gdb.execute("stepi", to_string=True)
    count += 1
    pc = int(gdb.parse_and_eval("$pc")) & 0xfffffffe
    if pc == ret_addr:
        break
print("INSTR_COUNT:%d" % count)
gdb.execute("kill", to_string=True)
"""
    script_path = f"/tmp/cnt_script_{os.getpid()}_{port}.py"
    with open(script_path, "w") as f:
        f.write(py_script)

    try:
        gdb = subprocess.run(["gdb-multiarch", "-nx", "-batch", "-x", script_path],
                              capture_output=True, text=True, timeout=120)
        gdb_out = gdb.stdout + gdb.stderr
    except subprocess.TimeoutExpired:
        gdb_out = "TIMEOUT"

    if qemu.poll() is None:
        qemu.kill()
        qemu.wait()
    for p in (outpath, script_path):
        if os.path.exists(p):
            os.remove(p)

    for line in gdb_out.splitlines():
        if line.startswith("INSTR_COUNT:"):
            return int(line.split(":")[1])
    print(gdb_out[-2000:], file=sys.stderr)
    return None


def main():
    for key in TARGETS:
        n = count_instructions(key)
        print(f"{key}: {n} instructions")


if __name__ == "__main__":
    main()
