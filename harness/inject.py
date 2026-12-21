"""
harness/inject.py

Loads the compiled ARM Cortex-M object file targets/rsa_crt_sign.o into a
Unicorn CPU emulator, runs the RSA-CRT signing routine (as two separate
calls, one per CRT branch -- see targets/rsa_crt_sign.c for why), and can
flip ONE chosen bit in the emulated-memory value holding one CRT branch's
result between the two branch computations and the final combination step.

This models a single-event upset (one bit flip) hitting the CRT
intermediate value while it sits in SRAM/registers during signing -- the
classic Boneh-DeMillo-Lipton / "Bellcore" fault model.

Usage (also see results/phase1_positive_control.md for the exact command):
    python harness/inject.py --help
    python harness/inject.py --no-fault
    python harness/inject.py --fault-bit 3 --fault-branch s1
    python harness/inject.py --fault-bit 3 --fault-branch s1 --verify
"""
import argparse
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

HERE = Path(__file__).resolve().parent
OBJ_PATH = HERE.parent / "tools" / "rsa_crt_sign.o"

CODE_BASE = 0x1000
STACK_TOP = 0x8000
MEM_SIZE = 0x10000
RETURN_ADDR = 0x0  # emu_start's `until` address; execution halts when PC reaches this


def load_object(path):
    """Extract .text bytes and the file offset (symbol value) of each
    exported function from the compiled object file."""
    with open(path, "rb") as f:
        elf = ELFFile(f)
        text_sec = elf.get_section_by_name(".text")
        text_bytes = text_sec.data()
        symtab = elf.get_section_by_name(".symtab")
        funcs = {}
        for sym in symtab.iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym.name:
                funcs[sym.name] = sym["st_value"]
    return text_bytes, funcs


def new_emulator(text_bytes):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(CODE_BASE, 0x1000)
    uc.mem_write(CODE_BASE, text_bytes)
    uc.mem_map(STACK_TOP - 0x1000, 0x2000)  # stack grows down from STACK_TOP
    # RETURN_ADDR page, so the emulator can "return" there and emu_start(until=) can stop
    uc.mem_map(0x0, 0x1000)
    return uc


def call_function(uc, func_offset, args):
    """Call a Thumb function via AAPCS: first 4 u32 args in r0-r3, any
    further args pushed on the stack at [sp], [sp+4], ... LR = RETURN_ADDR
    (so a `bx lr` at the end halts emulation there), SP set, PC = function
    entry with the Thumb bit set."""
    regs = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]
    reg_args, stack_args = args[:4], args[4:]
    for reg, val in zip(regs, reg_args):
        uc.reg_write(reg, val & 0xFFFFFFFF)
    sp = STACK_TOP - 16 * max(1, len(stack_args))  # leave room, 8-byte aligned
    for i, val in enumerate(stack_args):
        uc.mem_write(sp + 4 * i, struct.pack("<I", val & 0xFFFFFFFF))
    uc.reg_write(UC_ARM_REG_SP, sp)
    uc.reg_write(UC_ARM_REG_LR, RETURN_ADDR)
    entry = (CODE_BASE + func_offset) | 1  # Thumb bit
    uc.emu_start(entry, RETURN_ADDR, count=200000)
    return uc.reg_read(UC_ARM_REG_R0) & 0xFFFFFFFF


def flip_bit(value, bit):
    return value ^ (1 << bit)


def sign_with_fault(m, p, q, dp, dq, qinv, fault_branch=None, fault_bit=None,
                     text_bytes=None, funcs=None):
    """Runs the RSA-CRT signing routine in Unicorn as two emulator calls
    (one per CRT branch) plus a combination call, optionally flipping one
    bit of s1 or s2 (the CRT branch results) in between.

    Returns (s1_true, s2_true, s1_used, s2_used, sig).
    """
    uc = new_emulator(text_bytes)

    s1_true = call_function(uc, funcs["crt_branch"], [m, p, dp])
    s2_true = call_function(uc, funcs["crt_branch"], [m, q, dq])

    s1_used, s2_used = s1_true, s2_true
    if fault_branch == "s1" and fault_bit is not None:
        s1_used = flip_bit(s1_true, fault_bit)
    elif fault_branch == "s2" and fault_bit is not None:
        s2_used = flip_bit(s2_true, fault_bit)

    sig = call_function(uc, funcs["crt_combine"], [s1_used, s2_used, p, q, qinv])
    return s1_true, s2_true, s1_used, s2_used, sig


def verify(uc_text, funcs, sig, e, n, m):
    uc = new_emulator(uc_text)
    ok = call_function(uc, funcs["verify_before_release"], [sig, e, n, m])
    return bool(ok)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fault-bit", type=int, default=None,
                     help="Bit index (0-based) to flip in the chosen CRT branch result.")
    ap.add_argument("--fault-branch", choices=["s1", "s2"], default="s1",
                     help="Which CRT branch result to corrupt (default: s1).")
    ap.add_argument("--no-fault", action="store_true",
                     help="Run without injecting any fault (sanity check).")
    ap.add_argument("--verify", action="store_true",
                     help="Also run verify_before_release and report whether the (possibly faulty) signature would be released.")
    args = ap.parse_args()

    text_bytes, funcs = load_object(OBJ_PATH)
    print(f"Loaded {OBJ_PATH}, .text = {len(text_bytes)} bytes, functions = {sorted(funcs)}")

    # Fixed demo RSA-CRT key. See results/phase1_positive_control.md for how
    # these were derived (toy primes, p,q < 2^15 -- see scope note in
    # targets/rsa_crt_sign.c for why).
    import key_setup
    key = key_setup.DEMO_KEY

    fault_bit = None if args.no_fault else args.fault_bit
    s1_true, s2_true, s1_used, s2_used, sig = sign_with_fault(
        key.m, key.p, key.q, key.dp, key.dq, key.qinv,
        fault_branch=args.fault_branch, fault_bit=fault_bit,
        text_bytes=text_bytes, funcs=funcs,
    )

    print(f"message m        = {key.m}")
    print(f"s1 (true)        = {s1_true}")
    print(f"s2 (true)        = {s2_true}")
    print(f"s1 (used/faulty) = {s1_used}" + (" <-- FLIPPED bit %d" % fault_bit if args.fault_branch == "s1" and fault_bit is not None else ""))
    print(f"s2 (used/faulty) = {s2_used}" + (" <-- FLIPPED bit %d" % fault_bit if args.fault_branch == "s2" and fault_bit is not None else ""))
    print(f"signature        = {sig}")

    if args.verify:
        ok = verify(text_bytes, funcs, sig, key.e, key.n, key.m)
        print(f"verify_before_release: {'ACCEPT (would be released)' if ok else 'REJECT (fault detected, signature suppressed)'}")

    return sig


if __name__ == "__main__":
    sys.path.insert(0, str(HERE.parent / "targets"))
    main()
