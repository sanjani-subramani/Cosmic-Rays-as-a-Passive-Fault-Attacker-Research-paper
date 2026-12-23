"""
harness/rsa_whole_function_inject.py

Task C2a: a wider, more realistic fault model for the Phase 1 RSA-CRT
Cortex-M/Unicorn signer than Phase 1's own harness/inject.py used.

Phase 1's harness only ever flipped a bit in the FINAL RETURNED VALUE of
one CRT branch, between two separate emulator calls -- i.e. it only ever
modeled the single exact precondition the Bellcore attack needs. This
module instead runs the WHOLE signing operation (both CRT branches plus
the combination step) as one continuous, counted instruction stream, and
injects exactly one bit flip at a RANDOM instruction index anywhere in
that whole stream, into EITHER a random general-purpose register OR a
random word of the current stack frame (modeling "a memory word holding
the key, nonce, or signing intermediates", per the Task C2 instructions).
Most such faults will NOT land in the narrow window Bellcore needs; this
module is what lets Task C2a measure the real, nonzero-but-not-100%
exploitable rate the task asks for, instead of Phase 1's exhaustive
100%-by-construction sweep.
"""
import random
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UcError
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
    UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR,
)

HERE = Path(__file__).resolve().parent
OBJ_PATH = HERE.parent / "tools" / "rsa_crt_sign.o"

CODE_BASE = 0x1000
STACK_TOP = 0x8000
RETURN_ADDR = 0x0

GP_REGS = {
    "r0": UC_ARM_REG_R0, "r1": UC_ARM_REG_R1, "r2": UC_ARM_REG_R2, "r3": UC_ARM_REG_R3,
    "r4": UC_ARM_REG_R4, "r5": UC_ARM_REG_R5, "r6": UC_ARM_REG_R6, "r7": UC_ARM_REG_R7,
    "r8": UC_ARM_REG_R8, "r9": UC_ARM_REG_R9, "r10": UC_ARM_REG_R10, "r11": UC_ARM_REG_R11,
    "r12": UC_ARM_REG_R12, "lr": UC_ARM_REG_LR,
}
STACK_WINDOW_BYTES = 64  # faults land in a word within [sp, sp+64) of the moment they fire


def load_object(path):
    with open(path, "rb") as f:
        elf = ELFFile(f)
        text_bytes = elf.get_section_by_name(".text").data()
        symtab = elf.get_section_by_name(".symtab")
        funcs = {s.name: s["st_value"] for s in symtab.iter_symbols()
                 if s["st_info"]["type"] == "STT_FUNC" and s.name}
    return text_bytes, funcs


TEXT_BYTES, FUNCS = load_object(OBJ_PATH)


def new_emulator():
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(CODE_BASE, 0x1000)
    uc.mem_write(CODE_BASE, TEXT_BYTES)
    uc.mem_map(STACK_TOP - 0x1000, 0x2000)
    uc.mem_map(0x0, 0x1000)
    return uc


def call_function(uc, func_offset, args, sp):
    regs = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]
    for reg, val in zip(regs, args[:4]):
        uc.reg_write(reg, val & 0xFFFFFFFF)
    for i, val in enumerate(args[4:]):
        uc.mem_write(sp + 4 * i, struct.pack("<I", val & 0xFFFFFFFF))
    uc.reg_write(UC_ARM_REG_SP, sp)
    uc.reg_write(UC_ARM_REG_LR, RETURN_ADDR)
    entry = (CODE_BASE + func_offset) | 1
    uc.emu_start(entry, RETURN_ADDR, count=200000)
    return uc.reg_read(UC_ARM_REG_R0) & 0xFFFFFFFF


def count_total_instructions(m, p, q, dp, dq, qinv):
    """Runs the whole 3-call signing sequence once, counting instructions,
    with no fault, to learn how long the whole operation is."""
    uc = new_emulator()
    counter = {"n": 0}

    def hook(uc, address, size, data):
        counter["n"] += 1

    h = uc.hook_add(UC_HOOK_CODE, hook)
    s1 = call_function(uc, FUNCS["crt_branch"], [m, p, dp], STACK_TOP - 64)
    s2 = call_function(uc, FUNCS["crt_branch"], [m, q, dq], STACK_TOP - 64)
    call_function(uc, FUNCS["crt_combine"], [s1, s2, p, q, qinv], STACK_TOP - 64)
    uc.hook_del(h)
    return counter["n"]


def sign_with_whole_function_fault(m, p, q, dp, dq, qinv, target_instr, fault_kind, reg_name, bit):
    """fault_kind: 'register' or 'memory'. Returns a dict with the true and
    used s1/s2, the final signature, and where exactly the fault landed
    (which function/branch was executing at that instruction)."""
    uc = new_emulator()
    state = {"n": 0, "injected": False, "landed_in": None}

    def hook(uc, address, size, data):
        state["n"] += 1
        if not state["injected"] and state["n"] == target_instr:
            state["injected"] = True
            off = address - CODE_BASE
            if FUNCS["crt_branch"] <= off < FUNCS["crt_combine"]:
                state["landed_in"] = "crt_branch_call"
            else:
                state["landed_in"] = "crt_combine_call"
            if fault_kind == "register":
                val = uc.reg_read(GP_REGS[reg_name])
                uc.reg_write(GP_REGS[reg_name], val ^ (1 << bit))
            else:
                sp = uc.reg_read(UC_ARM_REG_SP)
                word_addr = sp + 4 * (reg_name % (STACK_WINDOW_BYTES // 4))
                raw = uc.mem_read(word_addr, 4)
                val = struct.unpack("<I", raw)[0]
                uc.mem_write(word_addr, struct.pack("<I", val ^ (1 << bit)))

    h = uc.hook_add(UC_HOOK_CODE, hook)
    try:
        s1_used = call_function(uc, FUNCS["crt_branch"], [m, p, dp], STACK_TOP - 64)
        s2_used = call_function(uc, FUNCS["crt_branch"], [m, q, dq], STACK_TOP - 64)
        sig = call_function(uc, FUNCS["crt_combine"], [s1_used, s2_used, p, q, qinv], STACK_TOP - 64)
    except UcError as exc:
        # A fault that corrupts SP, LR, PC, or another value the CPU itself
        # depends on to keep executing crashes the emulated core outright,
        # instead of producing any signature at all -- a real possible
        # outcome of a cosmic-ray hit, not an error in this harness.
        uc.hook_del(h)
        return {
            "sig": None, "s1_used": None, "s2_used": None,
            "injected": state["injected"], "landed_in": state["landed_in"],
            "total_instructions_this_run": state["n"], "crashed": True,
            "crash_reason": str(exc),
        }
    uc.hook_del(h)

    return {
        "sig": sig, "s1_used": s1_used, "s2_used": s2_used,
        "injected": state["injected"], "landed_in": state["landed_in"],
        "total_instructions_this_run": state["n"], "crashed": False,
        "crash_reason": None,
    }


def verify_signature(sig, e, n, m):
    return pow(sig, e, n) == (m % n)
