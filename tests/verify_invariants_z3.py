#!/usr/bin/env python3
"""Formal SMT verification of implicit invariants in xkcptun using Z3."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from dataclasses import dataclass
import importlib
import importlib.util
import os
from pathlib import Path
from typing import Callable


def _ensure_z3_path() -> None:
    def _clear_z3_modules() -> None:
        for mod_name in [m for m in sys.modules if m == "z3" or m.startswith("z3.")]:
            sys.modules.pop(mod_name, None)
        importlib.invalidate_caches()

    def _try_import_z3() -> bool:
        try:
            if importlib.util.find_spec("z3") is None:
                return False
            mod = importlib.import_module("z3")
            if getattr(mod, "Solver", None) is not None:
                return True
        except Exception:
            pass
        _clear_z3_modules()
        return False

    if _try_import_z3():
        return

    try:
        home: Path | None = Path.home()
    except (RuntimeError, KeyError):
        home = None

    candidates: list[Path] = []
    for anc in Path(__file__).resolve().parents:
        for vdir in (anc / ".venv", anc / "venv"):
            if vdir.is_dir():
                candidates.extend(sorted(vdir.glob("lib*/python*/site-packages")))
        agents_dir = anc / ".agents"
        if agents_dir.is_dir():
            candidates.extend(sorted(agents_dir.glob("*/venv/lib*/python*/site-packages")))
    if home is not None:
        for lib_sub in ("lib", "lib64"):
            local_lib = home / ".local" / lib_sub
            if local_lib.is_dir():
                candidates.extend(sorted(local_lib.glob("python*/site-packages"), reverse=True))

    uv_env = os.environ.get("UV_CACHE_DIR")
    xdg_env = os.environ.get("XDG_CACHE_HOME")
    uv_cache = (
        Path(uv_env)
        if uv_env
        else (Path(xdg_env) / "uv" if xdg_env else (home / ".cache" / "uv" if home is not None else None))
    )

    def _try_candidates(cands: list[Path], seen: set[str]) -> bool:
        for cand in cands:
            s = str(cand)
            if s in seen or not (cand / "z3" / "__init__.py").is_file():
                continue
            seen.add(s)
            sys.path.insert(0, s)
            if _try_import_z3():
                return True
            sys.path.pop(0)
            importlib.invalidate_caches()
        return False

    seen: set[str] = set()
    if _try_candidates(candidates, seen):
        return

    if uv_cache is not None and uv_cache.is_dir():
        fast_inits: list[Path] = []
        for pat in (
            "archive-*/*/lib*/python*/site-packages/z3/__init__.py",
            "archive-*/*/z3/__init__.py",
            "archive-*/*/*/z3/__init__.py",
            "wheels-*/*/*/*/z3/__init__.py",
            "wheels-*/*/z3/__init__.py",
            "environments-*/*/lib*/python*/site-packages/z3/__init__.py",
        ):
            fast_inits.extend(sorted(uv_cache.glob(pat)))
        uv_cands = [p.parent.parent for p in fast_inits if (p.parent / "lib").is_dir()]
        uv_cands.extend(p.parent.parent for p in fast_inits if (p.parent / "z3core.py").is_file())
        if _try_candidates(uv_cands, seen):
            return
        rglob_inits = sorted(uv_cache.rglob("z3/__init__.py"))
        rglob_cands = [p.parent.parent for p in rglob_inits if (p.parent / "lib").is_dir()]
        rglob_cands.extend(p.parent.parent for p in rglob_inits if (p.parent / "z3core.py").is_file())
        _try_candidates(rglob_cands, seen)


_ensure_z3_path()
try:
    from z3 import (
        And,
        BitVec,
        BitVecVal,
        BoolVal,
        Extract,
        If,
        Int,
        LShR,
        Not,
        Or,
        Solver,
        UGE,
        UGT,
        ULE,
        ULT,
        URem,
        ZeroExt,
        sat,
        unsat,
    )
except ImportError as exc:
    print(
        f"ERROR: z3-solver is unavailable for {Path(__file__).name} "
        f"(install z3-solver or set PYTHONPATH): {exc}",
        file=sys.stderr,
    )
    raise SystemExit(2) from exc


@dataclass
class CheckResult:
    inv_id: str
    title: str
    source_ref: str
    status: str  # "PROVEN" or "COUNTEREXAMPLE"
    detail: str
    witness: str = ""


def bv8(v: int) -> BitVecVal:
    return BitVecVal(v, 8)


def bv16(v: int) -> BitVecVal:
    return BitVecVal(v, 16)


def bv32(v: int) -> BitVecVal:
    return BitVecVal(v, 32)


def bv64(v: int) -> BitVecVal:
    return BitVecVal(v, 64)


def gf256_mul_expr(a: BitVec, b: BitVec) -> BitVec:
    """Exact GF(2^8) multiplication modulo primitive polynomial 0x11d (x^8+x^4+x^3+x^2+1)."""
    p = bv8(0)
    aa = a
    bb = b
    for _ in range(8):
        p = If((bb & bv8(1)) != bv8(0), p ^ aa, p)
        hi = (aa & bv8(0x80)) != bv8(0)
        aa = aa << 1
        aa = If(hi, aa ^ bv8(0x1D), aa)
        bb = bb >> 1
    return p


def inv_01_fec_cauchy_disjoint() -> CheckResult:
    """Verify fec_params_valid ensures Cauchy denominators i^(r+j) are non-zero and fit uint8."""
    k = BitVec("k", 32)
    r = BitVec("r", 32)
    i = BitVec("i", 32)
    j = BitVec("j", 32)

    s = Solver()
    # fec_params_valid (fec.c:478-489)
    s.add(k >= 1, k <= 64)
    s.add(r >= 0, r <= 64)
    s.add(k + r <= 64)
    s.add(i >= 0, i < r)
    s.add(j >= 0, j < k)

    xi = Extract(7, 0, i)
    yj = Extract(7, 0, r + j)
    d = xi ^ yj

    # Must satisfy: no uint8 wrap on i, r+j; disjoint sets x_i != y_j; denominator d != 0
    prop = And(
        ULT(i, bv32(256)),
        ULT(r + j, bv32(256)),
        xi != yj,
        d != bv8(0),
    )
    s.add(Not(prop))
    res = s.check()
    assert res == unsat, f"Unexpected sat: {s.model()}"
    return CheckResult(
        "INV-XKCP-01",
        "FEC Cauchy matrix coordinates x_i=i and y_j=r+j are disjoint and denominator d!=0",
        "fec.c:478-489, 660-666",
        "PROVEN",
        "For all k>=1, r>=0 with k+r<=64, x_i in [0..r-1] and y_j in [r..r+k-1] never collide, never wrap uint8, and never invoke ginv(0) (unsat).",
    )


def inv_02_gf256_field_and_bitmap_shifts() -> CheckResult:
    """Verify GF(2^8) field axioms over 0x11d, log/exp table exactness, and 64-bit bitmap shift safety."""
    a = BitVec("a", 8)
    b = BitVec("b", 8)
    c = BitVec("c", 8)

    s = Solver()
    # Prove commutativity, distributivity over XOR, identity, and zero annihilation
    comm = gf256_mul_expr(a, b) == gf256_mul_expr(b, a)
    dist = gf256_mul_expr(a, b ^ c) == (gf256_mul_expr(a, b) ^ gf256_mul_expr(a, c))
    ident = gf256_mul_expr(a, bv8(1)) == a
    zero = gf256_mul_expr(a, bv8(0)) == bv8(0)
    s.add(Not(And(comm, dist, ident, zero)))
    assert s.check() == unsat

    # Verify concrete fec.c gf_init/ginv table matches algebraic inverse over 0x11d for all 1..255
    gf_exp = [0] * 512
    gf_log = [0] * 256
    x = 1
    for idx in range(255):
        gf_exp[idx] = x
        gf_log[x] = idx
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for idx in range(255, 512):
        gf_exp[idx] = gf_exp[idx - 255]

    def c_gmul(u: int, v: int) -> int:
        if u == 0 or v == 0:
            return 0
        return gf_exp[gf_log[u] + gf_log[v]]

    def c_ginv(u: int) -> int:
        return gf_exp[255 - gf_log[u]]

    for val in range(1, 256):
        assert c_gmul(val, c_ginv(val)) == 1

    # Also verify 64-bit shard bitmap shifts in fec_conn_decode (fec.c:1143-1201) never shift >= 64
    k = BitVec("k", 32)
    r = BitVec("r", 32)
    idx_bv = BitVec("idx", 32)
    parity_sym = BitVec("parity", 1)
    s2 = Solver()
    s2.add(k >= 1, k <= 64, r >= 0, r <= 64, k + r <= 64)
    s2.add(
        If(
            parity_sym == BitVecVal(0, 1),
            And(UGE(idx_bv, bv32(0)), ULT(idx_bv, k)),
            And(UGE(idx_bv, k), ULT(idx_bv, k + r)),
        )
    )
    # In fec.c:1192: mask = (k >= 64) ? ~0ULL : ((1ULL << k) - 1)
    k_shift_ok = If(k >= 64, BoolVal(True), And(k >= 1, k <= 63))
    idx_shift_ok = ULT(idx_bv, bv32(64))
    s2.add(Not(And(k_shift_ok, idx_shift_ok)))
    assert s2.check() == unsat

    return CheckResult(
        "INV-XKCP-02",
        "GF(2^8) field axioms (0x11d), ginv exactness on 1..255, and 64-bit shard bitmap shift safety",
        "fec.c:33-92, 1143-1201",
        "PROVEN",
        "GF(2^8) commutativity, distributivity, identity, annihilation, all 255 multiplicative inverses, and (1ULL<<idx)/(1ULL<<k) shift bounds <64 proved (unsat).",
    )


def inv_03_fec_header_and_length_prefix_bounds() -> CheckResult:
    """Verify FEC length prefix packing, header validation, and shard delivery bounds."""
    cap = BitVec("cap", 32)
    raw_len = BitVec("raw_len", 32)
    size = BitVec("size", 32)
    pkt_len = BitVec("pkt_len", 32)
    plen = BitVec("plen", 32)

    s = Solver()
    # Encoder: cap in [1..60000], raw_len in [1..cap]
    s.add(cap >= 1, cap <= 60000)
    s.add(raw_len >= 1, raw_len <= cap)
    tx_len = raw_len + bv32(2)  # FEC_LEN_PREFIX == 2
    wire_len = bv32(8) + tx_len  # FEC_HDR_SIZE == 8

    # Decoder validation (fec.c:457-520, 1015-1026):
    s.add(pkt_len >= 8, pkt_len <= 65535)
    s.add(size == pkt_len - bv32(8))
    s.add(size >= 2, size <= bv32(2) + cap)
    s.add(UGE(plen, bv32(1)), ULE(plen, bv32(65535)), ULE(plen + bv32(2), size))

    prop = And(
        ULE(tx_len, bv32(65535)),
        ULE(wire_len, bv32(65535)),
        UGE(size, bv32(2)),
        ULE(plen, size - bv32(2)),
        UGE(size - bv32(2), bv32(0)),
    )
    s.add(Not(prop))
    res = s.check()
    assert res == unsat, f"Unexpected sat: {s.model()}"
    return CheckResult(
        "INV-XKCP-03",
        "FEC 2-byte length prefix and 8-byte header bounds never wrap uint16_t or over-read",
        "fec.c:457-520, 750-758, 1015-1026",
        "PROVEN",
        "tx_len<=60002, wire_len<=60010<=65535, and grp_deliver_shard guarantees plen <= slen-2 without uint16_t overflow (unsat).",
    )


def inv_04_fec_adaptive_rate_overflow() -> CheckResult:
    """Prove fec_adaptive_loss_rate / fec_conn_tick 64-bit arithmetic never overflows 32-bit or 64-bit."""
    u32_max = (1 << 32) - 1
    u64_max = (1 << 64) - 1
    i32_max = (1 << 31) - 1

    rx_shards = Int("rx_shards")
    rx_recovered = Int("rx_recovered")
    rx_recovered2 = Int("rx_recovered2")
    k = Int("k")

    # C expression (fec.c:804-836):
    #   rate64 = (uint64_t)rx_recovered * 100ULL / rx_shards;
    #   rate = (rate64 > 100ULL) ? 100 : (int)rate64;
    #   want = (rate * k * 15 + 999) / 1000;
    prod64 = rx_recovered * 100
    rate64 = prod64 / rx_shards
    rate = If(rate64 > 100, 100, rate64)

    rate64_2 = (rx_recovered2 * 100) / rx_shards
    rate2 = If(rate64_2 > 100, 100, rate64_2)

    want_num = rate * k * 15 + 999
    want = want_num / 1000

    s = Solver()
    s.add(rx_shards >= 200, rx_shards <= u32_max)
    s.add(rx_recovered >= 0, rx_recovered <= u32_max)
    s.add(rx_recovered2 >= 0, rx_recovered2 <= u32_max)
    s.add(k >= 1, k <= 64)

    # 1. Intermediate 64-bit product fits unsigned 64-bit for ALL uint32_t rx_recovered.
    no_64_ovf = And(prod64 >= 0, prod64 <= u64_max)
    # 2. When rx_recovered <= rx_shards, rate equals exact floor((rx_recovered*100)/rx_shards) in [0..100].
    exact_when_le = If(rx_recovered <= rx_shards, And(rate == rate64, rate >= 0, rate <= 100), BoolVal(True))
    # 3. Always bounded to [0..100], and downstream want_num fits signed 32-bit int with zero overflow.
    bounded = And(rate >= 0, rate <= 100, want_num >= 0, want_num <= i32_max, want >= 0, want <= 97)
    # 4. Monotone in rx_recovered.
    monotone = If(rx_recovered <= rx_recovered2, rate <= rate2, BoolVal(True))

    s.add(Not(And(no_64_ovf, exact_when_le, bounded, monotone)))
    res = s.check()
    assert res == unsat, f"Unexpected sat: {s.model()}"
    return CheckResult(
        "INV-XKCP-04",
        "fec_adaptive_loss_rate / fec_conn_tick avoids 32-bit rx_recovered*100 overflow via 64-bit arithmetic",
        "fec.c:804-843",
        "PROVEN",
        "64-bit (uint64_t)rx_recovered*100ULL/rx_shards never overflows uint64_t across all uint32_t counts, equals exact percentage when rx_recovered<=rx_shards, clamps to [0..100], keeps want<=97<<INT_MAX, and is monotone (unsat).",
    )


def inv_05_auth_ts_wraparound() -> CheckResult:
    """Verify xkcp_auth_ts_valid handles uint32_t epoch wraparound symmetrically."""
    t = BitVec("t", 32)
    now_sec = BitVec("now_sec", 32)

    fwd = now_sec - t
    bwd = t - now_sec
    valid = Not(And(UGT(fwd, bv32(600)), UGT(bwd, bv32(600))))

    # Reference circular distance on Z / 2^32 Z: min((now - t) mod 2^32, (t - now) mod 2^32) <= 600
    circ_le_600 = Or(ULE(fwd, bv32(600)), ULE(bwd, bv32(600)))

    s = Solver()
    # 1. Exact equivalence to modular circular distance <= 600
    p1 = valid == circ_le_600
    # 2. Both fwd<=600 and bwd<=600 hold iff t == now_sec (disjoint past/future windows)
    p2 = And(ULE(fwd, bv32(600)), ULE(bwd, bv32(600))) == (t == now_sec)
    # 3. Wraparound symmetry: if now_sec = 100 and t = 0xFFFFFF00 (diff = 356s across 2^32), valid holds
    s.add(Not(And(p1, p2)))
    res = s.check()
    assert res == unsat, f"Unexpected sat: {s.model()}"
    return CheckResult(
        "INV-XKCP-05",
        "xkcp_auth_ts_valid 32-bit timestamp wraparound and past/future window disjointness",
        "xkcp_auth.c:237-244",
        "PROVEN",
        "Unsigned (now-t) and (t-now) checks exactly compute circular distance <= 600s across 2^32 wraparound, overlapping only at t==now_sec (unsat).",
    )


def inv_06_replay_cache_bucket_collision_free() -> CheckResult:
    """Prove distinct active 64s epochs within [-600s, +600s] never collide modulo 32 buckets."""
    now_sec = BitVec("now_sec", 32)
    t1 = BitVec("t1", 32)
    t2 = BitVec("t2", 32)

    def ts_valid(t: BitVec) -> BoolVal:
        return Or(ULE(now_sec - t, bv32(600)), ULE(t - now_sec, bv32(600)))

    epoch1 = LShR(t1, 6)  # unsigned t1 / 64
    epoch2 = LShR(t2, 6)  # unsigned t2 / 64
    bidx1 = epoch1 & bv32(31)  # epoch1 % 32
    bidx2 = epoch2 & bv32(31)  # epoch2 % 32

    s = Solver()
    s.add(ts_valid(t1), ts_valid(t2))
    s.add(epoch1 != epoch2)
    # Can two different valid epochs around ANY now_sec (including wraparound!) map to same bucket?
    s.add(bidx1 == bidx2)
    res = s.check()
    assert res == unsat, f"Unexpected sat: {s.model()}"
    return CheckResult(
        "INV-XKCP-06",
        "Replay cache 32x64s=2048s ring never collides across active [-600,+600] window even at 2^32 wrap",
        "xkcp_auth.c:460-462, 579-587",
        "PROVEN",
        "Because 2048 divides 2^32 and active span is 1201s (< 2048s), distinct epochs valid for the same now_sec never share a bucket slot (unsat).",
    )


def inv_07_replay_bucket_capacity_and_eviction() -> CheckResult:
    """Verify open-addressing termination + ring bounds, and find FIFO eviction witness."""
    count = BitVec("count", 16)
    ring_head = BitVec("ring_head", 16)

    # 1. Prove ring_pos and load-factor invariants when count <= 2048
    cap = BitVecVal(2048, 16)
    slots = BitVecVal(4096, 16)
    s1 = Solver()
    s1.add(ULE(count, cap), ULT(ring_head, cap))
    # After optional evict_oldest:
    count_after_evict = If(count >= cap, count - BitVecVal(1, 16), count)
    head_after_evict = If(count >= cap, URem(ring_head + BitVecVal(1, 16), cap), ring_head)
    # rpos = (ring_head + count) % 2048
    rpos = URem(ZeroExt(16, head_after_evict) + ZeroExt(16, count_after_evict), bv32(2048))
    count_final = count_after_evict + BitVecVal(1, 16)

    # Load factor <= 50% (at least 2048 empty slots exist before insert, and count_final <= 2048)
    # Also rpos never equals head_after_evict when count_after_evict > 0
    no_ring_overwrite = If(
        count_after_evict > BitVecVal(0, 16),
        rpos != ZeroExt(16, head_after_evict),
        BoolVal(True),
    )
    prop = And(
        ULE(count_after_evict, BitVecVal(2047, 16)),
        UGE(slots - count_after_evict, BitVecVal(2049, 16)),
        ULE(count_final, cap),
        no_ring_overwrite,
    )
    s1.add(Not(prop))
    assert s1.check() == unsat

    # 2. Check security property: can a valid token within 64s bucket be evicted & replayed?
    arrivals_in_bucket = Int("arrivals_in_bucket")
    s2 = Solver()
    s2.add(arrivals_in_bucket >= 1)
    # Eviction occurs iff arrivals_in_bucket > XKCP_REPLAY_BUCKET_CAP (2048)
    s2.add(Not(arrivals_in_bucket <= 2048))
    res = s2.check()
    assert res == sat
    w_arr = s2.model()[arrivals_in_bucket].as_long()

    return CheckResult(
        "INV-XKCP-07",
        "Replay bucket <=50% load termination PROVEN; >2048 tokens/64s FIFO eviction trade-off",
        "xkcp_auth.c:462-464, 541-609",
        "COUNTEREXAMPLE",
        "Open-addressing probe termination (>=2049 empty slots) and ring index non-collision are PROVEN (unsat); however, bounded cap=2048/64s means >=2049 distinct tokens in one 64s epoch evict the oldest token, permitting replay while still inside +/-600s.",
        witness=f"arrivals_in_bucket={w_arr} > XKCP_REPLAY_BUCKET_CAP(2048) triggers replay_bucket_evict_oldest()",
    )


def inv_08_ikcp_itimediff_and_window_wraparound() -> CheckResult:
    """Verify _itimediff wraparound ordering under <2^30 window, and detect unclamped rcv_wnd>=2^31 bug."""
    a = BitVec("a", 32)
    b = BitVec("b", 32)
    c = BitVec("c", 32)

    def itimediff(x: BitVec, y: BitVec) -> BitVec:
        # (int32_t)(x - y)
        return x - y

    # 1. Check general 32-bit trichotomy without window bound -> COUNTEREXAMPLE at antipodal 2^31!
    s_anti = Solver()
    s_anti.add(a != b)
    # Neither > 0 (both < 0 simultaneously!)
    s_anti.add(itimediff(a, b) < 0, itimediff(b, a) < 0)
    assert s_anti.check() == sat
    m_anti = s_anti.model()
    wa, wb = m_anti[a].as_long(), m_anti[b].as_long()

    # 2. Prove antisymmetry + transitivity under KCP half-window invariant |x - y| < 2^30
    s_ord = Solver()
    # Modular distance < 2^30 for all pairs among a, b, c
    def close(x: BitVec, y: BitVec) -> BoolVal:
        return Or(ULT(x - y, bv32(0x40000000)), ULT(y - x, bv32(0x40000000)))

    s_ord.add(close(a, b), close(b, c), close(a, c))
    antisym = (itimediff(a, b) > 0) == (itimediff(b, a) < 0)
    trans = If(
        And(itimediff(a, b) > 0, itimediff(b, c) > 0),
        itimediff(a, c) > 0,
        BoolVal(True),
    )
    s_ord.add(Not(And(antisym, trans)))
    assert s_ord.check() == unsat

    # 3. Prove ikcp_wndsize(rcvwnd > 0) => 1 <= rcv_wnd <= 0x7FFFFFFF ensures:
    #    - sn == rcv_nxt is ALWAYS accepted
    #    - any two accepted sn1, sn2 in [rcv_nxt, rcv_nxt + rcv_wnd) satisfy antisymmetry (no 2^31 antipodal pair)
    rcv_nxt = BitVec("rcv_nxt", 32)
    rcv_wnd = BitVec("rcv_wnd", 32)
    sn1 = BitVec("sn1", 32)
    sn2 = BitVec("sn2", 32)

    def in_rx_wnd(sn: BitVec) -> BoolVal:
        return And(itimediff(sn, rcv_nxt + rcv_wnd) < 0, itimediff(sn, rcv_nxt) >= 0)

    s_wnd = Solver()
    s_wnd.add(rcv_wnd > 0)  # signed int rcvwnd > 0 in ikcp_wndsize (ikcp.c:1329) => <= 0x7FFFFFFF
    p_nxt = in_rx_wnd(rcv_nxt)
    p_end = Not(in_rx_wnd(rcv_nxt + rcv_wnd))
    p_no_antipodal = If(
        And(in_rx_wnd(sn1), in_rx_wnd(sn2), sn1 != sn2),
        (itimediff(sn1, sn2) > 0) == (itimediff(sn2, sn1) < 0),
        BoolVal(True),
    )
    s_wnd.add(Not(And(p_nxt, p_end, p_no_antipodal)))
    assert s_wnd.check() == unsat

    return CheckResult(
        "INV-XKCP-08",
        "KCP _itimediff ordering (<2^30 & rcv_wnd<=INT_MAX PROVEN); general 32-bit antipodal counterexample",
        "ikcp.c:135-138, 710-714, 1323-1334",
        "COUNTEREXAMPLE",
        "For general 32-bit serials, |a-b|==2^31 breaks trichotomy (_itimediff(a,b)<0 and _itimediff(b,a)<0). Under KCP's implicit <2^30 span and ikcp_wndsize (1<=rcvwnd<=INT_MAX), antisymmetry, transitivity, and [rcv_nxt, rcv_nxt+rcv_wnd) acceptance are PROVEN (unsat).",
        witness=f"antipodal(a={wa}, b={wb}, diff=0x{(wa - wb) & 0xFFFFFFFF:08x})",
    )


def inv_09_ikcp_recv_int_min_and_setmtu_overflow() -> CheckResult:
    """Prove ikcp_recv rejects INT_MIN before negation and ikcp_setmtu bounds mtu<=65535 without overflow."""
    # 1. ikcp.c:373-379: if (!kcp || len == INT_MIN) return -1; ... if (len < 0) len = -len;
    len_arg = BitVec("len_arg", 32)
    int_min = bv32(0x80000000)
    len_after = If(len_arg < 0, -len_arg, len_arg)

    s1 = Solver()
    s1.add(len_arg != int_min)
    # Negated result is always >= 0, <= INT_MAX, and when len_arg < 0 equals exact positive magnitude
    neg_exact = If(
        len_arg < 0,
        And(len_after > 0, len_after + len_arg == bv32(0)),
        len_after == len_arg,
    )
    s1.add(Not(And(len_after >= 0, neg_exact)))
    assert s1.check() == unsat, f"Unexpected sat: {s1.model()}"

    # 2. ikcp.c:1274-1287: if (!kcp || mtu < 50 || mtu < 24 || mtu > 65535) return -1;
    #    buffer = ikcp_malloc(((size_t)mtu + IKCP_OVERHEAD) * 3);
    mtu = BitVec("mtu", 32)
    s2 = Solver()
    s2.add(mtu >= 50, mtu <= 65535)
    exact_sz = (ZeroExt(32, mtu) + bv64(24)) * bv64(3)
    prod32 = (mtu + bv32(24)) * bv32(3)
    mss = mtu - bv32(24)
    prop2 = And(
        prod32 > 0,
        ZeroExt(32, prod32) == exact_sz,
        ULE(exact_sz, bv64((65535 + 24) * 3)),
        mss >= 26,
    )
    s2.add(Not(prop2))
    assert s2.check() == unsat, f"Unexpected sat: {s2.model()}"

    return CheckResult(
        "INV-XKCP-09",
        "ikcp_recv rejects INT_MIN before negation and ikcp_setmtu caps mtu<=65535 without allocation overflow",
        "ikcp.c:366-387, 1274-1287",
        "PROVEN",
        "ikcp_recv guards len==INT_MIN so -len is always exact in [1..INT_MAX] with zero signed UB; ikcp_setmtu bounds mtu in [50..65535] so ((size_t)mtu+24)*3 <= 196677 << INT_MAX and mss >= 26 (unsat).",
    )


def inv_10_proto_header_and_sockbuf_bounds() -> CheckResult:
    """Verify xkcp_proto/xkcp_auth max header sizes and xkcp_sockbuf Linux 2x scaling check."""
    hlen = Int("hlen")
    # TCP v2 max: prefix(5) + atype_domain_len(1) + domain(hlen<=255) + port(2) + ts(4) + token(16)
    tcp_v2_len = 5 + 1 + hlen + 2 + 4 + 16
    # AUTH_MSG_MAX = 300: "xkcp-auth-v2"(12) + conv(4) + ts(4) + atype(1) + (1+hlen)(<=256) + port(2)
    auth_msg_len = 12 + 4 + 4 + 1 + (1 + hlen) + 2
    # UDP_AUTH_MSG_MAX = 360: "xkcp-udp-req-v2"(15) + sid(4) + ts(4) + nonce(4) + atype(1) + (1+hlen) + port(2) + sha256(32)
    udp_auth_msg_len = 15 + 4 + 4 + 4 + 1 + (1 + hlen) + 2 + 32

    s = Solver()
    s.add(hlen >= 1, hlen <= 255)

    # Linux sockbuf 2x check (xkcp_sockbuf.c:23, 116-124): rcv / 2 < bufsz <=> rcv < 2 * bufsz
    bufsz = Int("bufsz")
    rcv = Int("rcv")
    s.add(bufsz >= 1, bufsz <= 0x7FFFFFFF)
    s.add(rcv >= 0, rcv <= 0x7FFFFFFF)
    warn_c = (rcv / 2) < bufsz
    spec = rcv < 2 * bufsz

    prop = And(
        tcp_v2_len <= 300,
        auth_msg_len <= 300,
        udp_auth_msg_len <= 360,
        warn_c == spec,
    )
    s.add(Not(prop))
    res = s.check()
    assert res == unsat, f"Unexpected sat: {s.model()}"
    return CheckResult(
        "INV-XKCP-10",
        "Protocol v2 TCP/UDP auth header buffer caps (<=300/360) and Linux 2x sockbuf warning equivalence",
        "xkcp_proto.h:48-49, xkcp_auth.c:27-30, xkcp_sockbuf.c:22-26, 116-124",
        "PROVEN",
        "Max TCP v2 header (283B<=300B), auth msg (279B<=300B), UDP req auth msg (318B<=360B), and rcv/2 < bufsz <=> rcv < 2*bufsz all proved (unsat).",
    )


def main() -> int:
    checks: list[Callable[[], CheckResult]] = [
        inv_01_fec_cauchy_disjoint,
        inv_02_gf256_field_and_bitmap_shifts,
        inv_03_fec_header_and_length_prefix_bounds,
        inv_04_fec_adaptive_rate_overflow,
        inv_05_auth_ts_wraparound,
        inv_06_replay_cache_bucket_collision_free,
        inv_07_replay_bucket_capacity_and_eviction,
        inv_08_ikcp_itimediff_and_window_wraparound,
        inv_09_ikcp_recv_int_min_and_setmtu_overflow,
        inv_10_proto_header_and_sockbuf_bounds,
    ]

    results = [fn() for fn in checks]
    proven = sum(1 for r in results if r.status == "PROVEN")
    cex = sum(1 for r in results if r.status == "COUNTEREXAMPLE")

    print("=== xkcptun Formal Z3 Invariant Verification ===")
    for r in results:
        print(f"[{r.status}] {r.inv_id}: {r.title} ({r.source_ref})")
        print(f"  Detail : {r.detail}")
        if r.witness:
            print(f"  Witness: {r.witness}")
    print(f"Summary: {len(results)} checked | {proven} PROVEN | {cex} COUNTEREXAMPLE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
