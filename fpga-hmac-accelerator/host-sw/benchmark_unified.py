#!/usr/bin/env python3
"""
Unified benchmark for the FPGA HMAC module (BEEI revision, paper ID 15134).

One script for every measurement the reviewers asked for:
  * end-to-end latency over I2C or SPI, with a per-phase breakdown
    (challenge write / start command / status polling / response read)
  * hardware cycle counter (core latency)
  * software baseline (Python hmac on the host)
  * mean, SD, min, max and n for everything
  * raw per-iteration data saved to CSV, plus a JSON summary
  * system information (kernel, CPU governor, I2C clock, SPI speed)

The register access functions are copied from the authors' own scripts
(test_hmac_fpga_*.py for I2C, the SPI benchmark for SPI), so the bus traffic
is the same as in the original measurements.

Examples (run on the Raspberry Pi):
  python3 benchmark_unified.py --iface sw   --variant sha256 --n 1000
  python3 benchmark_unified.py --iface i2c  --variant sha256 --n 100 --load-key
  python3 benchmark_unified.py --iface spi  --variant sha256 --n 100
  python3 benchmark_unified.py --replay     --iface i2c --variant sha256

Recommended measurement conditions (write them in the paper):
  sudo cpupower frequency-set -g performance   # or echo performance > .../scaling_governor
  run from SSH/console without the desktop, close other programs,
  and pin to one core:  taskset -c 3 python3 benchmark_unified.py ...
"""
import argparse
import csv
import hashlib
import hmac
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from datetime import datetime

# Keys embedded in the final HDL (localparam SHARED_SECRET_KEY in each
# control_logic.sv). SHA-1 and SHA-256 share a 512-bit key; SHA-512 uses its
# own 1024-bit key. They must match the bitstream exactly.
KEY_512BIT = bytes.fromhex(
    "2f2f42e189b18afb8f03dd418226b7ae71bd93a42b36b077551af1612b99d23b"
    "08adffaa9cf5af1f67a7aa3baba88ae348d697ad35713f391d22313d63e7f4b7"
)
KEY_1024BIT = bytes.fromhex(
    "ea291700a5318ca1ed4eca1740dae8ad48b03be210a149550428e4d7d041bbcd"
    "e3e659e49b3c212bc065d75649892305fd18e2c582523a641beced54306b86b8"
    "9c4379658e9655329bfc0f42466044adae8b2d1ad89349aeee2fd77023ab72e9"
    "d93fa5cfd04a4864ea3e4a75aeb059c2fbf41b9fdf76169aa6e2d0eb35e4b4b7"
)
SHARED_SECRET_KEY = KEY_512BIT  # kept for backward compatibility

# ---------------------------------------------------------------- variants --
# Addresses follow the authors' HDL / scripts. CHECK these against the final
# bitstream before running (especially SHA-512 KEY/MSG/DIGEST bases).
VARIANTS = {
    "sha1":   dict(algo=hashlib.sha1,   key=64,  msg=64,  dig=20, keybytes=KEY_512BIT,
                   KEY=0x0010, MSG=0x0050, DIGEST=0x0090),
    "sha256": dict(algo=hashlib.sha256, key=64,  msg=64,  dig=32, keybytes=KEY_512BIT,
                   KEY=0x0010, MSG=0x0050, DIGEST=0x0090),
    "sha512": dict(algo=hashlib.sha512, key=128, msg=128, dig=64, keybytes=KEY_1024BIT,
                   KEY=0x0010, MSG=0x0090, DIGEST=0x0110),
}
ADDR_CTRL, ADDR_STATUS, ADDR_LATENCY = 0x0000, 0x0004, 0x0008
STATUS_READY_MASK = 0b11          # bit1 idle, bit0 done (as in the SPI script)
FPGA_CLOCK_MHZ = 50.0
POLL_TIMEOUT_S = 2.0




# --------------------------------------------------------------- transports --
class I2CBus:
    def __init__(self, bus=1, addr=0x50):
        from smbus2 import SMBus, i2c_msg
        self._msg = i2c_msg
        self.bus = SMBus(bus)
        self.addr = addr
        self.transactions = 0

    def write(self, reg, value):
        payload = list(reg.to_bytes(2, "big") + value.to_bytes(4, "little"))
        self.bus.i2c_rdwr(self._msg.write(self.addr, payload))
        self.transactions += 1

    def read(self, reg):
        w = self._msg.write(self.addr, list(reg.to_bytes(2, "big")))
        r = self._msg.read(self.addr, 4)
        self.bus.i2c_rdwr(w, r)
        self.transactions += 1
        return int.from_bytes(bytes(list(r)), "little")

    def close(self):
        self.bus.close()


class SPIBus:
    def __init__(self, bus=0, dev=0, speed=2_000_000):
        import spidev
        self.spi = spidev.SpiDev()
        self.spi.open(bus, dev)
        self.spi.max_speed_hz = speed
        self.spi.mode = 0b00
        self.transactions = 0

    def write(self, reg, value):
        d = value.to_bytes(4, "little")
        self.spi.xfer2([0x01, (reg >> 8) & 0xFF, reg & 0xFF, d[0], d[1], d[2], d[3], 0x00])
        self.transactions += 1

    def read(self, reg):
        resp = self.spi.xfer2([0x00, (reg >> 8) & 0xFF, reg & 0xFF, 0, 0, 0, 0, 0])
        self.transactions += 1
        return int.from_bytes(bytes(resp[3:7]), "big")

    def close(self):
        self.spi.close()


def write_buffer(bus, base, data):
    for i in range(0, len(data), 4):
        bus.write(base + i, int.from_bytes(data[i:i + 4], "little"))


def read_buffer(bus, base, length):
    out = bytearray()
    for i in range(0, length, 4):
        out.extend(bus.read(base + i).to_bytes(4, "little"))
    return bytes(out[:length])


# --------------------------------------------------------------- measurement --
def one_session(bus, v, key):
    """One authentication session with phase timestamps (all in seconds)."""
    nonce = os.urandom(v["msg"])
    tx0 = bus.transactions
    t0 = time.perf_counter()
    write_buffer(bus, v["MSG"], nonce)                 # phase 1: challenge
    t1 = time.perf_counter()
    bus.write(ADDR_CTRL, 1)                            # phase 2: start
    t2 = time.perf_counter()
    polls = 0                                          # phase 3: polling
    while True:
        polls += 1
        if (bus.read(ADDR_STATUS) & STATUS_READY_MASK) == STATUS_READY_MASK:
            break
        if time.perf_counter() - t2 > POLL_TIMEOUT_S:
            raise RuntimeError("hardware timeout")
    t3 = time.perf_counter()
    resp = read_buffer(bus, v["DIGEST"], v["dig"])     # phase 4: response
    t4 = time.perf_counter()
    tx_timed = bus.transactions - tx0

    # outside the timed interval: verification and cycle counter
    expected = hmac.new(key, nonce, v["algo"]).digest()
    cycles = bus.read(ADDR_LATENCY)
    us = 1e6
    return {
        "total_us": (t4 - t0) * us,
        "challenge_us": (t1 - t0) * us,
        "start_us": (t2 - t1) * us,
        "poll_us": (t3 - t2) * us,
        "response_us": (t4 - t3) * us,
        "polls": polls,
        "bus_transactions": tx_timed,
        "cycles": cycles,
        "core_us": cycles / FPGA_CLOCK_MHZ,
        "ok": int(resp == expected),
    }


def software_baseline(v, key, n):
    rows = []
    for _ in range(n):
        nonce = os.urandom(v["msg"])
        t0 = time.perf_counter_ns()
        hmac.new(key, nonce, v["algo"]).digest()
        rows.append({"sw_us": (time.perf_counter_ns() - t0) / 1000.0})
    return rows


def replay_test(bus, v, key):
    """Protocol-level replay: record (N1,R1), then present R1 for fresh N2."""
    n1 = os.urandom(v["msg"])
    write_buffer(bus, v["MSG"], n1); bus.write(ADDR_CTRL, 1)
    while (bus.read(ADDR_STATUS) & STATUS_READY_MASK) != STATUS_READY_MASK:
        pass
    r1 = read_buffer(bus, v["DIGEST"], v["dig"])
    n2 = os.urandom(v["msg"])
    r2_expected = hmac.new(key, n2, v["algo"]).digest()
    accepted = hmac.compare_digest(r1, r2_expected)
    return {"r1_matches_n1": hmac.compare_digest(r1, hmac.new(key, n1, v["algo"]).digest()),
            "replayed_r1_accepted_for_n2": accepted}


# -------------------------------------------------------------------- utils --
def stats(values):
    return {
        "n": len(values),
        "mean": statistics.mean(values),
        "sd": statistics.stdev(values) if len(values) > 1 else 0.0,
        "min": min(values),
        "max": max(values),
        "median": statistics.median(values),
    }


def read_cmd(cmd):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True,
                              timeout=5).stdout.strip()
    except Exception as e:  # noqa: BLE001
        return f"n/a ({e})"


def system_info(args):
    info = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "python": sys.version.split()[0],
        "kernel": platform.release(),
        "cpu_governor": read_cmd("cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
        "cpu_freq_khz": read_cmd("cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq"),
        "cpu_affinity": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else "n/a",
        "load_avg": os.getloadavg() if hasattr(os, "getloadavg") else "n/a",
        "boot_config_i2c_spi": read_cmd(
            "grep -hiE 'i2c|spi' /boot/config.txt /boot/firmware/config.txt 2>/dev/null"),
    }
    # Actual I2C bus clock as configured in the device tree (big-endian u32)
    # Locate the I2C controller node: works on Pi 4 and Pi 5 (RP1), with or
    # without /sys/class/i2c-adapter.
    adapter = read_cmd(f"readlink -f /sys/bus/i2c/devices/i2c-{args.i2c_bus}")
    info["i2c_adapter_path"] = adapter
    raw = read_cmd(
        f"for p in '{adapter}/of_node' \"$(dirname '{adapter}')/of_node\"; do "
        f"[ -f \"$p/clock-frequency\" ] && xxd -p \"$p/clock-frequency\" && break; done")
    info["host_model"] = read_cmd("tr -d '\\0' < /proc/device-tree/model")
    try:
        info["i2c_clock_hz"] = int(raw, 16)
    except ValueError:
        info["i2c_clock_hz"] = f"unknown (raw: {raw!r})"
    if args.iface == "spi":
        info["spi_speed_hz"] = args.spi_speed
    return info


# --------------------------------------------------------------------- main --
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", choices=["i2c", "spi", "sw"], required=True)
    ap.add_argument("--variant", choices=list(VARIANTS), required=True)
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--warmup", type=int, default=10, help="untimed warm-up runs")
    ap.add_argument("--load-key", action="store_true",
                    help="write SHARED_SECRET_KEY to ADDR_KEY once before measuring (I2C build)")
    ap.add_argument("--replay", action="store_true", help="run the replay test instead")
    ap.add_argument("--i2c-bus", type=int, default=1)
    ap.add_argument("--i2c-addr", type=lambda s: int(s, 0), default=0x50)
    ap.add_argument("--spi-speed", type=int, default=2_000_000)
    ap.add_argument("--outdir", default="results")
    args = ap.parse_args()

    v = VARIANTS[args.variant]
    key = v["keybytes"]
    os.makedirs(args.outdir, exist_ok=True)
    tag = f"{args.iface}_{args.variant}_{datetime.now():%Y%m%d_%H%M%S_%f}"  # microseconds: no overwrite
    info = system_info(args)
    print(json.dumps(info, indent=2))

    if args.iface == "sw":
        for _ in range(args.warmup):
            hmac.new(key, os.urandom(v["msg"]), v["algo"]).digest()
        rows = software_baseline(v, key, args.n)
        summary = {"sw_us": stats([r["sw_us"] for r in rows])}
    else:
        bus = I2CBus(args.i2c_bus, args.i2c_addr) if args.iface == "i2c" else SPIBus(speed=args.spi_speed)
        try:
            if args.load_key:
                write_buffer(bus, v["KEY"], key.ljust(v["key"], b"\x00"))
            if args.replay:
                res = replay_test(bus, v, key)
                print(json.dumps(res, indent=2))
                with open(os.path.join(args.outdir, f"replay_{tag}.json"), "w") as f:
                    json.dump({"system": info, "result": res}, f, indent=2)
                return
            for _ in range(args.warmup):
                one_session(bus, v, key)
            rows = [one_session(bus, v, key) for _ in range(args.n)]
        finally:
            bus.close()
        bad = sum(1 for r in rows if not r["ok"])
        summary = {k: stats([r[k] for r in rows]) for k in
                   ["total_us", "challenge_us", "start_us", "poll_us", "response_us",
                    "core_us", "polls", "bus_transactions"]}
        summary["verification_failures"] = bad

    with open(os.path.join(args.outdir, f"raw_{tag}.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    with open(os.path.join(args.outdir, f"summary_{tag}.json"), "w") as f:
        json.dump({"args": vars(args), "system": info, "summary": summary}, f, indent=2)

    print(f"\n=== {args.iface.upper()} / {args.variant.upper()} / n={args.n} ===")
    for k, s in summary.items():
        if isinstance(s, dict):
            print(f"{k:18s} mean {s['mean']:12.2f}  sd {s['sd']:10.2f}  "
                  f"min {s['min']:12.2f}  max {s['max']:12.2f}  n {s['n']}")
        else:
            print(f"{k:18s} {s}")
    print(f"\nSaved to {args.outdir}/raw_{tag}.csv and summary_{tag}.json")


if __name__ == "__main__":
    main()
