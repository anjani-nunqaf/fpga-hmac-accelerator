# Release v1.0-beei — artefacts for the BEEI paper

This release contains the design, scripts, and raw data used in:

> Medi, A. M. Nunqaf, and M. H. Santriaji, "System-level evaluation of FPGA-based HMAC
> authentication for low-bandwidth peripherals," *Bulletin of Electrical Engineering and
> Informatics* (under revision, Paper ID 15134).

## Contents

| Folder | What it contains |
|---|---|
| `hdl/sha1`, `hdl/sha256`, `hdl/sha512` | Final SystemVerilog design per variant: `control_logic.sv` (FSM, register map, embedded key), top level with the `USE_SPI` parameter (0 = I2C, 1 = SPI), I2C bridge (verilog-i2c, A. Forencich), vendored Secworks SHA cores, and the `.sdc` timing constraint |
| `host-sw/benchmark_unified.py` | Benchmark used for all reported measurements (I2C, SPI, software baseline, replay test) |
| `data/results/` | Raw per-session CSV files and JSON summaries (incl. system information) for every run |
| `reports/QUARTUS_REPORTS.md` | Fitter, Timing Analyzer and Power Analyzer results for the six measured bitstreams |

## Measurement setup (summary)

- Host: Raspberry Pi 5 Model B (BCM2712, Cortex-A76, 2.4 GHz), kernel 6.18.60, Python 3.13.5
- I2C: 100 kHz (`dtparam=i2c_arm_baudrate=100000`), FPGA address 0x50
- SPI: SPI0 / CE0, mode 0, 2 MHz
- FPGA: Terasic DE10-Standard, Cyclone V SX 5CSXFC6D6F31C6, 50 MHz; Quartus Prime Lite 18.1.0
- Conditions: headless (SSH), governor `performance`, process pinned with `taskset -c 3`

## Reproducing the measurements

Build the variant in Quartus with `USE_SPI = 0` (I2C) or `1` (SPI), load the bitstream, then on the Raspberry Pi:

```
echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor
taskset -c 3 python3 benchmark_unified.py --iface sw  --variant sha256 --n 1000
taskset -c 3 python3 benchmark_unified.py --iface i2c --variant sha256 --n 100
taskset -c 3 python3 benchmark_unified.py --iface spi --variant sha256 --n 100
taskset -c 3 python3 benchmark_unified.py --replay --iface i2c --variant sha256
```

Replace `sha256` with `sha1` or `sha512` for the other variants. Results are written to `results/`.

## Note on the embedded keys

The keys in `control_logic.sv` are demonstration keys for this study. Because they are
published here, they must not be used in any deployed device.
