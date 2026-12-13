# Quartus results of the six measured bitstreams

Toolchain: Intel Quartus Prime Lite 18.1.0 Build 625 · Device: Cyclone V SX 5CSXFC6D6F31C6 ·
Timing model: Slow 1100 mV 85 °C · Constraint: `create_clock -name clk_in -period 20.0 [get_ports {clk}]`,
`derive_pll_clocks`, `derive_clock_uncertainty` (identical for all variants).

Power is a post-fit estimate with default toggle rates (Power Analyzer confidence: low).

| Variant | Front end | ALMs | Registers | Memory bits | Pins | Fmax clk_in (MHz) | Total (mW) | Dynamic (mW) | Static (mW) | I/O (mW) |
|---|---|---|---|---|---|---|---|---|---|---|
| HMAC-SHA1 | I2C | 1,158 | 2,107 | 0 | 7 | 89.79 | 432.12 | 11.79 | 411.30 | 9.03 |
| HMAC-SHA1 | SPI | 1,290 | 2,156 | 0 | 7 | 97.48 | 431.56 | 11.42 | 411.29 | 8.85 |
| HMAC-SHA256 | I2C | 1,513 | 2,584 | 0 | 7 | 75.89 | 437.00 | 15.57 | 411.33 | 10.10 |
| HMAC-SHA256 | SPI | 1,675 | 2,577 | 0 | 7 | 79.90 | 438.13 | 16.97 | 411.33 | 9.83 |
| HMAC-SHA512 | I2C | 3,433 | 5,726 | 4,608 | 7 | 75.95 | 461.14 | 39.81 | 411.48 | 9.85 |
| HMAC-SHA512 | SPI | 3,565 | 5,648 | 4,608 | 7 | 79.41 | 462.41 | 41.25 | 411.49 | 9.68 |
