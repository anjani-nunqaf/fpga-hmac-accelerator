# hmacsha512.sdc
# File Kendala Waktu untuk Proyek HMAC-SHA512

# 1. Definisikan clock utama yang masuk ke FPGA
# Ganti 50.0 dengan frekuensi clock Anda jika berbeda (misal 100.0 untuk 100 MHz)
# Ganti "clk" dengan nama port clock top-level Anda jika berbeda
create_clock -name "clk_in" -period 20.0 [get_ports {clk}]

# 2. Aturan umum untuk memberitahu Timing Analyzer agar bekerja
derive_pll_clocks
derive_clock_uncertainty