`default_nettype none

//======================================================================
// fpga_top.sv (Versi Final SHA-512 dengan SPI FSM Emas dari SHA-256)
//======================================================================

module top_fpga #(
    parameter USE_SPI = 1 // 1: Aktifkan mode SPI, 0: Aktifkan mode I2C
)(
    input  logic clk,       // Hubungkan ke PIN Clock Utama (misal: 50MHz)

    // --- Pin I2C Fisik ---
    inout  wire  i2c_scl,
    inout  wire  i2c_sda,

    // --- Pin SPI Fisik ---
    input  logic spi_sclk,  
    input  logic spi_cs_n,   
    input  logic spi_mosi,  
    output logic spi_miso   
);

    // =========================================================================
    // 1. Logika Power-on-Reset
    // =========================================================================
    logic rst;
    logic [7:0] reset_counter = 8'h00;
    always_ff @(posedge clk) begin
        if (reset_counter != 8'hFF) reset_counter <= reset_counter + 1;
    end
    assign rst = (reset_counter == 8'hFF) ? 1'b0 : 1'b1;

    // =========================================================================
    // 2. BUS AXI-LITE (Jalur Bersama)
    // =========================================================================
    logic [15:0] axil_awaddr, axil_araddr;
    logic        axil_awvalid, axil_arvalid, axil_awready, axil_arready;
    logic [31:0] axil_wdata, axil_rdata;
    logic [3:0]  axil_wstrb;
    logic        axil_wvalid, axil_rvalid, axil_wready, axil_rready;
    logic [1:0]  axil_bresp, axil_rresp;
    logic        axil_bvalid, axil_bready;

    // =========================================================================
    // 3. INSTANSIASI CONTROL LOGIC & SHA512 CORE (PERUBAHAN HANYA DI SINI)
    // =========================================================================
    logic         sha_init, sha_next, sha_digest_valid, sha_ready;
    logic [1023:0] sha_block;  // SHA-512 butuh 1024-bit block
    logic [511:0] sha_digest;  // SHA-512 butuh 512-bit digest

    control_logic FSM (
        .clk(clk), .rst(rst),
        // Koneksi ke Bus AXI-Lite
        .s_axil_awaddr(axil_awaddr), .s_axil_awvalid(axil_awvalid), .s_axil_awready(axil_awready),
        .s_axil_wdata(axil_wdata),   .s_axil_wstrb(axil_wstrb),   .s_axil_wvalid(axil_wvalid), .s_axil_wready(axil_wready),
        .s_axil_bresp(axil_bresp),   .s_axil_bvalid(axil_bvalid), .s_axil_bready(axil_bready),
        .s_axil_araddr(axil_araddr), .s_axil_arvalid(axil_arvalid), .s_axil_arready(axil_arready),
        .s_axil_rdata(axil_rdata),   .s_axil_rresp(axil_rresp),   .s_axil_rvalid(axil_rvalid), .s_axil_rready(axil_rready),
        
        // Koneksi ke SHA512 Core
        .sha_init_o(sha_init), .sha_next_o(sha_next), .sha_block_o(sha_block),
        .sha_digest_i(sha_digest), .sha_digest_valid_i(sha_digest_valid), .sha_ready_i(sha_ready)
    );

    sha512_core sha512_engine (
        .clk(clk), 
        .reset_n(~rst),
        .init(sha_init), 
        .next(sha_next),
        .mode(2'b11),            // Mode SHA-512
        .work_factor(1'b0),      // Hardcoded untuk base SHA-512
        .work_factor_num(32'h0),
        .block(sha_block), 
        .ready(sha_ready),
        .digest(sha_digest), 
        .digest_valid(sha_digest_valid)
    );

    // =========================================================================
    // 4. KENDALI MULTIPLEXER (I2C vs SPI) -> DRIVER AXI-LITE
    // =========================================================================
    generate
        if (USE_SPI == 0) begin : I2C_MASTER_MODE
            // -----------------------------------------------------------------
            // MODE I2C (Menggunakan Wrapper AXI-Lite)
            // -----------------------------------------------------------------
            wire scl_i, scl_o, scl_t, sda_i, sda_o, sda_t;
            assign scl_i = i2c_scl; assign i2c_scl = scl_t ? 1'bz : scl_o;
            assign sda_i = i2c_sda; assign i2c_sda = sda_t ? 1'bz : sda_o;

            i2c_slave_axil_master #(
                .DATA_WIDTH(32), .ADDR_WIDTH(16)
            ) i2c_bridge (
                .clk(clk), .rst(rst),
                .i2c_scl_i(scl_i), .i2c_scl_o(scl_o), .i2c_scl_t(scl_t),
                .i2c_sda_i(sda_i), .i2c_sda_o(sda_o), .i2c_sda_t(sda_t),
                
                // Sambung langsung ke Bus AXI-Lite
                .m_axil_awaddr(axil_awaddr), .m_axil_awprot(), .m_axil_awvalid(axil_awvalid), .m_axil_awready(axil_awready),
                .m_axil_wdata(axil_wdata),   .m_axil_wstrb(axil_wstrb),   .m_axil_wvalid(axil_wvalid), .m_axil_wready(axil_wready),
                .m_axil_bresp(axil_bresp),   .m_axil_bvalid(axil_bvalid), .m_axil_bready(axil_bready),
                .m_axil_araddr(axil_araddr), .m_axil_arprot(), .m_axil_arvalid(axil_arvalid), .m_axil_arready(axil_arready),
                .m_axil_rdata(axil_rdata),   .m_axil_rresp(axil_rresp),   .m_axil_rvalid(axil_rvalid), .m_axil_rready(axil_rready),
                
                .enable(1'b1), .device_address(7'h50),
                .bus_addressed(), .bus_active(), .busy()
            );

            // Matikan pin SPI agar tidak floating/konflik
            assign spi_miso = 1'bz;

        end else begin : SPI_MASTER_MODE
            // -----------------------------------------------------------------
            // MODE SPI (SAMA PERSIS DENGAN SHA-256 YANG BERHASIL)
            // -----------------------------------------------------------------
            // --- 1. DIGITAL FILTER (DEBOUNCER) ANTI CROSSTALK KABEL ---
            logic [2:0] sck_sr, mosi_sr, cs_sr;
            logic sck_clean, mosi_clean, cs_clean;
            always_ff @(posedge clk) begin
                sck_sr <= {sck_sr[1:0], spi_sclk};
                if (sck_sr == 3'b111) sck_clean <= 1'b1;
                else if (sck_sr == 3'b000) sck_clean <= 1'b0;

                mosi_sr <= {mosi_sr[1:0], spi_mosi};
                if (mosi_sr == 3'b111) mosi_clean <= 1'b1;
                else if (mosi_sr == 3'b000) mosi_clean <= 1'b0;

                cs_sr <= {cs_sr[1:0], spi_cs_n};
                if (cs_sr == 3'b111) cs_clean <= 1'b1;
                else if (cs_sr == 3'b000) cs_clean <= 1'b0;
            end

            // --- 2. DETEKSI TEPI (EDGE DETECTION) DARI SINYAL BERSIH ---
            logic sck_prev;
            always_ff @(posedge clk) sck_prev <= sck_clean;
            wire sck_rise = (sck_clean == 1'b1 && sck_prev == 1'b0);
            wire sck_fall = (sck_clean == 1'b0 && sck_prev == 1'b1);
            wire cs_active = ~cs_clean;

            // --- 3. FSM SPI (BYTE ALIGNED) ---
            logic [7:0] spi_byte_cnt, spi_rx_byte, spi_cmd;
            logic [2:0] spi_bit_cnt;
            logic [15:0] spi_axi_addr;
            logic [31:0] spi_axi_wdata, spi_tx_shift_reg;
            logic        spi_axi_wvalid_reg, spi_axi_arvalid_reg;

            assign axil_awaddr  = spi_axi_addr;
            assign axil_awvalid = spi_axi_wvalid_reg;
            assign axil_wdata   = spi_axi_wdata;
            assign axil_wstrb   = 4'b1111;
            assign axil_wvalid  = spi_axi_wvalid_reg;
            assign axil_bready  = 1'b1;
            assign axil_araddr  = spi_axi_addr;
            assign axil_arvalid = spi_axi_arvalid_reg;
            assign axil_rready  = 1'b1;

            always_ff @(posedge clk) begin
                if (!cs_active) begin
                    spi_bit_cnt <= 0; spi_byte_cnt <= 0;
                    spi_axi_wvalid_reg <= 0; spi_axi_arvalid_reg <= 0;
                    spi_miso <= 0;
                end else begin
                    if (axil_wready && spi_axi_wvalid_reg) spi_axi_wvalid_reg <= 0;
                    if (axil_arready && spi_axi_arvalid_reg) spi_axi_arvalid_reg <= 0;
                    if (axil_rvalid && axil_rready) spi_tx_shift_reg <= axil_rdata;

                    if (sck_rise) begin
                        spi_rx_byte <= {spi_rx_byte[6:0], mosi_clean};
                        spi_bit_cnt <= spi_bit_cnt + 1;
                        if (spi_bit_cnt == 7) begin
                            spi_bit_cnt <= 0;
                            spi_byte_cnt <= spi_byte_cnt + 1;
                            case (spi_byte_cnt)
                                0: spi_cmd <= {spi_rx_byte[6:0], mosi_clean};
                                1: spi_axi_addr[15:8] <= {spi_rx_byte[6:0], mosi_clean};
                                2: begin 
                                     spi_axi_addr[7:0] <= {spi_rx_byte[6:0], mosi_clean};
                                     if (spi_cmd == 8'h00) spi_axi_arvalid_reg <= 1'b1; 
                                   end
                                3: spi_axi_wdata[7:0]   <= {spi_rx_byte[6:0], mosi_clean};
                                4: spi_axi_wdata[15:8]  <= {spi_rx_byte[6:0], mosi_clean};
                                5: spi_axi_wdata[23:16] <= {spi_rx_byte[6:0], mosi_clean};
                                6: begin
                                     spi_axi_wdata[31:24] <= {spi_rx_byte[6:0], mosi_clean};
                                     if (spi_cmd == 8'h01) spi_axi_wvalid_reg <= 1'b1;
                                   end
                            endcase
                        end
                    end

                    if (sck_fall) begin
                        if (spi_byte_cnt >= 3) begin
                            spi_miso <= spi_tx_shift_reg[31];
                            spi_tx_shift_reg <= {spi_tx_shift_reg[30:0], 1'b0};
                        end else spi_miso <= 0;
                    end
                end
            end
            assign i2c_scl = 1'bz; assign i2c_sda = 1'bz;
        end
    endgenerate

endmodule