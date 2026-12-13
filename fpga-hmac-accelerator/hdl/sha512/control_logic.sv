`default_nettype none

//======================================================================
// control_logic.sv (Versi Rilis Final untuk Protokol Challenge-Response)
// - Fitur debug telah dihapus untuk optimisasi.
//======================================================================
module control_logic (
    input  logic         clk,
    input  logic         rst,

    //--- Antarmuka AXI-Lite Slave
    input  logic [15:0] s_axil_awaddr, input  logic s_axil_awvalid, output logic s_axil_awready,
    input  logic [31:0] s_axil_wdata,  input  logic [3:0]  s_axil_wstrb, input  logic s_axil_wvalid,
    output logic s_axil_wready, output logic [1:0]  s_axil_bresp, output logic s_axil_bvalid,
    input  logic s_axil_bready, input  logic [15:0] s_axil_araddr, input  logic s_axil_arvalid,
    output logic s_axil_arready, output logic [31:0] s_axil_rdata,  output logic [1:0]  s_axil_rresp,
    output logic s_axil_rvalid,  input  logic s_axil_rready,

    //--- Antarmuka ke SHA512 Core
    output logic         sha_init_o,
    output logic         sha_next_o,
    output logic [1023:0] sha_block_o,
    input  logic [511:0] sha_digest_i,
    input  logic         sha_digest_valid_i,
    input  logic         sha_ready_i
);

    // Peta Register (disederhanakan)
    localparam ADDR_CTRL   = 16'h0000;
    localparam ADDR_STATUS = 16'h0004;
    localparam ADDR_LATENCY= 16'h0008;
    localparam ADDR_MSG    = 16'h0090; // Untuk Challenge (Nonce)
    localparam ADDR_DIGEST = 16'h0110; // Untuk Response (Digest)

    // Kunci Rahasia Permanen
    localparam [1023:0] SHARED_SECRET_KEY = 1024'hea291700a5318ca1ed4eca1740dae8ad48b03be210a149550428e4d7d041bbcde3e659e49b3c212bc065d75649892305fd18e2c582523a641beced54306b86b89c4379658e9655329bfc0f42466044adae8b2d1ad89349aeee2fd77023ab72e9d93fa5cfd04a4864ea3e4a75aeb059c2fbf41b9fdf76169aa6e2d0eb35e4b4b7;

    // Konstanta HMAC
    localparam [1023:0] IPAD = {128{8'h36}};
    localparam [1023:0] OPAD = {128{8'h5C}};

    // Register Internal
    logic [1023:0] msg_buffer; // key_buffer tidak lagi diperlukan
    logic [511:0]  inner_hash_reg, final_digest_reg;
    logic          status_done_reg, start_cmd;
    logic [31:0]   latency_counter;
    logic          fsm_is_running;

    // FSM
    typedef enum { IDLE, INNER_HASH1, INNER_HASH2, INNER_HASH_PAD, INNER_HASH_WAIT,
                   OUTER_HASH1, OUTER_HASH2, OUTER_HASH_WAIT, DONE } state_t;
    state_t state_reg, state_next;

    // FSM Logic
    always_ff @(posedge clk or posedge rst) begin if (rst) state_reg <= IDLE; else state_reg <= state_next; end
    always_comb begin
        state_next = state_reg; sha_init_o = 1'b0; sha_next_o = 1'b0; sha_block_o = '0;
        case(state_reg)
            IDLE:           if (start_cmd) state_next = INNER_HASH1;
            INNER_HASH1:    if (sha_ready_i) begin sha_init_o = 1'b1; sha_block_o = SHARED_SECRET_KEY ^ IPAD; state_next = INNER_HASH2; end
            INNER_HASH2:    if (sha_ready_i) begin sha_next_o = 1'b1; sha_block_o = msg_buffer; state_next = INNER_HASH_PAD; end
            INNER_HASH_PAD: if (sha_ready_i) begin sha_next_o = 1'b1; sha_block_o = {1'b1, 895'b0, 128'd2048}; state_next = INNER_HASH_WAIT; end
            INNER_HASH_WAIT:if (sha_digest_valid_i) state_next = OUTER_HASH1;
            OUTER_HASH1:    if (sha_ready_i) begin sha_init_o = 1'b1; sha_block_o = SHARED_SECRET_KEY ^ OPAD; state_next = OUTER_HASH2; end
            OUTER_HASH2:    if (sha_ready_i) begin sha_next_o = 1'b1; sha_block_o = {inner_hash_reg, 1'b1, 383'b0, 128'd1536}; state_next = OUTER_HASH_WAIT; end
            OUTER_HASH_WAIT:if (sha_digest_valid_i) state_next = DONE;
            DONE:           state_next = IDLE;
        endcase
    end
    
    // Counter Latensi
    assign fsm_is_running = (state_reg != IDLE && state_reg != DONE);
    always_ff @(posedge clk or posedge rst) begin
        if (rst) latency_counter <= 32'b0;
        else begin
            if (start_cmd) latency_counter <= 32'b0;
            else if (fsm_is_running) latency_counter <= latency_counter + 1;
        end
    end

    // State-Holding Registers
    always_ff @(posedge clk or posedge rst) begin
        if (rst) begin inner_hash_reg <= 512'b0; final_digest_reg <= 512'b0; status_done_reg <= 1'b0;
        end else begin
            if (state_reg == INNER_HASH_WAIT && sha_digest_valid_i) inner_hash_reg <= sha_digest_i;
            if (state_reg == OUTER_HASH_WAIT && sha_digest_valid_i) final_digest_reg <= sha_digest_i;
            if (state_reg == DONE) status_done_reg <= 1'b1; else if (start_cmd) status_done_reg <= 1'b0;
        end
    end

    // AXI-Lite Slave Logic
    logic [31:0] wdata_swapped; logic aw_ready, w_ready, ar_ready;
    logic [15:0] aw_addr, ar_addr; logic b_valid, r_valid;
    always_ff @(posedge clk or posedge rst) begin
        if (rst) start_cmd <= 1'b0;
        else begin start_cmd <= 1'b0; if (s_axil_wvalid && w_ready && aw_addr == ADDR_CTRL && s_axil_wdata[0]) start_cmd <= 1'b1; end
    end
    assign s_axil_awready=aw_ready; assign s_axil_wready=w_ready; assign s_axil_bvalid=b_valid; assign s_axil_bresp=2'b00;
    assign s_axil_arready=ar_ready; assign s_axil_rvalid=r_valid; assign s_axil_rresp=2'b00;
    always_ff @(posedge clk or posedge rst) begin
        if (rst) begin aw_ready<=1'b0; w_ready<=1'b0; b_valid<=1'b0; ar_ready<=1'b0; r_valid<=1'b0;
        end else begin
            if (~b_valid || s_axil_bready) begin b_valid<=1'b0; if (~w_ready && s_axil_awvalid) begin aw_ready<=1'b0; w_ready<=1'b1; aw_addr<=s_axil_awaddr; end else aw_ready<=1'b1; end
            if (s_axil_wvalid && w_ready) begin w_ready<=1'b0; b_valid<=1'b1; wdata_swapped={s_axil_wdata[7:0],s_axil_wdata[15:8],s_axil_wdata[23:16],s_axil_wdata[31:24]};
                // Logika tulis ke key_buffer dihapus karena tidak diperlukan lagi
                if (aw_addr >= ADDR_MSG && aw_addr < ADDR_DIGEST) msg_buffer[(1023-(aw_addr-ADDR_MSG)*8)-:32] <= wdata_swapped;
            end
            if (~r_valid || s_axil_rready) begin r_valid<=1'b0; ar_ready<=1'b1; end
            if (s_axil_arvalid && ar_ready) begin ar_ready<=1'b0; r_valid<=1'b1; ar_addr<=s_axil_araddr; end
        end
    end
    always_comb begin
        s_axil_rdata = 32'hDEADBEEF;
        if (ar_addr == ADDR_STATUS) begin s_axil_rdata = {30'b0, (state_reg == IDLE), status_done_reg};
        end else if (ar_addr == ADDR_LATENCY) begin s_axil_rdata = latency_counter;
        end else if (ar_addr >= ADDR_DIGEST && ar_addr < (ADDR_DIGEST + 64)) begin
            s_axil_rdata = {final_digest_reg[511-((ar_addr-ADDR_DIGEST)*8)-24-:8],final_digest_reg[511-((ar_addr-ADDR_DIGEST)*8)-16-:8],final_digest_reg[511-((ar_addr-ADDR_DIGEST)*8)-8-:8],final_digest_reg[511-((ar_addr-ADDR_DIGEST)*8)-:8]};
        end
    end
endmodule