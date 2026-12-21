typedef unsigned char   undefined;

typedef unsigned char    byte;
typedef unsigned char    uchar;
typedef unsigned int    uint;
typedef unsigned long long    ulonglong;
typedef unsigned char    undefined1;
typedef unsigned short    undefined2;
typedef unsigned int    undefined4;
typedef unsigned short    ushort;
typedef struct NVM_SECTIONS_FOR_ONE_TARGET NVM_SECTIONS_FOR_ONE_TARGET, *PNVM_SECTIONS_FOR_ONE_TARGET;

typedef struct NVM_SECTION NVM_SECTION, *PNVM_SECTION;

struct NVM_SECTION { // A section in NVM memory at 0x00a38000
    uint size_and_subtype;
    uint section_type;
    uint relative_offset; // offset from the start offset of the NVM target (which contains several sections)
};

struct NVM_SECTIONS_FOR_ONE_TARGET { // 96 sections for each target. Total size 0x480
    struct NVM_SECTION sections[96];
};


// WARNING! conflicting data type names: /types.h/uint - /uint


// WARNING! conflicting data type names: /reverse_lenovo_T490.h/undefined - /undefined

typedef struct BOOTROM_FW_LOADINFO BOOTROM_FW_LOADINFO, *PBOOTROM_FW_LOADINFO;

typedef enum FWLOAD_FLAGS { // Flags used when loading the FW
    FWLD_SKIP_CPU0__0x1=1,
    FWLD_SKIP_CPU1__0x2=2,
    FWLD_UNKNOWN__0x4=4,
    FWLD_UNKNOWN__0x8=8,
    FWLD_DIRECTLY_LOAD_CODE_WITH_NO_SECURITY__0x10=16,
    FWLD_UNKNOWN__0x20=32,
    FWLD_USE_PROVIDED_PUBKEY_FROM_FW__0x40=64,
    FWLD_USE_HARDCODED_KEY_IN_BOOTROM__enabled_in_prod__0x80=128,
    FWLD_write_zero_to_PREG_PRPH_WPROT_9000_before_loading__0x100=256,
    FWLD_UNKNOWN__0x200=512,
    FWLD_SKIP_MARK_MEM_REGIONS_BITMAP__ENABLE_DBGWRITE_in_runtime_FW__0x400=1024
} FWLOAD_FLAGS;

struct BOOTROM_FW_LOADINFO { // Information to perform firmware load
    enum FWLOAD_FLAGS load_flags;
    uint code_offset_from_NVM_0_6_3;
    uint *code_address_from_NVM_0_6_7;
    uint code_u32count_from_NVM_0_6_4;
    uint data_offset_from_NVM_0_6_5;
    uint data_address_from_NVM_0_6_8;
    uint data_u32count_from_NVM_0_6_6;
};

typedef struct FW_SIGNATURE_SECTION FW_SIGNATURE_SECTION, *PFW_SIGNATURE_SECTION;

typedef struct FW_SIGNATURE_SECTION__SECTINFO FW_SIGNATURE_SECTION__SECTINFO, *PFW_SIGNATURE_SECTION__SECTINFO;

struct FW_SIGNATURE_SECTION__SECTINFO {
    uint flags_always_7;
    uint sizePlus8;
    uint section_addr;
    uint section_size;
};

struct FW_SIGNATURE_SECTION { // A signature chunk in the firmware
    uint field0_0x0;
    uint field1_0x4;
    uint field2_0x8;
    uint field3_0xc;
    uint field4_0x10;
    uint field5_0x14;
    uint field6_0x18;
    uint field7_0x1c;
    uint field8_0x20;
    uint field9_0x24;
    uint field10_0x28;
    undefined field11_0x2c[84];
    uint RSA2048pubkey_modulus[64];
    uint RSA2048pubkey_exponent;
    uint RSA2048_signature[64];
    uint number_sections_for_signature;
    struct FW_SIGNATURE_SECTION__SECTINFO sections_info[8];
    undefined field17_0x308;
    undefined field18_0x309;
    undefined field19_0x30a;
    undefined field20_0x30b;
    undefined field21_0x30c;
    undefined field22_0x30d;
    undefined field23_0x30e;
    undefined field24_0x30f;
    undefined field25_0x310;
    undefined field26_0x311;
    undefined field27_0x312;
    undefined field28_0x313;
    undefined field29_0x314;
    undefined field30_0x315;
    undefined field31_0x316;
    undefined field32_0x317;
    undefined field33_0x318;
    undefined field34_0x319;
    undefined field35_0x31a;
    undefined field36_0x31b;
    undefined field37_0x31c;
    undefined field38_0x31d;
    undefined field39_0x31e;
    undefined field40_0x31f;
    undefined field41_0x320;
    undefined field42_0x321;
    undefined field43_0x322;
    undefined field44_0x323;
    undefined field45_0x324;
    undefined field46_0x325;
    undefined field47_0x326;
    undefined field48_0x327;
    undefined field49_0x328;
    undefined field50_0x329;
    undefined field51_0x32a;
    undefined field52_0x32b;
    undefined field53_0x32c;
    undefined field54_0x32d;
    undefined field55_0x32e;
    undefined field56_0x32f;
    undefined field57_0x330;
    undefined field58_0x331;
    undefined field59_0x332;
    undefined field60_0x333;
    undefined field61_0x334;
    undefined field62_0x335;
    undefined field63_0x336;
    undefined field64_0x337;
    undefined field65_0x338;
    undefined field66_0x339;
    undefined field67_0x33a;
    undefined field68_0x33b;
    undefined field69_0x33c;
    undefined field70_0x33d;
    undefined field71_0x33e;
    undefined field72_0x33f;
    undefined field73_0x340;
    undefined field74_0x341;
    undefined field75_0x342;
    undefined field76_0x343;
    undefined field77_0x344;
    undefined field78_0x345;
    undefined field79_0x346;
    undefined field80_0x347;
    undefined field81_0x348;
    undefined field82_0x349;
    undefined field83_0x34a;
    undefined field84_0x34b;
    undefined field85_0x34c;
    undefined field86_0x34d;
    undefined field87_0x34e;
    undefined field88_0x34f;
    undefined field89_0x350;
    undefined field90_0x351;
    undefined field91_0x352;
    undefined field92_0x353;
    undefined field93_0x354;
    undefined field94_0x355;
    undefined field95_0x356;
    undefined field96_0x357;
    undefined field97_0x358;
    undefined field98_0x359;
    undefined field99_0x35a;
    undefined field100_0x35b;
    undefined field101_0x35c;
    undefined field102_0x35d;
    undefined field103_0x35e;
    undefined field104_0x35f;
    undefined field105_0x360;
    undefined field106_0x361;
    undefined field107_0x362;
    undefined field108_0x363;
    undefined field109_0x364;
    undefined field110_0x365;
    undefined field111_0x366;
    undefined field112_0x367;
    undefined field113_0x368;
    undefined field114_0x369;
    undefined field115_0x36a;
    undefined field116_0x36b;
    undefined field117_0x36c;
    undefined field118_0x36d;
    undefined field119_0x36e;
    undefined field120_0x36f;
    undefined field121_0x370;
    undefined field122_0x371;
    undefined field123_0x372;
    undefined field124_0x373;
    undefined field125_0x374;
    undefined field126_0x375;
    undefined field127_0x376;
    undefined field128_0x377;
};


// WARNING! conflicting data type names: /reverse_lenovo_T490.h/undefined4 - /undefined4

typedef struct BOOTROM_HW_a04c00_pointers BOOTROM_HW_a04c00_pointers, *PBOOTROM_HW_a04c00_pointers;

struct BOOTROM_HW_a04c00_pointers {
    void *hw_a04c00;
    void *hw_a04c04;
    void *hw_a04c08;
    void *hw_a04c0c;
    void *hw_a04c10;
};

typedef struct BOOTROM_HW_a04c40_pointers BOOTROM_HW_a04c40_pointers, *PBOOTROM_HW_a04c40_pointers;

struct BOOTROM_HW_a04c40_pointers {
    void *hw_a04c60;
    uint size_of_data_sent_to_SHA256;
    void *hw_a04c80;
    void *hw_a04c40;
    void *hw_a04c44;
};

typedef struct HW_DATAQUEUE_CONFIG_A08000 HW_DATAQUEUE_CONFIG_A08000, *PHW_DATAQUEUE_CONFIG_A08000;

typedef ulonglong uint64_t;

typedef uint uint32_t;

struct HW_DATAQUEUE_CONFIG_A08000 { // Config of data queues at HW address A08000 and C0A08000
    uint64_t fr_bd_cb[16]; // DMA address of freeRB table, indexed by Q number
    uint32_t fr_bd_wid[16]; // Initial index of the free table, indexed by Q number
    undefined field2_0xc0[64];
    uint64_t ur_bd_cb[16]; // DMA address of used RB table, indexed by Q number
    undefined field4_0x180[128];
    uint64_t urbd_stts_wrptr[16]; // DMA address of urbd_stts_wrptr, indexed by Q number
    undefined field6_0x280[128];
    undefined field7_0x300[3328];
};

typedef struct HW_REGISTERS HW_REGISTERS, *PHW_REGISTERS;

typedef struct HW_HBUS HW_HBUS, *PHW_HBUS;

typedef ushort uint16_t;

struct HW_HBUS {
    uint field_0x0;
    uint field_0x4;
    uint receiving_u32s_from_host;
    uint HBUS_TARG_MEM_RADDR; // Received address with incomming host command
    uint HBUS_TARG_MEM_WADDR;
    uint field_0x14;
    uint HBUS_TARG_MEM_WDAT;
    uint HBUS_TARG_MEM_RDAT;
    uint field_0x20;
    uint field_0x24;
    uint field_0x28;
    uint field_0x2c;
    uint HBUS_TARG_MBX_C;
    uint field_0x34;
    uint field_0x38;
    uint field_0x3c;
    uint field_0x40;
    uint HBUS_TARG_PRPH_WADDR;
    uint HBUS_TARG_PRPH_RADDR;
    uint HBUS_TARG_PRPH_WDAT;
    uint HBUS_TARG_PRPH_RDAT; // Received group and cmd opcode
    uint field_0x54;
    uint field_0x58;
    uint HBUS_TARG_TEST_REG;
    uint HBUS_TARG_WRPTR;
    undefined field_0x64[156];
};

struct HW_REGISTERS { // Hardware registers at 0x00a0_0000
    uint CSR_HW_IF_CONFIG_REG;
    uint CSR_INT_COALESCING; // second byte is CSR_INT_PERIODIC_REG
    uint CSR_INT;
    uint CSR_INT_MASK;
    uint CSR_FH_INT_STATUS;
    uint field_0x14;
    uint CSR_GPIO_IN;
    uint field7_0x1c;
    uint CSR_RESET;
    uint CSR_GP_CNTRL;
    uint CSR_HW_REV;
    uint CSR_EEPROM_REG;
    uint CSR_EEPROM_GP;
    uint CSR_OTP_GP_REG;
    uint field14_0x38;
    uint CSR_GIO_REG;
    uint field16_0x40;
    uint field17_0x44;
    uint CSR_GP_UCODE_REG;
    uint mem_data_stream_after_write_to_CSR_GP_UCODE_REG;
    uint CSR_GP_DRIVER_REG;
    uint CSR_UCODE_DRV_GP1;
    uint CSR_UCODE_DRV_GP1_SET;
    uint CSR_UCODE_DRV_GP1_CLR;
    uint CSR_UCODE_DRV_GP2;
    undefined field25_0x64[36];
    uint CSR_MBOX_SET_REG;
    undefined field27_0x8c[8];
    uint CSR_LED_REG;
    uint field29_0x98;
    uint CSR_HW_RF_ID;
    uint CSR_DRAM_INT_TBL_REG;
    uint field32_0xa4;
    uint CSR_MAC_SHADOW_REG_CTRL;
    uint CSR_MAC_SHADOW_REG_CTL2;
    undefined field35_0xb0[36];
    uint CSR_LTR_LONG_VAL_AD;
    undefined field37_0xd8[20];
    uint HEEP_CTRL_WRD_PCIEX_CTRL_REG;
    uint field39_0xf0;
    uint HEEP_CTRL_WRD_PCIEX_DATA_REG;
    undefined field41_0xf8[8];
    uint CSR_GIO_CHICKEN_BITS;
    undefined field43_0x104[252];
    uint field44_0x200;
    uint CSR_HOST_CHICKEN;
    uint field46_0x208;
    uint CSR_ANA_PLL_CFG;
    uint field48_0x210;
    uint CSR_MONITOR_CFG_REG;
    undefined field50_0x218[20];
    uint CSR_MONITOR_STATUS_REG;
    undefined field52_0x230[16];
    uint CSR_DBG_HPET_MEM_REG;
    undefined field54_0x244[12];
    uint CSR_DBG_LINK_PWR_MGMT_REG;
    undefined field56_0x254[172];
    undefined field57_0x300[128];
    uint CSR_MAC_ADDR0_OTP;
    uint CSR_MAC_ADDR1_OTP;
    uint CSR_MAC_ADDR0_STRAP;
    uint CSR_MAC_ADDR1_STRAP;
    undefined field62_0x390[112];
    struct HW_HBUS hostbus;
    undefined field64_0x500[256];
    uint64_t SCD_CONTEXT_QUEUE_OFFSET[20]; // Tx Scheduler Context Data
    uint SCD_TX_STTS_QUEUE_OFFSET[20][4]; // Tx Scheduler Tx status
    uint16_t SCD_TRANS_TBL_OFFSET_QUEUE[20]; // Tx Scheduler Translation Data
    undefined field68_0x808[1016];
    undefined field_0xc00[12];
    uint RXF_FIFO_RD_FENCE_ADDR;
    uint RXF_LD_FENCE_OFFSET_ADDR;
    uint RXF_SET_FENCE_MODE;
    undefined field_0xc18[4];
    uint RXF_LD_WR2FENCE;
    undefined field_0xc20[32];
    uint RXF_RD_D_SPACE;
    undefined field_0xc44[8];
    uint RXF_RD_FENCE_PTR;
    uint RXF_RD_WR_PTR;
    uint RXF_RD_RD_PTR;
    undefined field_0xc58[16];
    uint RXF_FIFO_RD_FENCE_INC;
    undefined field_0xc6c[28];
    uint RXF_SIZE_ADDR;
    undefined field_0xc8c[884];
    undefined field_0x1000[2304];
    uint FH_TFDIB_CTRL0_REG__0;
    uint FH_TFDIB_CTRL1_REG__0;
    uint field89_0x1908[8][2];
    uint FH_TFDIB_CTRL0_REG__9_FH_SRVC_CHNL;
    uint FH_TFDIB_CTRL1_REG__9_FH_SRVC_CHNL;
    undefined field92_0x1950[8];
    uint FH_TX_TRB_REG__for_channels_0_to_8[9];
    uint FH_KW_MEM_ADDR_REG;
    undefined field95_0x1980[72];
    uint FH_SRVC_CHNL_SRAM_ADDR_REG__channel9;
    uint FH_SRVC_CHNL_SRAM_ADDR_REG__channel10;
    uint FH_MEM_CBBC_0_15_LOWER_BOUND[16];
    uint FH_MEM_CBBC_0_15_UPPER_BOUND[16];
    undefined field100_0x1a50[160];
    uint FH_UCODE_LOAD_STATUS;
    undefined field102_0x1af4[44];
    uint FH_MEM_CBBC_20_31_LOWER_BOUND[12];
    undefined field104_0x1b50[48];
    uint FH_MEM_CBBC_20_31_UPPER_BOUND[12];
    undefined field106_0x1bb0[16];
    uint FH_RSCSR_CHNL0_STTS_WPTR_REG;
    uint FH_RSCSR_CHNL0_RBDCB_BASE_REG;
    uint FH_RSCSR_CHNL0_RBDCB_WPTR_REG;
    uint FW_RSCSR_CHNL0_RXDCB_RDPTR_REG;
    undefined field111_0x1bd0[32];
    uint FH_MEM_CBBC_16_19_LOWER_BOUND[4];
    uint FH_MEM_RCSR_CHNL0_CONFIG_REG;
    uint field114_0x1c04;
    uint FH_MEM_RCSR_CHNL0_RBDCB_WPTR;
    uint field116_0x1c0c;
    uint FH_MEM_RCSR_CHNL0_FLUSH_RB_REQ;
    undefined field118_0x1c14[28];
    uint DEVICE_SET_NMI_REG;
    undefined field120_0x1c34[12];
    uint FH_MEM_RSSR_SHARED_CTRL_REG;
    uint FH_MEM_RSSR_RX_STATUS_REG;
    uint FH_MEM_RSSR_RX_ENABLE_ERR_IRQ2DRV;
    undefined field124_0x1c4c[52];
    uint RFH_Q_FRBDCB_WIDX_TRG[16]; // Send data as sequence of u32 with some header, to queue 1
    undefined field126_0x1cc0[32];
    undefined field127_0x1ce0[12];
    uint LMPM_PMG_EN;
    undefined field129_0x1cf0[12];
    uint field130_0x1cfc;
    uint FH_TCSR_CHNL_TX_CONFIG_REG__0;
    uint FH_TCSR_CHNL_TX_CREDIT_REG__0;
    uint FH_TCSR_CHNL_TX_BUF_STS_REG__0;
    uint field134_0x1d0c[5];
    uint FH_TCSR_CHNL_TX_CONFIG_REG__1;
    uint FH_TCSR_CHNL_TX_CREDIT_REG__1;
    uint FH_TCSR_CHNL_TX_BUF_STS_REG__1;
    uint field138_0x1d2c[5];
    uint field139_0x1d40[7][8];
    uint FH_TCSR_CHNL_TX_CONFIG_REG__9_FH_SRVC_CHNL;
    uint FH_TCSR_CHNL_TX_CREDIT_REG__9_FH_SRVC_CHNL;
    uint FH_TCSR_CHNL_TX_BUF_STS_REG__9_FH_SRVC_CHNL;
    uint field143_0x1e2c;
    uint SB_CPU_1_STATUS;
    uint SB_CPU_2_STATUS;
    undefined field146_0x1e38[64];
    uint LMPM_SECURE_UCODE_LOAD_CPU1_HDR_ADDR;
    uint LMPM_SECURE_UCODE_LOAD_CPU2_HDR_ADDR;
    undefined field149_0x1e80[24];
    uint FH_TX_CHICKEN_BITS_REG;
    uint field151_0x1e9c;
    uint field152_0x1ea0;
    uint field153_0x1ea4;
    uint FH_TSSR_TX_MSG_CONFIG_REG;
    uint field155_0x1eac;
    uint FH_TSSR_TX_STATUS_REG;
    uint field157_0x1eb4;
    uint FH_TSSR_TX_ERROR_REG;
    undefined field159_0x1ebc[68];
    undefined field160_0x1f00[64];
    uint TFH_TRANSFER_MODE;
    uint field162_0x1f44;
    uint TFH_TXCMD_UPDATE_CFG;
    undefined field164_0x1f4c[20];
    uint TFH_SRV_DMA_CHNL0_CTRL;
    uint TFH_SRV_DMA_CHNL0_SRAM_ADDR;
    uint TFH_SRV_DMA_CHNL0_DRAM_ADDR;
    uint field168_0x1f6c;
    uint TFH_SRV_DMA_CHNL0_BC;
    undefined field170_0x1f74[140];
    uint CSR_MSIX_BASE;
    undefined field172_0x2004[4];
    uint field173_0x2008;
    undefined field174_0x200c[96];
    uint DEVICE_SYSTEM_TIME_REG; // Clock in microseconds
    undefined field_0x2070[100];
    uint field177_0x20d4;
    undefined field178_0x20d8[1832];
    uint CSR_MSIX_FH_INT_CAUSES_AD;
    uint CSR_MSIX_FH_INT_MASK_AD;
    uint CSR_MSIX_HW_INT_CAUSES_AD;
    uint CSR_MSIX_HW_INT_MASK_AD;
    uint CSR_MSIX_AUTOMASK_ST_AD;
    undefined field184_0x2814[108];
    byte CSR_MSIX_RX_IVAR_AD_REG[16];
    byte CSR_MSIX_IVAR_AD_REG[16];
    undefined field187_0x28a0[96];
    undefined field188_0x2900[256];
    undefined field189_0x2a00[256];
    undefined field190_0x2b00[256];
    uint SCD_SRAM_BASE_ADDR;
    uint field192_0x2c04;
    uint SCD_DRAM_BASE_ADDR;
    uint SCD_AIT;
    uint SCD_TXFACT;
    uint SCD_ACTIVE;
    undefined field197_0x2c18[200];
    uint SCD_QUEUECHAIN_SEL;
    undefined field199_0x2ce4[28];
    undefined field200_0x2d00[256];
    undefined field201_0x2e00[256];
    undefined field202_0x2f00[256];
    uint CSR_MSIX_PENDING_PBA_AD_or_APMG_CLK_CTRL_REG;
    uint APMG_CLK_EN_REG;
    uint APMG_CLK_DIS_REG;
    uint APMG_PS_CTRL_REG_or_RELEASE_CPU_RESET; // Also WFPM_PS_CTL_CLR
    uint APMG_PCIDEV_STT_REG;
    uint APMG_RFKILL_REG;
    uint field209_0x3018;
    uint APMG_RTC_INT_STT_REG;
    uint APMG_RTC_INT_MSK_REG;
    undefined field212_0x3024[12];
    uint WFPM_CTRL_REG;
    undefined field214_0x3034[16];
    uint field215_0x3044;
    undefined field216_0x3048[16];
    uint APMG_DIGITAL_SVR_REG;
    undefined field218_0x305c[16];
    uint APMG_ANALOG_SVR_REG;
    undefined field220_0x3070[16];
    uint WFMP_MAC_ADDR_0;
    uint WFMP_MAC_ADDR_1;
    enum FWLOAD_FLAGS flags_a03088__0x400_to_enable_dbgwrite;
    undefined field224_0x308c[12];
    uint field225_0x3098;
    undefined field226_0x309c[24];
    uint WFPM_GP2;
    undefined field228_0x30b8[72];
    undefined field_0x3100[768];
    uint field230_0x3400;
    undefined field231_0x3404[1044];
    uint field_0x3818;
    undefined field_0x381c[164];
    uint UMAG_SB_CPU_1_STATUS;
    uint UMAG_SB_CPU_2_STATUS;
    uint UMAG_GEN_HW_STATUS;
    undefined field237_0x38cc[52];
    undefined field238_0x3900[256];
    undefined field239_0x3a00[256];
    undefined field240_0x3b00[256];
    undefined field241_0x3c00[256];
    undefined field242_0x3d00[256];
    undefined field243_0x3e00[256];
    undefined field244_0x3f00[256];
    undefined field_0x4000[104];
    uint OSC_CLK;
    undefined field247_0x406c[148];
    undefined field248_0x4100[2816];
    undefined field249_0x4c00[192];
    uint PREG_AUX_BUS_WPROT_0;
    undefined field251_0x4cc4[28];
    uint PREG_PRPH_WPROT_9000;
    undefined field253_0x4ce4[28];
    uint PREG_PRPH_WPROT_22000;
    undefined field255_0x4d04[92];
    uint field_0x4d60;
    undefined field_0x4d64[668];
    undefined field_0x5000[1160];
    uint field_0x5488;
    undefined field_0x548c[16];
    uint field_0x549c;
    undefined field_0x54a0[228];
    uint field_0x5584;
    undefined field_0x5588[352];
    uint field_0x56e8;
    undefined field_0x56ec[1300];
    uint UREG_CHICK;
    uint UREG_DOORBELL_TO_ISR6;
    undefined field269_0x5c08[8];
    uint UREG_NIC_SET_NMI_DRIVER;
    uint field271_0x5c14;
    uint UREG_UMAC_CURRENT_PC;
    uint UREG_LMAC1_CURRENT_PC;
    uint UREG_LMAC2_CURRENT_PC;
    undefined field_0x5c24[28];
    uint UREG_UCODE_LOAD_STATUS;
    uint UREG_CPU_INIT_RUN;
    undefined field_0x5c48[952];
    undefined field_0x6000[4096];
    undefined field_0x7000[2048];
    undefined field281_0x7800[36];
    uint RFH_GEN_STATUS_GEN3;
    undefined field283_0x7828[88];
    uint RFH_RXF_DMA_CFG_GEN3;
    undefined field285_0x7884[380];
    undefined field286_0x7a00[240];
    uint FH_UCODE_LOAD_STATUS__from_device; // FH_UCODE_LOAD_STATUS is 0x1AF0 in Linux, 0x7AF0 in BootROM
    undefined field288_0x7af4[12];
    undefined field289_0x7b00[1280];
    uint64_t RFH_Q_FRBDCB_BA[16];
    uint RFH_Q_FRBDCB_WIDX[16];
    uint RFH_Q_FRBDCB_RIDX[16];
    uint64_t RFH_Q_URBDCB_BA[16];
    uint RFH_Q_URBDCB_WIDX[16];
    uint RFH_Q_URBDCB_VAID[16];
    uint64_t RFH_Q_URBD_STTS_WPTR[16];
    uint64_t RFH_Q_ORB_WPTR[16];
    uint64_t RFH_RBDBUF_RBD[16];
    undefined field299_0x8380[3200];
    undefined field300_0x9000[2048];
    uint RFH_GEN_CFG;
    uint field302_0x9804;
    uint RFH_GEN_STATUS;
    uint RFH_RXF_RXQ_ACTIVE;
    uint field305_0x9810;
    undefined field306_0x9814[16];
    undefined field307_0x9824[2012];
    undefined field_0xa000[4096];
    undefined field_0xb000[4096];
    undefined field_0xc000[4096];
    undefined field_0xd000[4096];
    undefined field_0xe000[4096];
    undefined field_0xf000[4096];
    uint SHR_BASE; // 0x00a10000: Shared registers (0x0..0x3ff, via target indirect or periphery
    undefined field315_0x10004[32];
    uint SHR_MISC_WFM_DTS_EN;
    undefined field317_0x10028[408];
    uint SHR_APMG_XTAL_CFG_REG;
    uint SHR_APMG_DL_CFG_REG;
    undefined field320_0x101c8[20];
    uint SHR_APMG_GP1_REG;
    undefined field322_0x101e0[32];
    undefined field323_0x10200[1028];
    uint DTSC_CFG_MODE;
    undefined field325_0x10608[64];
    uint DTSC_VREF_AVG;
    uint DTSC_VREF5_AVG;
    uint DTSC_PTAT_AVG;
    undefined field329_0x10654[63916];
    undefined field330_0x20000[176];
    uint CNVI_AUX_MISC_CHIP;
    undefined field332_0x200b4[1868];
    uint field333_0x20800;
    uint field334_0x20804;
    undefined field335_0x20808[16];
    uint maybe_reset_cryptoprocessor;
    undefined field337_0x2081c[228];
    undefined field338_0x20900[1792];
    undefined field339_0x21000[4096];
    undefined field340_0x22000[2048];
    undefined field341_0x22800[192];
    uint field342_0x228c0;
    undefined field343_0x228c4[60];
    undefined field344_0x22900[256];
    undefined field345_0x22a00[256];
    undefined field346_0x22b00[256];
    undefined field347_0x22c00[256];
    undefined field348_0x22d00[256];
    undefined field349_0x22e00[256];
    undefined field350_0x22f00[256];
    undefined field351_0x23000[4096];
    undefined field352_0x24000[2048];
    uint loaded_RSA2048_signature[64]; // input
    uint loaded_RSA2048_pubkey_modulus[64]; // input
    uint RSA2048_decrypted[64]; // output
    uint field356_0x24b00;
    uint field357_0x24b04;
    uint field358_0x24b08;
    undefined field359_0x24b0c[1268];
    uint SHA256_input_block[16]; // input
    uint SHA256_digest[8]; // output
    uint field362_0x25060;
    uint field363_0x25064;
    uint field364_0x25068;
    uint field365_0x2506c;
    undefined field366_0x25070[3984];
    undefined field367_0x26000[3072];
    uint field368_0x26c00;
    uint field369_0x26c04;
    undefined field370_0x26c08[248];
    undefined field371_0x26d00[768];
    undefined field372_0x27000[4096];
    undefined field373_0x28000[4096];
    undefined field374_0x29000[1656];
    uint field375_0x29678;
    undefined field376_0x2967c[532];
    uint CNVR_SCU_SD_REGS_SD_REG_DIG_DCDC_VTRIM;
    undefined field378_0x29894[108];
    undefined field379_0x29900[56];
    uint CNVR_SCU_SD_REGS_SD_REG_ACTIVE_VDIG_MIRROR;
    undefined field381_0x2993c[1732];
    undefined field382_0x2a000[4096];
    undefined field383_0x2b000[2048];
    uint CNVR_AUX_MISC_CHIP;
    undefined field385_0x2b804[64];
    uint field386_0x2b844;
    undefined field387_0x2b848[18360];
    undefined field388_0x30000[12288];
    undefined field389_0x33000[4092];
    uint field390_0x33ffc[4];
    undefined field391_0x3400c[16372];
    undefined field392_0x38000[32768];
    undefined field393_0x40000[65536];
    undefined field394_0x50000[65536];
    undefined field395_0x60000[65536];
    undefined field396_0x70000[65536];
    struct HW_DATAQUEUE_CONFIG_A08000 queues_cfg; // Configuration of Queues, from DATA_PATH/RFH_QUEUE_CONFIG_CMD
    undefined field398_0x81000[61440];
    undefined field399_0x90000[65536];
    undefined field400_0xa0000[65536];
    undefined field401_0xb0000[65536];
    undefined field402_0xc0000[65536];
    undefined field403_0xd0000[65536];
    undefined field404_0xe0000[65536];
    undefined field405_0xf0000[65536];
};

typedef struct BOOTROM_KNOWN_FW_REGIONS BOOTROM_KNOWN_FW_REGIONS, *PBOOTROM_KNOWN_FW_REGIONS;

struct BOOTROM_KNOWN_FW_REGIONS { // sections which are used for transfers
    uint **region_usedchunks;
    uint addr_start;
    uint addr_end;
};

typedef struct BOOTROM_HW_a04c20_pointers BOOTROM_HW_a04c20_pointers, *PBOOTROM_HW_a04c20_pointers;

struct BOOTROM_HW_a04c20_pointers {
    void *hw_a04c20;
    void *hw_a04c24;
    void *hw_a04c28;
};



uint STATUS32;
uint STATUS32_L1;
uint HW_00a00000.SB_CPU_1_STATUS;
uint HW_00a00000.SB_CPU_2_STATUS;
uint HW_00a00000.maybe_reset_cryptoprocessor;
BOOTROM_FW_LOADINFO g_loadinfo;
uint HW_00a00000.field342_0x228c0;
uint HW_00a00000.field215_0x3044;
uint HW_00a00000.field356_0x24b00;
uint HW_00a00000.field357_0x24b04;
FWLOAD_FLAGS g_fwload_flags;
uint current_cpu_for_which_fwsections_are_loaded;
uint[64] g_signed_SHA256_digest;
FW_SIGNATURE_SECTION *p_current_section_with_signinfo;
undefined4 g_has_decrypted_signed_SHA256;
uint[8] g_computed_SHA256_digest;
uint HW_00a00000.DEVICE_SYSTEM_TIME_REG;
uint HW_00a00000.field130_0x1cfc;
uint DC_FLSH;
uint D_CACHE_BUILD;
uint DC_CTRL;
uint DC_FLDL;
uint HW_00a00000.WFPM_CTRL_REG;
uint HW_00a00000.CSR_MSIX_BASE;
uint HW_00a00000.field386_0x2b844;
FWLOAD_FLAGS HW_00a00000.flags_a03088__0x400_to_enable_dbgwrite;
uint HW_00a00000.field225_0x3098;
uint INT_VECTOR_BASE;
uint HW_00a00000.field375_0x29678;
uint STATUS32_L2;
uint[4] NVM_start_offset_for_target;
uint HW_00a00000.field369_0x26c04;
HW_REGISTERS HW_00a00000;
uint[4] NVM_target_offsets_2_1_3_0_used_in_a33ffc;
uint[4] NVM_sections_count_for_target;
NVM_SECTIONS_FOR_ONE_TARGET[4] NVM_sections_for_target;
uint[16] NVM_section_reloffsets_for_type;
uint[4] UINT_ARRAY_ram_00402220;
uint HW_00a00000.field358_0x24b08;
uint HW_00a00000.field334_0x20804;
undefined BOOTROM_HW_a04c40_pointers_ram_00401000;
uint HW_00a00000.field363_0x25064;
uint HW_00a00000.field365_0x2506c;
uint HW_00a00000.field362_0x25060;
uint HW_00a00000.CSR_GP_UCODE_REG;
uint HW_00a00000.field364_0x25068;
uint HW_00a00000.mem_data_stream_after_write_to_CSR_GP_UCODE_REG;
BOOTROM_HW_a04c00_pointers BOOTROM_HW_a04c00_pointers_ram_00402428;
undefined BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0;
BOOTROM_HW_a04c20_pointers BOOTROM_HW_a04c20_pointers_ram_00402214;
BOOTROM_HW_a04c40_pointers BOOTROM_HW_a04c40_pointers_ram_00401000;
BOOTROM_KNOWN_FW_REGIONS[5] BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0;
uint HW_00a00000.PREG_PRPH_WPROT_9000;
uint[64] HARDCODED_SIGNATURE_RSA2048_PUBKEY;
uint HW_00a00000.FH_UCODE_LOAD_STATUS__from_device;
uint HW_00a00000.field230_0x3400;
uint HW_00a00000.field333_0x20800;
uint HW_00a00000.field177_0x20d4;
uint HW_00a00000.field173_0x2008;

// WARNING: This function may have set the stack pointer

void VECTOR_0_RESET(void)

{
  STATUS32 = 0;
                    // sp is at 0x403000
                    // 00402fa0: 48687854d0d4 eaecee01050f45 0000 0000 6cb7bf afcada f29296 222679f9
                    // HhxT........E....l........"&y.
                    // 00402fb0: 0000 0000 8030 a000 0000 0000 0000 0000  .....0..........
                    // 00402fc0: 0000 0000 0000 0000 0000 0000 0000 0000  ................
                    // 00402fd0: 0000 0000 c207 0600 0020 a000 5202 0600  ......... ..R...
                    // 00402fe0: a206 0600 0000 0000 0000 0000 d000 0600  ................
                    // 00402ff0: 8183c16aea 06162636a0a3a6a7 a6a7253537a5 f1f5d9ddfd 82925b
                    // b8f8979b9db7bf aaeaeba0e0e8 e5edcd
                    // ...j...&6......%57........[................
                    // 
                    // 
                    // gp is at 0x401014
                    // 
                    // 00401000: 4353e4f1f5 1517484968 0f07252765 b3b5bdf56777efff 64740828
                    // 094547d5e5 02062022696b a9ab97  CS.....HIh..%'e....gw..dt.(.EG.... "ik...
                    // 00401010: 12138b 774c 0000 0000 0000 0000 0000 0000  ...wL............
                    // 00401020: 0000 0000 0000 0000 0000 0000 0000 0000  ................
                    // 00401030: 0000 0000 0000 0000 0000 0000 0000 0000  ................
                    // 00401040: 0000 0000 0000 0000 0000 0000 0000 0000  ................
                    // 00401050: 0000 0000 0000 0000 0000 0000 0000 0000  ................
                    // 00401060: 0000 0000 0000 0000 0000 0000 0000 0000  ................
                    // 
  start__receive_fw_and_jump_to_zero(0,0,0,0,0,0,0,0);
  STATUS32 = 1;
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}



void __push_gp_r25_to_r13(void)

{
  return;
}



// WARNING: This is an inlined function

void __push_r21_to_r13(void)

{
  return;
}



// WARNING: This is an inlined function

void __push_r18_to_r13(void)

{
  return;
}



// WARNING: This is an inlined function

void __push_r16_to_r13(void)

{
  return;
}



// WARNING: This is an inlined function

void __push_r15_to_r13(void)

{
  return;
}



// WARNING: This is an inlined function

void __push_r14_r13(void)

{
  return;
}



void VECTOR_3(void)

{
  uint uVar1;
  
  uVar1 = STATUS32_L1;
  return;
}



void abort_with_SB_CPU_1_STATUS(uint status)

{
  abort_with_SB_CPU_1_CPU_2_STATUS(status,0);
  return;
}



void abort_with_SB_CPU_1_CPU_2_STATUS(uint SB_CPU_1_STATUS_high,uint SB_CPU_2_STATUS)

{
  uint uVar1;
  
  uVar1 = HW_00a00000.SB_CPU_1_STATUS;
  HW_00a00000.SB_CPU_1_STATUS = SB_CPU_1_STATUS_high << 0x10 | uVar1;
  HW_00a00000.SB_CPU_2_STATUS = SB_CPU_2_STATUS;
  uVar1 = HW_00a00000.maybe_reset_cryptoprocessor;
  HW_00a00000.maybe_reset_cryptoprocessor = uVar1 | 1;
  set_bit_in_HW_a20804(0);
  do {
    STATUS32 = 1;
  } while( true );
}



void abort_with_SB_CPU_1_CPU_2_STATUS(uint SB_CPU_1_STATUS_high,uint SB_CPU_2_STATUS)

{
  uint uVar1;
  
  uVar1 = HW_00a00000.SB_CPU_1_STATUS;
  HW_00a00000.SB_CPU_1_STATUS = SB_CPU_1_STATUS_high << 0x10 | uVar1;
  HW_00a00000.SB_CPU_2_STATUS = SB_CPU_2_STATUS;
  uVar1 = HW_00a00000.maybe_reset_cryptoprocessor;
  HW_00a00000.maybe_reset_cryptoprocessor = uVar1 | 1;
  set_bit_in_HW_a20804(0);
  do {
    STATUS32 = 1;
  } while( true );
}



// WARNING: Inlined function: __push_r14_r13

void load_code_and_data_from_NVM(BOOTROM_FW_LOADINFO *loadinfo)

{
  if ((g_loadinfo.load_flags & FWLD_UNKNOWN__0x20) == 0) {
    if ((g_loadinfo.load_flags &
        FWLD_SKIP_MARK_MEM_REGIONS_BITMAP__ENABLE_DBGWRITE_in_runtime_FW__0x400) == 0) {
      update_memory_region_markbit
                ((byte *)g_loadinfo.code_address_from_NVM_0_6_7,
                 g_loadinfo.code_u32count_from_NVM_0_6_4 << 2,1);
      update_memory_region_markbit
                ((byte *)g_loadinfo.data_address_from_NVM_0_6_8,
                 g_loadinfo.data_u32count_from_NVM_0_6_6 << 2,1);
    }
    NVM_read_data_from_section
              (6,loadinfo->code_offset_from_NVM_0_6_3,loadinfo->code_address_from_NVM_0_6_7,
               loadinfo->code_u32count_from_NVM_0_6_4);
    NVM_read_data_from_section
              (6,loadinfo->data_offset_from_NVM_0_6_5,(uint *)loadinfo->data_address_from_NVM_0_6_8,
               loadinfo->data_u32count_from_NVM_0_6_6);
    flush_DCache();
  }
  return;
}



void initialize_some_HW__including_NVM_HW_a38000(void)

{
  HW_maybe_enable_NVM__initialize_something_HW_a020xx_();
  NVM_initialize_and_load_data();
  return;
}



uint read_HW_a03044_and_a228c0_to_determine_whether_FW_should_be_loaded(void)

{
  uint uVar1;
  uint uVar2;
  
  uVar2 = HW_00a00000.field215_0x3044;
  uVar2 = uVar2 >> 3 ^ 1;
  if ((uVar2 & 1) == 0) {
LAB_ram_000602a0:
    return uVar2 & 1;
  }
  uVar1 = read_SB_CPU_1_STATUS();
  if ((uVar1 & 0xffff0000) == 0) {
    uVar1 = HW_00a00000.field342_0x228c0;
    if ((uVar1 & 1) != 0) goto LAB_ram_000602a0;
    uVar2 = 0x30f;
  }
  else {
    uVar2 = 0x30e;
  }
  abort_with_SB_CPU_1_CPU_2_STATUS(uVar2,0);
  return uVar2;
}



void initialize_loadinfo_from_NVM_0_6(BOOTROM_FW_LOADINFO *loadinfo)

{
  uint uVar1;
  uint *puVar2;
  
  uVar1 = NVM_read_u32_from_section(6,3);
  loadinfo->code_offset_from_NVM_0_6_3 = uVar1;
  uVar1 = NVM_read_u32_from_section(6,5);
  loadinfo->data_offset_from_NVM_0_6_5 = uVar1;
  uVar1 = NVM_read_u32_from_section(6,4);
  loadinfo->code_u32count_from_NVM_0_6_4 = uVar1;
  uVar1 = NVM_read_u32_from_section(6,6);
  loadinfo->data_u32count_from_NVM_0_6_6 = uVar1;
  puVar2 = (uint *)NVM_read_u32_from_section(6,7);
  loadinfo->code_address_from_NVM_0_6_7 = puVar2;
  uVar1 = NVM_read_u32_from_section(6,8);
  loadinfo->data_address_from_NVM_0_6_8 = uVar1;
  return;
}



void * memzero(void *buffer,uint size)

{
  undefined4 *puVar1;
  uint uVar2;
  
  puVar1 = buffer;
  if (7 < size) {
    for (; ((uint)puVar1 & 3) != 0; puVar1 = (undefined4 *)((int)puVar1 + 1)) {
      *(undefined1 *)puVar1 = 0;
      size = size - 1;
    }
    uVar2 = size >> 2;
    size = size & 3;
    do {
      uVar2 = uVar2 - 1;
      *puVar1 = 0;
      puVar1 = puVar1 + 1;
    } while (uVar2 != 0);
  }
  for (; size != 0; size = size - 1) {
    *(undefined1 *)puVar1 = 0;
    puVar1 = (undefined4 *)((int)puVar1 + 1);
  }
  return buffer;
}



uint CRYPTO_is_HW_a24b04_and_a24b00__ready__maybe_wait_for_RSAdecrypt_op(void)

{
  uint uVar1;
  uint uVar2;
  
  uVar2 = HW_00a00000.field357_0x24b04;
  uVar1 = HW_00a00000.field356_0x24b00;
  uVar1 = HW_00a00000.field357_0x24b04;
  return (uVar2 ^ 1) & 1;
}



// WARNING: Inlined function: __push_r16_to_r13

uint SECBOOT_wait_receive_sections_and_update_SHA256(void)

{
  FW_SIGNATURE_SECTION *pFVar1;
  byte *pbVar2;
  byte *addr;
  uint section_idx;
  
  SECBOOT_send_first_bytes_of_signature_sect_to_cryptoproc_HW_a25000__SHA256
            (p_current_section_with_signinfo);
  SECBOOT_send_last_bytes_of_signature_sect_to_cryptoproc_HW_a25000__SHA256
            (p_current_section_with_signinfo);
  for (section_idx = 0; section_idx < p_current_section_with_signinfo->number_sections_for_signature
      ; section_idx = section_idx + 1) {
    wait_for_driver_to_transmit_FW_sections
              (current_cpu_for_which_fwsections_are_loaded,section_idx + 1);
    pFVar1 = p_current_section_with_signinfo;
    pbVar2 = (byte *)p_current_section_with_signinfo->sections_info[section_idx].section_addr;
    addr = (byte *)((uint)pbVar2 & 0x3fffffff);
    if (current_cpu_for_which_fwsections_are_loaded != 1) {
      addr = pbVar2;
    }
    if ((g_fwload_flags & FWLD_SKIP_MARK_MEM_REGIONS_BITMAP__ENABLE_DBGWRITE_in_runtime_FW__0x400)
        == 0) {
      update_memory_region_markbit
                (addr,p_current_section_with_signinfo->sections_info[section_idx].section_size,1);
    }
    CRYPTO_send_bytes_to_HW_a25000__SHA256(addr,pFVar1->sections_info[section_idx].section_size);
                    // while receiving data, write the decrypted SHA256 of the signature in SRAM
    if (g_has_decrypted_signed_SHA256 == 0) {
      g_has_decrypted_signed_SHA256 =
           CRYPTO_wait_for_cryptoproc_and_read_RSA2048_decrypted(0,g_signed_SHA256_digest);
    }
  }
  return p_current_section_with_signinfo->number_sections_for_signature;
}



// WARNING: Inlined function: __push_r14_r13

void SECBOOT_load_pubkey_and_signature_from_signature_section(void)

{
  uint expected_addr_in_sections;
  int iVar1;
  uint *p_pubkey_modulus;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint pubkey [64];
  
  p_pubkey_modulus = pubkey;
  if ((g_fwload_flags & FWLD_SKIP_MARK_MEM_REGIONS_BITMAP__ENABLE_DBGWRITE_in_runtime_FW__0x400) ==
      0) {
    update_memory_region_markbit((byte *)p_current_section_with_signinfo,0x378,1);
  }
                    // CPU 0 starts at 00000000
                    // CPU 1 starts at c0080000
                    // 
                    // Check that the loaded sections contain this address!
  expected_addr_in_sections = 0;
  if (current_cpu_for_which_fwsections_are_loaded == 1) {
    expected_addr_in_sections = 0x80000;
  }
  uVar3 = 0;
  while( true ) {
    if (p_current_section_with_signinfo->number_sections_for_signature <= uVar3) {
      abort_with_SB_CPU_1_STATUS(0x300);
      return;
    }
    uVar4 = p_current_section_with_signinfo->sections_info[uVar3].section_addr;
                    // CPU 0 can use all the address space.
                    // CPU 1 goes to 0xxxxxxx (remove the c0 prefix from addresses)
    uVar2 = uVar4 & 0x3fffffff;
    if (current_cpu_for_which_fwsections_are_loaded != 1) {
      uVar2 = uVar4;
    }
    if (expected_addr_in_sections == uVar2) break;
    uVar3 = uVar3 + 1;
  }
  iVar1 = SECBOOT_get_signing_public_key(g_fwload_flags,pubkey);
                    // if the load flags says "please use the provided pubkey instead", they use it
                    // => there is no trust in it! (though it is disabled by default)
  if (iVar1 == 0) {
    p_pubkey_modulus = p_current_section_with_signinfo->RSA2048pubkey_modulus;
  }
  CRYPTO_load_pubkey_and_signature_into_HW_a2xxxx_and_launch_RSA_decrypt
            (p_pubkey_modulus,p_current_section_with_signinfo->RSA2048_signature);
  return;
}



uint get_signinfo_unknown_field_0x28(void)

{
  return p_current_section_with_signinfo->field10_0x28;
}



// WARNING: Inlined function: __push_r15_to_r13
// change bits matching the chunk [addr..+size] in the given region

uint * update_regionchunkbits_for_selected_chunk
                 (uint addr,uint addr_region_start,uint size,uint **region_usedchunks,int do_setbits
                 )

{
  byte bVar1;
  uint *puVar2;
  uint *puVar3;
  uint endinreg_shift17;
  uint offsetinreg_shift17;
  uint uVar4;
  byte bVar5;
  
  offsetinreg_shift17 = addr - addr_region_start >> 0x11;
  endinreg_shift17 = ((size - 1) + addr) - addr_region_start;
                    // 2**5 = 32 
                    // => find the bitpos and the u32pos of the given bit to represent the address,
                    // at granularity 2**12 = 4096 (page!)
  bVar5 = (byte)(endinreg_shift17 >> 0xc);
  endinreg_shift17 = endinreg_shift17 >> 0x11;
  bVar1 = 0x1f;
  if (offsetinreg_shift17 == endinreg_shift17) {
    bVar1 = bVar5;
  }
  uVar4 = 1 << (bVar1 & 0x1f);
  puVar3 = region_usedchunks[offsetinreg_shift17];
  uVar4 = (uVar4 - 1 | uVar4) & ~((1 << ((byte)(addr - addr_region_start >> 0xc) & 0x1f)) - 1U);
  puVar2 = (uint *)*puVar3;
  if (do_setbits == 0) {
    puVar2 = (uint *)((uint)puVar2 & ~uVar4);
    *puVar3 = (uint)puVar2;
  }
  else {
    *puVar3 = uVar4 | (uint)puVar2;
  }
  while (offsetinreg_shift17 = offsetinreg_shift17 + 1, offsetinreg_shift17 <= endinreg_shift17) {
    bVar1 = 0x1f;
    if (endinreg_shift17 == offsetinreg_shift17) {
      bVar1 = bVar5;
    }
    uVar4 = 1 << (bVar1 & 0x1f);
    uVar4 = uVar4 | uVar4 - 1;
    puVar2 = region_usedchunks[offsetinreg_shift17];
    if (do_setbits == 0) {
      *puVar2 = *puVar2 & ~uVar4;
    }
    else {
      *puVar2 = uVar4 | *puVar2;
    }
  }
  return puVar2;
}



int SECBOOT_finalize_SHA256_and_verify_signature_digest(void)

{
  int is_same;
  
  if (g_has_decrypted_signed_SHA256 == 0) {
    g_has_decrypted_signed_SHA256 =
         CRYPTO_wait_for_cryptoproc_and_read_RSA2048_decrypted(1,g_signed_SHA256_digest);
  }
  is_same = CRYPTO_finalize_SHA256_and_compare_with_expected
                      (g_signed_SHA256_digest,g_computed_SHA256_digest);
  if (is_same != 0) {
    return is_same;
  }
  is_same = 0x303;
  abort_with_SB_CPU_1_CPU_2_STATUS(0x303,0);
  return is_same;
}



// WARNING: Inlined function: __push_r16_to_r13

uint SECBOOT_do_fw_load_with_environment_intialization(uint cpu_index,FWLOAD_FLAGS fwload_flags)

{
  byte *signinfo_addr;
  uint offset_for_signinfo;
  uint time;
  uint start_time;
  
  start_time = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
  if (cpu_index < 2) {
    update_SB_CPU1_CPU2_status(1,cpu_index << 0x10 | 3);
    SECBOOT_initialize_globals_and_receive_signinfo_ptr(cpu_index,fwload_flags);
    wait_for_driver_to_transmit_FW_sections(cpu_index,0);
    offset_for_signinfo = 9;
    if (cpu_index != 0) {
      offset_for_signinfo = 10;
    }
    signinfo_addr = (byte *)NVM_read_u32_from_section(6,offset_for_signinfo);
    if ((fwload_flags & FWLD_SKIP_MARK_MEM_REGIONS_BITMAP__ENABLE_DBGWRITE_in_runtime_FW__0x400) ==
        0) {
      update_memory_region_markbit(signinfo_addr,0x378,1);
    }
    SECBOOT_loadsignature_loadsections_verifysign();
    verify_that_fwheader_0x28_is_greatereq_NVM_0_6_1();
    time = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
    start_time = update_SB_CPU1_CPU2_status(3,time - start_time);
    return start_time;
  }
  start_time = 0x305;
  abort_with_SB_CPU_1_CPU_2_STATUS(0x305,0);
  return start_time;
}



void abort_with_SB_CPU_1_CPU_2_STATUS(uint SB_CPU_1_STATUS_high,uint SB_CPU_2_STATUS)

{
  uint uVar1;
  
  uVar1 = HW_00a00000.SB_CPU_1_STATUS;
  HW_00a00000.SB_CPU_1_STATUS = SB_CPU_1_STATUS_high << 0x10 | uVar1;
  HW_00a00000.SB_CPU_2_STATUS = SB_CPU_2_STATUS;
  uVar1 = HW_00a00000.maybe_reset_cryptoprocessor;
  HW_00a00000.maybe_reset_cryptoprocessor = uVar1 | 1;
  set_bit_in_HW_a20804(0);
  do {
    STATUS32 = 1;
  } while( true );
}



uint write_to_HW_a01cfc_with_or_0x60000000(uint param_1)

{
  uint uVar1;
  
  uVar1 = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
  HW_00a00000.field130_0x1cfc = param_1 | 0x60000000;
  uVar1 = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
  return uVar1;
}



void flush_DCache(void)

{
  uint uVar1;
  
  uVar1 = D_CACHE_BUILD;
  if (uVar1 != 0) {
    DC_FLSH = 1;
    do {
      uVar1 = DC_CTRL;
                    // #define DC_CTRL_FLUSH_STATUS 0x100
                    // 
                    // => like in __after_dc_op in
                    // https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/arch/arc/mm/cache.c?h=v4.2#n342
                    //   /* flush / flush-n-inv both wait */
                    //   while ((reg = read_aux_reg(ctl)) & DC_CTRL_FLUSH_STATUS)
                    //    ;
    } while ((uVar1 & 0x100) != 0);
  }
  return;
}



void flush_DCache_lines_and_wait_for_flush(uint start,uint size)

{
  uint uVar1;
  
  flush_DCache_lines(start,size);
  do {
    uVar1 = DC_CTRL;
                    // #define DC_CTRL_FLUSH_STATUS 0x100
  } while ((uVar1 & 0x100) != 0);
  return;
}



uint flush_DCache_lines(uint start,uint size)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = size + start;
  for (uVar2 = start & 0xffffffe0; uVar2 < uVar1; uVar2 = uVar2 + 0x20) {
                    // Flush the given line in the D-Cache
    DC_FLDL = uVar2;
    do {
      start = DC_CTRL;
                    // #define DC_CTRL_FLUSH_STATUS 0x100
    } while ((start & 0x100) != 0);
                    // L1_CACHE_BYTES = 32 bytes
  }
  return start;
}



void enable_WFPM(void)

{
                    // ENABLE_WFPM = BIT(31),
  HW_00a00000.WFPM_CTRL_REG = 0x80000000;
  return;
}



void VECTOR_2_InstructionError(void)

{
  return;
}



// WARNING: Inlined function: __push_r14_r13

void start__receive_fw_and_jump_to_zero(void)

{
  int iVar1;
  uint uVar2;
  FWLOAD_FLAGS load_flags;
  
  enable_WFPM();
  iVar1 = read_HW_a03044_and_a228c0_to_determine_whether_FW_should_be_loaded();
  if (iVar1 == 0) {
    uVar2 = HW_00a00000.CSR_MSIX_BASE;
    HW_00a00000.CSR_MSIX_BASE = uVar2 | 0xc000000;
    uVar2 = HW_00a00000.field225_0x3098;
    if ((uVar2 & 0x80000000) == 0) {
      uVar2 = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
      update_SB_CPU1_CPU2_status(0x23,uVar2);
    }
    else {
                    // Initialize the NVM device
      initialize_some_HW__including_NVM_HW_a38000();
                    // Get NVM section 6, with Boot information
      uVar2 = NVM_get_section_u32offset_for_type(6);
      if (uVar2 == 0) {
                    // Fail: no section of type 6 in NVM target 0
        uVar2 = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
        update_SB_CPU1_CPU2_status(0xb,uVar2);
      }
      else {
        set_bit12_of_PREG_PRPH_WPROT_9000();
        NVM_verify_that_section_6_starts_with_0xb0010ade();
        initialize_known_fw_regions_accessmask_with_HW_a04cxx();
                    // on my chip: 00a29678: 0x00000000
        uVar2 = HW_00a00000.field375_0x29678;
        if ((uVar2 & 0x8000) == 0) {
          load_flags = NVM_read_u32_from_section(6,2);
          HW_00a00000.flags_a03088__0x400_to_enable_dbgwrite = load_flags;
        }
                    // Get load flags from HW register
                    // On my chip: 00a03088: 0x00000080
        g_loadinfo.load_flags = HW_00a00000.flags_a03088__0x400_to_enable_dbgwrite;
        if ((g_loadinfo.load_flags & FWLD_DIRECTLY_LOAD_CODE_WITH_NO_SECURITY__0x10) != 0) {
                    // Receive two segments of data and run them, anywhere in memory!!!
          initialize_loadinfo_from_NVM_0_6(&g_loadinfo);
          load_code_and_data_from_NVM(&g_loadinfo);
                    // Set AUXREG[INT_VECTOR_BASE] to the new code
          INT_VECTOR_BASE = (uint)g_loadinfo.code_address_from_NVM_0_6_7;
                    // Jump on the newly-received code !!!
          (*(code *)g_loadinfo.code_address_from_NVM_0_6_7)();
        }
                    // ... main function which loads FW sections and implements secure boot
        do_fw_load_on_all_cpus(g_loadinfo.load_flags);
      }
                    // Maybe power-down the NVM
      uVar2 = HW_00a00000.field386_0x2b844;
      HW_00a00000.field386_0x2b844 = uVar2 & 0xfffffffd;
    }
    wait_for_FH_UCODE_LOAD_STATUS_to_signal_fw_load_ok_for_given_CPU(0);
  }
                    // Set AUXREG[INT_VECTOR_BASE] to 0x00000000
  INT_VECTOR_BASE = 0;
                    // Jump to zero!
  (*(code *)0x0)();
  return;
}



void VECTOR_1_MemoryError(void)

{
  return;
}



void VECTOR_6(void)

{
  uint uVar1;
  
  uVar1 = STATUS32_L2;
  return;
}



// Initialize the offset for 3 NVM targets:
// enum iwl_nvm_access_target {
//  NVM_ACCESS_TARGET_CACHE = 0,
//  NVM_ACCESS_TARGET_OTP = 1,
//  NVM_ACCESS_TARGET_EEPROM = 2,
// };
// 
// The NVM is located at 0xa38000. There are some configuration:
// 
//  HW@a26c04 = 0x00000002
// 
//  HW@a33ffc = 0x0badadd7
// 
//  HW@a34000 = 0x0001f000 => offset 0x7000
//  HW@a34004 = 0x00018c00 => offset 0x0c00
//  HW@a34008 = 0x0001d400 => offset 0x5400
//  HW@a3400c = 0x0001ec00 => offset 0x6c00
// 

uint NVM_init_target_offsets(void)

{
  uint NVM_configuration;
  uint uVar1;
  
                    // [0] => 0x0c00
                    // [1] => 0x7000
                    // [2] => 0x5400
  NVM_target_offsets_2_1_3_0_used_in_a33ffc[0] = 2;
  NVM_target_offsets_2_1_3_0_used_in_a33ffc[1] = 1;
  NVM_target_offsets_2_1_3_0_used_in_a33ffc[2] = 3;
  uVar1 = 0;
                    // default offsets, which are not used
  NVM_start_offset_for_target[0] = 0x808;
  NVM_start_offset_for_target[1] = 0x4008;
  NVM_start_offset_for_target[2] = 0x3808;
  NVM_configuration = HW_00a00000.field369_0x26c04;
  NVM_target_offsets_2_1_3_0_used_in_a33ffc[3] = 0;
  NVM_start_offset_for_target[3] = 0;
  if ((NVM_configuration & 1) == 0) {
    for (; uVar1 < 3; uVar1 = uVar1 + 1) {
      NVM_configuration =
           HW_00a00000.field390_0x33ffc[NVM_target_offsets_2_1_3_0_used_in_a33ffc[uVar1]] & 0x1ffff;
      if (NVM_configuration != 0) {
        NVM_configuration = NVM_configuration - 0x18000;
        NVM_start_offset_for_target[uVar1] = NVM_configuration;
      }
    }
  }
  return NVM_configuration;
}



void NVM_initialize_and_load_data(void)

{
  uint section_idx;
  
  NVM_init_target_offsets();
  NVM_load_sections_from_HW_a38000();
                    // initialize a table to get each section in target 0
  for (section_idx = 0; section_idx < 0x10; section_idx = section_idx + 1) {
    NVM_section_reloffsets_for_type[section_idx] = 0xffffffff;
  }
  for (section_idx = 0; section_idx < NVM_sections_count_for_target[0];
      section_idx = section_idx + 1) {
    NVM_section_reloffsets_for_type
    [(ushort)NVM_sections_for_target[0].sections[section_idx].section_type] =
         NVM_sections_for_target[0].sections[section_idx].relative_offset;
  }
  return;
}



uint NVM_get_section_u32offset_for_type(uint section_type)

{
  uint uVar1;
  
  if (0xf < section_type) {
    abort_with_SB_CPU_1_CPU_2_STATUS(0x15e5,section_type);
  }
  uVar1 = NVM_section_reloffsets_for_type[section_type] + 1;
  if (NVM_section_reloffsets_for_type[section_type] != 0xffffffff) {
    uVar1 = 1;
  }
  return uVar1;
}



// WARNING: Inlined function: __push_r18_to_r13

void NVM_read_data_from_section
               (uint section_type,uint current_offset,uint *out_buffer,uint out_u32count)

{
  uint uVar1;
  uint uVar2;
  
  if (NVM_section_reloffsets_for_type[section_type] == 0xffffffff) {
    abort_with_SB_CPU_1_CPU_2_STATUS(0x15e6,section_type);
  }
  uVar2 = 0;
  while( true ) {
    if (out_u32count <= uVar2) {
      return;
    }
    if (NVM_start_offset_for_target[0] == 0xffffffff) break;
    uVar1 = NVM_read_u32_from_HW_a38000_plus_offset
                      (NVM_start_offset_for_target[0] +
                       (NVM_section_reloffsets_for_type[section_type] + current_offset + uVar2) * 4)
    ;
    out_buffer[uVar2] = uVar1;
    uVar2 = uVar2 + 1;
  }
  abort_with_SB_CPU_1_STATUS(0x15e3);
  return;
}



// WARNING: Inlined function: __push_r15_to_r13
// Read 32 bits from the Non-Volatile Memory using target 0 and given section type

uint NVM_read_u32_from_section(uint section_type,uint offset_of_u32)

{
  uint uVar1;
  
  if (NVM_section_reloffsets_for_type[section_type] == 0xffffffff) {
    abort_with_SB_CPU_1_CPU_2_STATUS(0x15e4,section_type);
  }
  if (NVM_start_offset_for_target[0] != 0xffffffff) {
    uVar1 = NVM_read_u32_from_HW_a38000_plus_offset
                      (NVM_start_offset_for_target[0] +
                       (NVM_section_reloffsets_for_type[section_type] + offset_of_u32) * 4);
    return uVar1;
  }
  uVar1 = 0x15e3;
  abort_with_SB_CPU_1_CPU_2_STATUS(0x15e3,0);
  return uVar1;
}



uint HW_maybe_enable_NVM__initialize_something_HW_a020xx_(void)

{
  uint uVar1;
  
                    // Maybe power-up the NVM?
  uVar1 = HW_00a00000.field386_0x2b844;
  HW_00a00000.field386_0x2b844 = uVar1 | 2;
  initialize_something_HW_a020xx(10);
  initialize_something_HW_a020xx(10);
  return 0;
}



uint NVM_read_u32_from_HW_a38000_plus_offset(uint offset)

{
  return *(uint *)(HW_00a00000.field392_0x38000 + offset);
}



// WARNING: Inlined function: __push_r21_to_r13
// Read sections from the Non-Volatile Memory at 0x00a38000 (size 0x8000)

void NVM_load_sections_from_HW_a38000(void)

{
  uint uVar1;
  uint sect_idx;
  uint tgt_index;
  uint relative_offset;
  uint tgt_start_off;
  undefined4 uStack_30;
  uint uStack_2c;
  
  memzero(NVM_sections_for_target,0x1200);
  memzero(NVM_sections_count_for_target,0x10);
  memzero(UINT_ARRAY_ram_00402220,0x10);
                    // there are 3 targets (0, 1, 2) which are used
  tgt_index = 0;
  do {
    if (3 < tgt_index) {
      return;
    }
    tgt_start_off = NVM_start_offset_for_target[tgt_index];
    if (tgt_start_off != 0xffffffff) {
      relative_offset = 0;
      uVar1 = tgt_start_off;
      while (uVar1 = NVM_read_u32_from_HW_a38000_plus_offset(uVar1), uVar1 != 0) {
                    // 32-bit header:
                    //   type (iwl_nvm_section_type) || subtype || count of u32
        uStack_2c = CONCAT22(uStack_2c._2_2_,(ushort)(uVar1 >> 0x1c));
        uStack_30 = CONCAT22((short)(uVar1 & 0x7ff),(short)((uVar1 & 0xffc000) >> 0xe));
        sect_idx = NVM_sections_count_for_target[tgt_index];
        NVM_sections_for_target[tgt_index].sections[sect_idx].size_and_subtype = uStack_30;
        NVM_sections_for_target[tgt_index].sections[sect_idx].section_type = uStack_2c;
        NVM_sections_for_target[tgt_index].sections[sect_idx].relative_offset = relative_offset + 1;
        NVM_sections_count_for_target[tgt_index] = sect_idx + 1;
        if (sect_idx + 1 == 0x60) break;
        if (uVar1 >> 0x1c == 0xf) {
          if (NVM_start_offset_for_target[tgt_index] == 0xffffffff) goto LAB_ram_00060a0c;
          uVar1 = NVM_read_u32_from_HW_a38000_plus_offset
                            (NVM_start_offset_for_target[tgt_index] + (relative_offset + 1) * 4);
          relative_offset = (uVar1 - 0x18000) - tgt_start_off >> 2;
          UINT_ARRAY_ram_00402220[tgt_index] = uVar1;
        }
        else {
                    // increment by the size of the section
          relative_offset = relative_offset + (uVar1 & 0x7ff) + 1;
        }
        if (NVM_start_offset_for_target[tgt_index] == 0xffffffff) {
LAB_ram_00060a0c:
          abort_with_SB_CPU_1_STATUS(0x15e3);
          return;
        }
        uVar1 = NVM_start_offset_for_target[tgt_index] + relative_offset * 4;
      }
    }
    tgt_index = tgt_index + 1;
  } while( true );
}



void write_HW_a24b08_value_1_and_0(void)

{
  HW_00a00000.field358_0x24b08 = 1;
  HW_00a00000.field358_0x24b08 = 0;
  return;
}



uint SECBOOT_send_first_bytes_of_signature_sect_to_cryptoproc_HW_a25000__SHA256
               (FW_SIGNATURE_SECTION *param_1)

{
  uint uVar1;
  
  uVar1 = CRYPTO_send_bytes_to_HW_a25000__SHA256((byte *)param_1,0x80);
  return uVar1;
}



uint SECBOOT_send_last_bytes_of_signature_sect_to_cryptoproc_HW_a25000__SHA256
               (FW_SIGNATURE_SECTION *signature_section)

{
  uint uVar1;
  
  uVar1 = CRYPTO_send_bytes_to_HW_a25000__SHA256
                    ((byte *)&signature_section->number_sections_for_signature,
                     signature_section->number_sections_for_signature * 0x10 + 4);
  return uVar1;
}



void CRYPTO_load_pubkey_and_signature_into_HW_a2xxxx_and_launch_RSA_decrypt
               (uint *pubkey,uint *signature)

{
  CRYPTO_load_pubkey_and_signature_into_HW_a2xxxx(pubkey,signature);
  CRYPTO_start_RSA2048_decrypt__write_1_to_HW_a2506c_and_a25064();
  return;
}



// WARNING: Inlined function: __push_r14_r13

void * CRYPTO_load_pubkey_and_signature_into_HW_a2xxxx(uint *pubkey,uint *signature)

{
  uint uVar1;
  uint *puVar2;
  
  uVar1 = HW_00a00000.maybe_reset_cryptoprocessor;
  HW_00a00000.maybe_reset_cryptoprocessor = uVar1 | 1;
  CRYPTO_initialize_cryptoprocessor_HW_a2xxxx();
  CRYPTO_load_RSA2048_pubkey_into_HW_a24900(pubkey);
  puVar2 = CRYPTO_load_RSA2048_signature_into_HW_a24800(signature);
  return puVar2;
}



int CRYPTO_wait_for_cryptoproc_and_read_RSA2048_decrypted
              (int do_blocking_wait,uint *decrypted_RSA2048)

{
  int iVar1;
  uint operation_result;
  
  operation_result = CRYPTO_is_HW_a24b04_and_a24b00__ready__maybe_wait_for_RSAdecrypt_op();
  if (operation_result == 0) {
    if (do_blocking_wait == 0) {
      return 0;
    }
    CRYPTO_wait_for_HW_a24b04_and_a24b00__ready();
  }
  operation_result = HW_00a00000.field357_0x24b04;
  if ((operation_result & 6) == 6) {
    CRYPTO_read_RSA2048_decrypted_from_HW_a24a00(decrypted_RSA2048);
    CRYPTO_write_1_to_HW_a20804__maybe_signal_cryptoproc_that_result_was_read();
    return 1;
  }
  iVar1 = 0x309;
  abort_with_SB_CPU_1_CPU_2_STATUS(0x309,0);
  return iVar1;
}



void CRYPTO_read_RSA2048_decrypted_from_HW_a24a00(uint *decrypted_RSA2048)

{
  uint uVar1;
  
  for (uVar1 = 0; uVar1 < 0x40; uVar1 = uVar1 + 1) {
    decrypted_RSA2048[uVar1] = HW_00a00000.RSA2048_decrypted[uVar1];
  }
  return;
}



int CRYPTO_initialize_cryptoprocessor_HW_a2xxxx(void)

{
  uint uVar1;
  uint WFPM_CTRL_REG;
  
  WFPM_CTRL_REG = HW_00a00000.WFPM_CTRL_REG;
  uVar1 = wait_for_HW_a20800_feature_bit_ready(0,100000);
                    // abort if timeout
  if (uVar1 == 0) {
    abort_with_SB_CPU_1_CPU_2_STATUS(0x304,WFPM_CTRL_REG);
  }
  write_HW_a24b08_value_1_and_0();
  HW_00a00000.field356_0x24b00 = 3;
  return 0xa24b00;
}



void CRYPTO_write_1_to_HW_a20804__maybe_signal_cryptoproc_that_result_was_read(void)

{
  HW_00a00000.field334_0x20804 = 1;
  return;
}



// WARNING: Inlined function: __push_r14_r13

int CRYPTO_wait_for_HW_a24b04_and_a24b00__ready(void)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  bool bVar4;
  
  uVar3 = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
  uVar3 = uVar3 + 100000;
  do {
    uVar1 = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
    iVar2 = uVar1 - uVar3;
    bVar4 = uVar1 == uVar3;
    uVar1 = CRYPTO_is_HW_a24b04_and_a24b00__ready__maybe_wait_for_RSAdecrypt_op();
  } while (uVar1 == 0 && (iVar2 < 0 || bVar4));
  if (uVar1 != 0) {
    return uVar1;
  }
  iVar2 = 0x307;
  abort_with_SB_CPU_1_CPU_2_STATUS(0x307,0);
  return iVar2;
}



uint * CRYPTO_load_RSA2048_pubkey_into_HW_a24900(uint *pubkey)

{
  uint uVar1;
  
  for (uVar1 = 0; uVar1 < 0x40; uVar1 = uVar1 + 1) {
    HW_00a00000.loaded_RSA2048_pubkey_modulus[uVar1] = pubkey[uVar1];
  }
                    // TRACE: LMACPC=0x00060b8e (after loading FW)
  return pubkey;
}



uint * CRYPTO_load_RSA2048_signature_into_HW_a24800(uint *signature)

{
  uint uVar1;
  
  for (uVar1 = 0; uVar1 < 0x40; uVar1 = uVar1 + 1) {
    HW_00a00000.loaded_RSA2048_signature[uVar1] = signature[uVar1];
  }
  return signature;
}



// WARNING: Inlined function: __push_r14_r13

uint CRYPTO_send_SHA256_padding(void)

{
  uint u32_count_modulo_16;
  int iVar1;
  uint auStack96 [19];
  
  auStack96[2] = 0x80;
  u32_count_modulo_16 =
       BOOTROM_HW_a04c40_pointers_ram_00401000.size_of_data_sent_to_SHA256 >> 2 & 0xf;
  if (u32_count_modulo_16 < 0xe) {
                    // map 0 to 0x10 ... and 0xd to 3
    iVar1 = 0x10 - u32_count_modulo_16;
  }
  else {
                    // map 0xe to 0x12 and 0xf to 0x11
    iVar1 = 0x20 - u32_count_modulo_16;
  }
  memzero(auStack96 + 3,(iVar1 + -3) * 4);
  auStack96[iVar1] =
       (BOOTROM_HW_a04c40_pointers_ram_00401000.size_of_data_sent_to_SHA256 >> 0x1d) << 0x18;
  auStack96[iVar1 + 1] =
       (BOOTROM_HW_a04c40_pointers_ram_00401000.size_of_data_sent_to_SHA256 & 0x1fffffff) >> 5 &
       0xff00ff00 | BOOTROM_HW_a04c40_pointers_ram_00401000.size_of_data_sent_to_SHA256 << 0x1b |
       (BOOTROM_HW_a04c40_pointers_ram_00401000.size_of_data_sent_to_SHA256 & 0x1fffffff) >> 0x15 |
       (BOOTROM_HW_a04c40_pointers_ram_00401000.size_of_data_sent_to_SHA256 & 0x1fe0) << 0xb;
  flush_DCache_lines_and_wait_for_flush((uint)(auStack96 + 2),0x4c);
  u32_count_modulo_16 = CRYPTO_send_bytes_to_HW_a25000__SHA256((byte *)(auStack96 + 2),iVar1 << 2);
  return u32_count_modulo_16;
}



void CRYPTO_start_RSA2048_decrypt__write_1_to_HW_a2506c_and_a25064(void)

{
  HW_00a00000.field365_0x2506c = 1;
  HW_00a00000.field363_0x25064 = 1;
  BOOTROM_HW_a04c40_pointers_ram_00401000.size_of_data_sent_to_SHA256 = 0;
  return;
}



uint CRYPTO_read_HW_a25040_SHA256_digest_u32(uint index)

{
  return HW_00a00000.SHA256_digest[index];
}



void write_1_to_HW_a2506c_and_a25064(void)

{
  HW_00a00000.field365_0x2506c = 1;
  HW_00a00000.field363_0x25064 = 1;
  BOOTROM_HW_a04c40_pointers_ram_00401000.size_of_data_sent_to_SHA256 = 0;
  return;
}



int CRYPTO_wait_for_HW_a25060_ready__SHA256_computed(void)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  bool bVar5;
  
  uVar1 = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
  do {
    uVar2 = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
    uVar3 = HW_00a00000.field362_0x25060;
    bVar5 = (uVar3 & 3) == 2;
    if (bVar5) break;
  } while ((int)(uVar2 - (uVar1 + 30000)) < 0 || uVar2 == uVar1 + 30000);
  if (bVar5) {
    return 2;
  }
  iVar4 = 0x30c;
  abort_with_SB_CPU_1_CPU_2_STATUS(0x30c,0);
  return iVar4;
}



// WARNING: Inlined function: __push_r15_to_r13

uint CRYPTO_send_bytes_to_HW_a25000__SHA256(byte *addr,uint size)

{
  uint uVar1;
  uint uVar2;
  uint u32count;
  uint uVar3;
  uint crypto_status;
  
  uVar3 = HW_00a00000.field364_0x25068;
  uVar2 = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
  HW_00a00000.CSR_GP_UCODE_REG = (uint)addr;
  u32count = size >> 2;
  do {
    do {
      if (u32count == 0) {
        BOOTROM_HW_a04c40_pointers_ram_00401000.size_of_data_sent_to_SHA256 =
             BOOTROM_HW_a04c40_pointers_ram_00401000.size_of_data_sent_to_SHA256 + size;
        return BOOTROM_HW_a04c40_pointers_ram_00401000.size_of_data_sent_to_SHA256;
      }
      for (; (u32count != 0 && (uVar3 < 0x10)); uVar3 = uVar3 + 1) {
        uVar1 = HW_00a00000.mem_data_stream_after_write_to_CSR_GP_UCODE_REG;
        u32count = u32count - 1;
                    // feed into HW a25000 chunks of 16 u32 => 64 bytes
        HW_00a00000.SHA256_input_block[uVar3] =
             uVar1 >> 0x18 | (uVar1 & 0xff00) << 8 | uVar1 >> 8 & 0xff00ff00 | uVar1 << 0x18;
      }
      uVar3 = uVar3 & 0xf;
    } while (uVar3 != 0);
    do {
                    // wait for the cryptoprocessor to have ingested 64 bytes
      uVar1 = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
      crypto_status = HW_00a00000.field362_0x25060;
    } while (((crypto_status ^ 1) & 1) == 0 &&
             ((int)(uVar1 - (uVar2 + 30000)) < 0 || uVar1 == uVar2 + 30000));
  } while (((crypto_status ^ 1) & 1) != 0);
  uVar2 = 0x308;
  abort_with_SB_CPU_1_STATUS(0x308);
  return uVar2;
}



// WARNING: Inlined function: __push_r16_to_r13

int CRYPTO_finalize_SHA256_and_compare_with_expected(uint *expected_value,uint *read_value)

{
  uint *puVar1;
  uint uVar2;
  uint index;
  int is_equal;
  
  is_equal = 1;
  CRYPTO_send_SHA256_padding();
  index = 0;
  CRYPTO_wait_for_HW_a25060_ready__SHA256_computed();
  while (index < 8) {
    uVar2 = CRYPTO_read_HW_a25040_SHA256_digest_u32(index);
    if (read_value != (uint *)0x0) {
      read_value[index] = uVar2;
    }
    puVar1 = expected_value + index;
    index = index + 1;
    if (uVar2 != *puVar1) {
      is_equal = 0;
    }
  }
  return is_equal;
}



// Regions bitmaps to represent access mask/usage of each page
//   [1] 0x00000000..0x00038000 (size 0x38000 = 224 KB)
//             => 3 bitmaps, 0xa04c20 0xa04c24 0xa04c28
//   [3] 0x00080000..0x00090000 (size 0x10000 = 64 KB)
//             => 2 bitmaps, 0xa04c40 0xa04c44
//   [0] 0x00400000..0x00490000 (size 0x90000 = 576 KB)
//             => 5 bitmaps, 0xa04c00 0xa04c04 0xa04c08 0xa04c0c 0xa04c10
//   [2] 0x00800000..0x00818000 (size 0x18000 = 96 KB)
//             => 1 bitmap , 0xa04c60
//   [4] 0x00880000..0x00888000 (size 0x8000 = 32 KB)
//             => 1 bitmap , 0xa04c80
// 
// Current config:
//     00a04c00: 0xffffffff        for 00400000..00420000
//     00a04c04: 0xffffffff        for 00420000..00440000
//     00a04c08: 0xffffffff        for 00440000..00460000
//     00a04c0c: 0xffffffff        for 00460000..00480000
//     00a04c10: 0x00000000        for 00480000..004a0000
//     00a04c14: 0x00000000        for 004a0000..004c0000
//     -
//     00a04c20: 0xffffffff        for 00000000..00020000
//     00a04c24: 0x00ffffff        for 00020000..00040000
//     00a04c28: 0x00000000        for 00040000..00060000
//     -
//     00a04c40: 0x0000ffff        for 00080000..000a0000
//     00a04c44: 0x00000000        for 000a0000..000c0000
//     -
//     00a04c60: 0x007fffff        for 00800000..00820000
//     -
//     00a04c80: 0x000000ff        for 00880000..008a0000
// 
// * page index = addr >> 12 (each page is 4096 bytes)
// * 32 bits => 32 pages => 128 KB = 0x20000 bytes

void initialize_known_fw_regions_accessmask_with_HW_a04cxx(void)

{
  BOOTROM_HW_a04c00_pointers_ram_00402428.hw_a04c00 = HW_00a00000.field249_0x4c00;
  BOOTROM_HW_a04c00_pointers_ram_00402428.hw_a04c04 = HW_00a00000.field249_0x4c00 + 4;
  BOOTROM_HW_a04c00_pointers_ram_00402428.hw_a04c08 = HW_00a00000.field249_0x4c00 + 8;
  BOOTROM_HW_a04c00_pointers_ram_00402428.hw_a04c0c = HW_00a00000.field249_0x4c00 + 0xc;
  BOOTROM_HW_a04c00_pointers_ram_00402428.hw_a04c10 = HW_00a00000.field249_0x4c00 + 0x10;
  BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[0].region_usedchunks =
       &BOOTROM_HW_a04c00_pointers_ram_00402428.hw_a04c00;
  BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[0].addr_start = 0x400000;
  BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[0].addr_end = 0x490000;
  BOOTROM_HW_a04c20_pointers_ram_00402214.hw_a04c20 = HW_00a00000.field249_0x4c00 + 0x20;
  BOOTROM_HW_a04c20_pointers_ram_00402214.hw_a04c24 = HW_00a00000.field249_0x4c00 + 0x24;
  BOOTROM_HW_a04c20_pointers_ram_00402214.hw_a04c28 = HW_00a00000.field249_0x4c00 + 0x28;
  BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[1].region_usedchunks =
       &BOOTROM_HW_a04c20_pointers_ram_00402214.hw_a04c20;
  BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[1].addr_start = 0;
  BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[1].addr_end = 0x38000;
  BOOTROM_HW_a04c40_pointers_ram_00401000.hw_a04c40 = HW_00a00000.field249_0x4c00 + 0x40;
  BOOTROM_HW_a04c40_pointers_ram_00401000.hw_a04c44 = HW_00a00000.field249_0x4c00 + 0x44;
  BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[3].region_usedchunks =
       &BOOTROM_HW_a04c40_pointers_ram_00401000.hw_a04c40;
  BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[3].addr_start = 0x80000;
  BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[3].addr_end = 0x90000;
  BOOTROM_HW_a04c40_pointers_ram_00401000.hw_a04c60 = HW_00a00000.field249_0x4c00 + 0x60;
  BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[2].region_usedchunks =
       &BOOTROM_HW_a04c40_pointers_ram_00401000.hw_a04c60;
  BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[2].addr_start = 0x800000;
  BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[2].addr_end = 0x818000;
  BOOTROM_HW_a04c40_pointers_ram_00401000.hw_a04c80 = HW_00a00000.field249_0x4c00 + 0x80;
  BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[4].region_usedchunks =
       &BOOTROM_HW_a04c40_pointers_ram_00401000.hw_a04c80;
  BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[4].addr_start = 0x880000;
  BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[4].addr_end = 0x888000;
  return;
}



FW_SIGNATURE_SECTION *
SECBOOT_initialize_globals_and_receive_signinfo_ptr(uint cpu_index,FWLOAD_FLAGS fwload_flags)

{
  uint offset_for_signinfo;
  
  g_has_decrypted_signed_SHA256 = 0;
  offset_for_signinfo = 9;
  if (cpu_index != 0) {
    offset_for_signinfo = 10;
  }
  current_cpu_for_which_fwsections_are_loaded = cpu_index;
  g_fwload_flags = fwload_flags;
  p_current_section_with_signinfo =
       (FW_SIGNATURE_SECTION *)NVM_read_u32_from_section(6,offset_for_signinfo);
  return p_current_section_with_signinfo;
}



// WARNING: Inlined function: __push_r16_to_r13
// update bits which follow which region was written

int update_memory_region_markbit(byte *addr,uint size,int do_set)

{
  BOOTROM_KNOWN_FW_REGIONS *pBVar1;
  uint known_reg_idx;
  
  pBVar1 = (BOOTROM_KNOWN_FW_REGIONS *)addr;
  for (known_reg_idx = 0; known_reg_idx < 5; known_reg_idx = known_reg_idx + 1) {
    pBVar1 = BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0 + known_reg_idx;
    if (((byte *)BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[known_reg_idx].addr_start <= addr) &&
       (pBVar1 = (BOOTROM_KNOWN_FW_REGIONS *)
                 BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[known_reg_idx].addr_end, addr < pBVar1)
       ) break;
  }
  if (known_reg_idx == 5) {
    pBVar1 = (BOOTROM_KNOWN_FW_REGIONS *)0x4000;
    abort_with_SB_CPU_1_CPU_2_STATUS(0x4000,(uint)addr);
  }
  if (size != 0) {
    if (((addr < (byte *)BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[known_reg_idx].addr_start) ||
        (addr + size <= addr)) ||
       ((byte *)BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[known_reg_idx].addr_end < addr + size))
    {
      abort_with_SB_CPU_1_CPU_2_STATUS(0x4001,(uint)addr);
    }
    pBVar1 = (BOOTROM_KNOWN_FW_REGIONS *)
             update_regionchunkbits_for_selected_chunk
                       ((uint)addr,
                        BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[known_reg_idx].addr_start,size,
                        BOOTROM_KNOWN_FW_REGIONS_ARRAY_ram_004022a0[known_reg_idx].region_usedchunks
                        ,do_set);
  }
  return (int)pBVar1;
}



uint set_bit12_of_PREG_PRPH_WPROT_9000(void)

{
  uint uVar1;
  
  uVar1 = HW_00a00000.PREG_PRPH_WPROT_9000;
  HW_00a00000.PREG_PRPH_WPROT_9000 = uVar1 | 0x1000;
  return uVar1 | 0x1000;
}



uint write_zero_to_PREG_PRPH_WPROT_9000(void)

{
  HW_00a00000.PREG_PRPH_WPROT_9000 = 0;
  return 0xa04c80;
}



void NVM_verify_that_section_6_starts_with_0xb0010ade(void)

{
  uint uVar1;
  
  uVar1 = NVM_read_u32_from_section(6,0);
  if (uVar1 == 0xb0010ade) {
    return;
  }
  abort_with_SB_CPU_1_CPU_2_STATUS(0x310,0);
  return;
}



int SECBOOT_loadsignature_loadsections_verifysign(void)

{
  int iVar1;
  
  SECBOOT_load_pubkey_and_signature_from_signature_section();
  SECBOOT_wait_receive_sections_and_update_SHA256();
  iVar1 = SECBOOT_finalize_SHA256_and_verify_signature_digest();
  return iVar1;
}



uint verify_that_fwheader_0x28_is_greatereq_NVM_0_6_1(void)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = NVM_read_u32_from_section(6,1);
  uVar2 = get_signinfo_unknown_field_0x28();
  if (uVar1 <= uVar2) {
    return uVar2;
  }
  uVar1 = 0x302;
  abort_with_SB_CPU_1_CPU_2_STATUS(0x302,0);
  return uVar1;
}



int SECBOOT_get_signing_public_key(FWLOAD_FLAGS load_flags,uint *pubkey)

{
  int is_ok;
  uint uVar1;
  
  uVar1 = 0;
  if ((load_flags & FWLD_USE_PROVIDED_PUBKEY_FROM_FW__0x40) == 0) {
    if ((load_flags & FWLD_USE_HARDCODED_KEY_IN_BOOTROM__enabled_in_prod__0x80) == 0) {
                    // load a public key from NVM/target 0/section 7
      NVM_read_data_from_section(7,0,pubkey,0x40);
    }
    else {
      for (; uVar1 < 0x40; uVar1 = uVar1 + 1) {
        pubkey[uVar1] = HARDCODED_SIGNATURE_RSA2048_PUBKEY[uVar1];
      }
    }
    is_ok = 1;
  }
  else {
    is_ok = 0;
  }
  return is_ok;
}



// WARNING: Inlined function: __push_r14_r13

void wait_for_FH_UCODE_LOAD_STATUS_to_signal_fw_load_ok_for_given_CPU(uint cpu_index)

{
  uint cpu_mask;
  uint ucode_load_status;
  bool is_timed_out;
  uint start_time;
  uint time;
  
  is_timed_out = false;
  start_time = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
                    // cpu 0 -> mask is 0xffff
                    // cpu 1 -> mask is -0x10000 = 0xffff0000
  cpu_mask = (-(uint)(cpu_index == 0) & 0x1ffff) - 0x10000;
  ucode_load_status = HW_00a00000.FH_UCODE_LOAD_STATUS__from_device;
  while ((cpu_mask != (cpu_mask & ucode_load_status) && (!is_timed_out))) {
    ucode_load_status = HW_00a00000.FH_UCODE_LOAD_STATUS__from_device;
    time = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
    is_timed_out = false;
    if (-1 < (int)(time - (start_time + 7000000)) && time != start_time + 7000000) {
      is_timed_out = true;
    }
  }
  if (cpu_mask != (cpu_mask & ucode_load_status)) {
    abort_with_SB_CPU_1_CPU_2_STATUS(0x30a,ucode_load_status);
  }
  return;
}



// WARNING: Inlined function: __push_r14_r13
// Wait for the driver to fill FH_UCODE_LOAD_STATUS
// with enough bits, indicating the number of sections
// which were loaded
// (in function iwl_pcie_load_cpu_sections_8000)

void wait_for_driver_to_transmit_FW_sections(uint cpu_id,uint number_of_sections)

{
  uint uVar1;
  bool is_timeout;
  uint start_time;
  uint time;
  
  start_time = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
  uVar1 = HW_00a00000.FH_UCODE_LOAD_STATUS__from_device;
  is_timeout = false;
                    // TRACE: LMACPC=0x00061092
                    // TRACE: LMACPC=0x00061096
  while (uVar1 = uVar1 & (1 << ((byte)number_of_sections & 0x1f)) << ((cpu_id != 0) << 4),
        uVar1 == 0 && !is_timeout) {
                    // TRACE: LMACPC=0x0006107e
    uVar1 = HW_00a00000.FH_UCODE_LOAD_STATUS__from_device;
                    // TRACE: LMACPC=0x00061082
    time = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
    is_timeout = false;
                    // TRACE: LMACPC=0x0006108a
    if (-1 < (int)(time - (start_time + 7000000)) && time != start_time + 7000000) {
      is_timeout = true;
    }
  }
                    // TRACE: LMACPC=0x00061098
  if (uVar1 == 0) {
    abort_with_SB_CPU_1_CPU_2_STATUS(0x30d,number_of_sections);
  }
  return;
}



void do_fw_load_on_all_cpus(FWLOAD_FLAGS fwload_flags)

{
  undefined4 uVar1;
  uint uVar2;
  
  uVar2 = HW_00a00000.field230_0x3400;
  if ((uVar2 & 7) == 2) {
    uVar2 = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
    uVar1 = 7;
  }
  else {
    if ((fwload_flags & FWLD_write_zero_to_PREG_PRPH_WPROT_9000_before_loading__0x100) != 0) {
      write_zero_to_PREG_PRPH_WPROT_9000();
    }
    if ((fwload_flags & FWLD_SKIP_CPU0__0x1) == 0) {
      SECBOOT_do_fw_load_with_environment_intialization(0,fwload_flags);
    }
    if ((fwload_flags & FWLD_SKIP_CPU1__0x2) == 0) {
      SECBOOT_do_fw_load_with_environment_intialization(1,fwload_flags);
    }
    if ((fwload_flags & (FWLD_SKIP_CPU1__0x2|FWLD_SKIP_CPU0__0x1)) !=
        (FWLD_SKIP_CPU1__0x2|FWLD_SKIP_CPU0__0x1)) {
      return;
    }
    uVar2 = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
    uVar1 = 0x13;
  }
  update_SB_CPU1_CPU2_status(uVar1,uVar2);
  return;
}



uint wait_for_HW_a20800_feature_bit_ready(uint feature,int timeout_microseconds)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  byte *iVar4;
  bool bVar4;
  
  iVar4 = (byte *)&HW_00a00000.CSR_MSIX_BASE;
  uVar2 = HW_00a00000.DEVICE_SYSTEM_TIME_REG;
  iVar3 = uVar2 + timeout_microseconds;
  do {
                    // get time again
    iVar1 = *(int *)(iVar4 + 0x6c) - iVar3;
    bVar4 = *(int *)(iVar4 + 0x6c) == iVar3;
    uVar2 = CRYPTO_is_HW_a20800_feature_bit_ready(feature);
  } while (uVar2 == 0 && (iVar1 < 0 || bVar4));
  return uVar2;
}



void set_bit_in_HW_a20804(byte param_1)

{
  HW_00a00000.field334_0x20804 = 1 << (param_1 & 0x1f);
  return;
}



uint CRYPTO_is_HW_a20800_feature_bit_ready(uint feature)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = 1 << ((byte)feature & 0x1f);
  HW_00a00000.field333_0x20800 = uVar1;
  uVar2 = HW_00a00000.field333_0x20800;
  return (uint)((uVar2 & uVar1) != 0);
}



uint read_SB_CPU_1_STATUS(void)

{
  uint uVar1;
  
  uVar1 = HW_00a00000.SB_CPU_1_STATUS;
  return uVar1;
}



void update_SB_CPU1_CPU2_status(uint cpu1_status,uint cpu2_status)

{
  uint uVar1;
  
  uVar1 = HW_00a00000.SB_CPU_1_STATUS;
  HW_00a00000.SB_CPU_1_STATUS = cpu1_status | uVar1;
  HW_00a00000.SB_CPU_2_STATUS = cpu2_status;
  return;
}



void initialize_something_HW_a020xx(uint param_1)

{
  byte *iVar1;
  
  if (param_1 < 0x100000) {
    iVar1 = (byte *)&HW_00a00000.CSR_MSIX_BASE;
    HW_00a00000.field173_0x2008 = 0x20;
    HW_00a00000.field177_0x20d4 = param_1;
    write_to_HW_a01cfc_with_or_0x60000000(0x2000);
    iVar1[0xc] = 0x20;
    iVar1[0xd] = 0;
    iVar1[0xe] = 0;
    iVar1[0xf] = 0;
    return;
  }
  abort_with_SB_CPU_1_CPU_2_STATUS(0x370,0);
  return;
}


