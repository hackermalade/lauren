
# =========================================================================
# x87 FPU — opcodes 0xD8 through 0xDF
# Each entry is (mnemonic, operand_format).
# The D8-DF opcode space is decoded as: opcode_byte + ModRM.
# If ModRM.mod == 3, the reg field selects a register-form instruction;
# otherwise the reg field selects a memory-form instruction with the
# memory operand sized per the opcode byte.
# =========================================================================
OPCODE_X87 = {
    # D8: FADD/FMUL/FCOM/FCOMP/FSUB/FSUBR/FDIV/FDIVR (single precision)
    0xD8: {
        'reg': {
            0:('FADD',2,'ST0,STi'), 1:('FMUL',2,'ST0,STi'),
            2:('FCOM',2,'STi'),     3:('FCOMP',2,'STi'),
            4:('FSUB',2,'ST0,STi'), 5:('FSUBR',2,'ST0,STi'),
            6:('FDIV',2,'ST0,STi'), 7:('FDIVR',2,'ST0,STi'),
        },
        'mem': ('FADD',2,'ST0,m32fp'),
    },
    # D9: FLD/FST/FSTP/etc.
    0xD9: {
        'reg': {
            0:('FLD',2,'ST0,STi'),  1:('FXCH',2,'ST0,STi'),
            2:('FST',2,'STi'),      3:('FSTP',2,'STi'),
            4:('FLDENV',2,'M'),     5:('FLDCW',2,'Mw'),
            6:('FNSTENV',2,'M'),    7:('FNSTCW',2,'Mw'),
        },
        'mem': ('FLD',2,'ST0,m32fp'),
    },
    # DA: FCMOVcc / FIADD etc.
    0xDA: {
        'reg': {
            0:('FCMOVB',2,'ST0,STi'),1:('FCMOVE',2,'ST0,STi'),
            2:('FCMOVBE',2,'ST0,STi'),3:('FCMOVU',2,'ST0,STi'),
            4:('DB',1,''),           5:('FUCOMPP',2,''),
            6:('DB',1,''),           7:('DB',1,''),
        },
        'mem': ('FIADD',2,'ST0,m32int'),
    },
    # DB: FCMOVcc / FILD / FISTP etc.
    0xDB: {
        'reg': {
            0:('FCMOVNB',2,'ST0,STi'),1:('FCMOVNE',2,'ST0,STi'),
            2:('FCMOVNBE',2,'ST0,STi'),3:('FCMOVNU',2,'ST0,STi'),
            4:('FNENI',2,''),         5:('FNCLEX',2,''),
            6:('FNINIT',2,''),        7:('FNSETPM',2,''),
        },
        'mem': ('FILD',2,'ST0,m32int'),
    },
    # DC: FADD/FMUL/FCOM/FCOMP/FSUB/FSUBR/FDIV/FDIVR (double precision)
    0xDC: {
        'reg': {
            0:('FADD',2,'STi,ST0'), 1:('FMUL',2,'STi,ST0'),
            2:('FCOM',2,'STi'),     3:('FCOMP',2,'STi'),
            4:('FSUBR',2,'STi,ST0'),5:('FSUB',2,'STi,ST0'),
            6:('FDIVR',2,'STi,ST0'),7:('FDIV',2,'STi,ST0'),
        },
        'mem': ('FADD',2,'ST0,m64fp'),
    },
    # DD: FLD/FST/FSTP/etc. double
    0xDD: {
        'reg': {
            0:('FFREE',2,'STi'),    1:('FXCH',2,'STi'),
            2:('FST',2,'STi'),      3:('FSTP',2,'STi'),
            4:('FRSTOR',2,'M'),     5:('DB',1,''),
            6:('FNSAVE',2,'M'),     7:('FNSTSW',2,'Mw'),
        },
        'mem': ('FLD',2,'ST0,m64fp'),
    },
    # DE: FIADD etc. / FADDP etc. (single -> 16-bit int or reversed)
    0xDE: {
        'reg': {
            0:('FADDP',2,'STi,ST0'), 1:('FMULP',2,'STi,ST0'),
            2:('FCOMP',2,'STi'),     3:('DB',1,''),
            4:('FSUBRP',2,'STi,ST0'),5:('FSUBP',2,'STi,ST0'),
            6:('FDIVRP',2,'STi,ST0'),7:('FDIVP',2,'STi,ST0'),
        },
        'mem': ('FIADD',2,'ST0,m16int'),
    },
    # DF: various / FILD 16-bit / FISTP 16-bit
    0xDF: {
        'reg': {
            0:('FFREEP',2,'STi'),   1:('FXCH',2,'STi'),
            2:('FSTP',2,'STi'),     3:('FSTP',2,'STi'),
            4:('FNSTSW',2,'AX'),    5:('FUCOMPP',2,''),
            6:('FCOMIP',2,'ST0,STi'),7:('FCOMPP',2,''),
        },
        'mem': ('FILD',2,'ST0,m16int'),
    },
}

# =========================================================================
# VEX 0F38 MAP — three-byte escape 0F 38
# Entries with prefix-specific overrides are listed once; prefix handling
# is done by the decoder via _vex_pp.
# =========================================================================
OPCODE_VEX_38 = {
    0x00:('VPSHUFB',4,'Vdq,Hdq,Wdq'),
    0x01:('VPHADDW',4,'Vdq,Hdq,Wdq'),
    0x02:('VPHADDD',4,'Vdq,Hdq,Wdq'),
    0x03:('VPHADDSW',4,'Vdq,Hdq,Wdq'),
    0x04:('VPMADDUBSW',4,'Vdq,Hdq,Wdq'),
    0x05:('VPHSUBW',4,'Vdq,Hdq,Wdq'),
    0x06:('VPHSUBD',4,'Vdq,Hdq,Wdq'),
    0x07:('VPHSUBSW',4,'Vdq,Hdq,Wdq'),
    0x08:('VPSIGNB',4,'Vdq,Hdq,Wdq'),
    0x09:('VPSIGNW',4,'Vdq,Hdq,Wdq'),
    0x0A:('VPSIGND',4,'Vdq,Hdq,Wdq'),
    0x0B:('VPMULHRSW',4,'Vdq,Hdq,Wdq'),
    0x0C:('VPERMILPS',4,'Vdq,Hdq,Wdq'),
    0x0D:('VPERMILPD',4,'Vdq,Hdq,Wdq'),
    0x0E:('VTESTPS',4,'Vdq,Wdq'),
    0x0F:('VTESTPD',4,'Vdq,Wdq'),
    0x13:('VCVTPH2PS',4,'Vdq,Wq'),
    0x16:('VPERMPS',4,'Vqq,Hqq,Wqq'),
    0x17:('VPTEST',4,'Vdq,Wdq'),
    0x18:('VBROADCASTSS',4,'Vdq,Wss'),
    0x19:('VBROADCASTSD',4,'Vqq,Wsd'),
    0x1A:('VBROADCASTF128',4,'Vqq,Mdq'),
    0x1C:('VPABSB',4,'Vdq,Wdq'),
    0x1D:('VPABSW',4,'Vdq,Wdq'),
    0x1E:('VPABSD',4,'Vdq,Wdq'),
    0x20:('VPMOVSXBW',4,'Vdq,Wq'),
    0x21:('VPMOVSXBD',4,'Vdq,Wd'),
    0x22:('VPMOVSXBQ',4,'Vdq,Ww'),
    0x23:('VPMOVSXWD',4,'Vdq,Wq'),
    0x24:('VPMOVSXWQ',4,'Vdq,Wd'),
    0x25:('VPMOVSXDQ',4,'Vdq,Wq'),
    0x28:('VPMULDQ',4,'Vdq,Hdq,Wdq'),
    0x29:('VPCMPEQQ',4,'Vdq,Hdq,Wdq'),
    0x2A:('VMOVNTDQA',4,'Vdq,Mdq'),
    0x2B:('VPACKUSDW',4,'Vdq,Hdq,Wdq'),
    0x2C:('VMASKMOVPS',4,'Vdq,Hdq,Wdq'),
    0x2D:('VMASKMOVPD',4,'Vdq,Hdq,Wdq'),
    0x2E:('VMASKMOVPS',4,'Wdq,Hdq,Vdq'),
    0x2F:('VMASKMOVPD',4,'Wdq,Hdq,Vdq'),
    0x30:('VPMULLD',4,'Vdq,Hdq,Wdq'),
    0x31:('VPHMINPOSUW',4,'Vdq,Wdq'),
    0x32:('VPSRLD',4,'Vdq,Hdq,Wdq'),
    0x33:('VPSRAD',4,'Vdq,Hdq,Wdq'),
    0x34:('VPSLLD',4,'Vdq,Hdq,Wdq'),
    0x35:('VPSRLQ',4,'Vdq,Hdq,Wdq'),
    0x36:('VPSRLQ',4,'Vdq,Hdq,Wdq'),
    0x37:('VPSLLQ',4,'Vdq,Hdq,Wdq'),
    0x38:('VPMADDUB',4,'Vdq,Hdq,Wdq'),
    0x39:('VPMADDUBSW',4,'Vdq,Hdq,Wdq'),
    0x3A:('VPMINUW',4,'Vdq,Hdq,Wdq'),
    0x3B:('VPMINSW',4,'Vdq,Hdq,Wdq'),
    0x3C:('VPMINUD',4,'Vdq,Hdq,Wdq'),
    0x3D:('VPMINSD',4,'Vdq,Hdq,Wdq'),
    0x3E:('VPMAXUW',4,'Vdq,Hdq,Wdq'),
    0x3F:('VPMAXSW',4,'Vdq,Hdq,Wdq'),
    0x40:('VPMAXUD',4,'Vdq,Hdq,Wdq'),
    0x41:('VPMAXSD',4,'Vdq,Hdq,Wdq'),
    0x45:('VPSRLVD',4,'Vdq,Hdq,Wdq'),
    0x46:('VPSRAVD',4,'Vdq,Hdq,Wdq'),
    0x47:('VPSLLVD',4,'Vdq,Hdq,Wdq'),
    0x58:('VPBROADCASTD',4,'Vdq,Wd'),
    0x59:('VPBROADCASTQ',4,'Vdq,Wq'),
    0x5A:('VBROADCASTI128',4,'Vqq,Mdq'),
    0x78:('VPBROADCASTB',4,'Vdq,Wb'),
    0x79:('VPBROADCASTW',4,'Vdq,Ww'),
    0x8C:('VPMASKMOVD',4,'Vdq,Hdq,Wdq'),
    0x8E:('VPMASKMOVD',4,'Wdq,Hdq,Vdq'),
    0x90:('VPGATHERDD',4,'Vdq,vm32x,Vdq'),
    0x91:('VPGATHERQD',4,'Vdq,vm64x,Vdq'),
    0x92:('VPGATHERDD',4,'Vdq,vm32y,Vdq'),
    0x93:('VPGATHERQD',4,'Vdq,vm64y,Vdq'),
    0x96:('VFMADDSUB132PS',4,'Vdq,Hdq,Wdq'),
    0x97:('VFMSUBADD132PS',4,'Vdq,Hdq,Wdq'),
    0x98:('VFMADD132PS',4,'Vdq,Hdq,Wdq'),
    0x99:('VFMADD132PD',4,'Vdq,Hdq,Wdq'),
    0x9A:('VFMADD132SS',4,'Vss,Hss,Wss'),
    0x9B:('VFMADD132SD',4,'Vsd,Hsd,Wsd'),
    0x9C:('VFMSUB132PS',4,'Vdq,Hdq,Wdq'),
    0x9D:('VFMSUB132PD',4,'Vdq,Hdq,Wdq'),
    0x9E:('VFMSUB132SS',4,'Vss,Hss,Wss'),
    0x9F:('VFMSUB132SD',4,'Vsd,Hsd,Wsd'),
    0xA6:('VFMADDSUB213PS',4,'Vdq,Hdq,Wdq'),
    0xA7:('VFMSUBADD213PS',4,'Vdq,Hdq,Wdq'),
    0xA8:('VFMADD213PS',4,'Vdq,Hdq,Wdq'),
    0xA9:('VFMADD213PD',4,'Vdq,Hdq,Wdq'),
    0xAA:('VFMADD213SS',4,'Vss,Hss,Wss'),
    0xAB:('VFMADD213SD',4,'Vsd,Hsd,Wsd'),
    0xAC:('VFMSUB213PS',4,'Vdq,Hdq,Wdq'),
    0xAD:('VFMSUB213PD',4,'Vdq,Hdq,Wdq'),
    0xAE:('VFMSUB213SS',4,'Vss,Hss,Wss'),
    0xAF:('VFMSUB213SD',4,'Vsd,Hsd,Wsd'),
    0xB6:('VFMADDSUB231PS',4,'Vdq,Hdq,Wdq'),
    0xB7:('VFMSUBADD231PS',4,'Vdq,Hdq,Wdq'),
    0xB8:('VFMADD231PS',4,'Vdq,Hdq,Wdq'),
    0xB9:('VFMADD231PD',4,'Vdq,Hdq,Wdq'),
    0xBA:('VFMADD231SS',4,'Vss,Hss,Wss'),
    0xBB:('VFMADD231SD',4,'Vsd,Hsd,Wsd'),
    0xBC:('VFMSUB231PS',4,'Vdq,Hdq,Wdq'),
    0xBD:('VFMSUB231PD',4,'Vdq,Hdq,Wdq'),
    0xBE:('VFMSUB231SS',4,'Vss,Hss,Wss'),
    0xBF:('VFMSUB231SD',4,'Vsd,Hsd,Wsd'),
    0xDB:('VAESIMC',4,'Vdq,Wdq'),
    0xDC:('VAESENC',4,'Vdq,Hdq,Wdq'),
    0xDD:('VAESENCLAST',4,'Vdq,Hdq,Wdq'),
    0xDE:('VAESDEC',4,'Vdq,Hdq,Wdq'),
    0xDF:('VAESDECLAST',4,'Vdq,Hdq,Wdq'),
    0xF2:('ANDN',4,'Gy,By,Ey'),
    0xF3:('GRP17',4,'Gy,Ey,By'),
    0xF5:('BZHI',4,'Gy,Ey,By'),
    0xF6:('MULX',4,'Gy,Gy,DX,Ey'),
    0xF7:('BEXTR',4,'Gy,Ey,By'),
    0xF8:('SHLX',4,'Gy,Ey,By'),
    0xF9:('SARX',4,'Gy,Ey,By'),
    0xFA:('SHRX',4,'Gy,Ey,By'),
    0xFB:('PDEP',4,'Gy,By,Ey'),
    0xFC:('PEXT',4,'Gy,By,Ey'),
}

# =========================================================================
# VEX 0F3A MAP — three-byte escape 0F 3A
# Sparse by nature. Holes are invalid.
# =========================================================================
OPCODE_VEX_3A = {
    0x00:('VPERMQ',4,'Vqq,Wqq,Ib'),
    0x01:('VPERMPD',4,'Vqq,Wqq,Ib'),
    0x02:('VPBLENDD',4,'Vdq,Hdq,Wdq,Ib'),
    0x04:('VPERMILPS',4,'Vdq,Wdq,Ib'),
    0x05:('VPERMILPD',4,'Vdq,Wdq,Ib'),
    0x06:('VPERM2F128',4,'Vqq,Hqq,Wqq,Ib'),
    0x08:('VROUNDPS',4,'Vdq,Wdq,Ib'),
    0x09:('VROUNDPD',4,'Vdq,Wdq,Ib'),
    0x0A:('VROUNDSS',4,'Vss,Hss,Wss,Ib'),
    0x0B:('VROUNDSD',4,'Vsd,Hsd,Wsd,Ib'),
    0x0C:('VBLENDPS',4,'Vdq,Wdq,Ib'),
    0x0D:('VBLENDPD',4,'Vdq,Wdq,Ib'),
    0x0E:('VPBLENDW',4,'Vdq,Wdq,Ib'),
    0x0F:('VPALIGNR',4,'Vdq,Hdq,Wdq,Ib'),
    0x14:('VPEXTRB',4,'Ed,Vdq,Ib'),
    0x15:('VPEXTRW',4,'Ed,Vdq,Ib'),
    0x16:('VPEXTRD',4,'Ed,Vdq,Ib'),
    0x17:('VPEXTRQ',4,'Eq,Vdq,Ib'),
    0x18:('VINSERTPS',4,'Vdq,Hdq,Wss,Ib'),
    0x19:('VEXTRACTPS',4,'Ed,Vdq,Ib'),
    0x1D:('VPINSRB',4,'Vdq,Hdq,Ed,Ib'),
    0x20:('VPINSRD',4,'Vdq,Hdq,Ed,Ib'),
    0x21:('VINSERTPS',4,'Vdq,Hdq,Wss,Ib'),
    0x22:('VPINSRQ',4,'Vdq,Hdq,Eq,Ib'),
    0x38:('VINSERTI128',4,'Vqq,Hqq,Wdq,Ib'),
    0x39:('VEXTRACTI128',4,'Wdq,Vqq,Ib'),
    0x40:('VDPPS',4,'Vdq,Hdq,Wdq,Ib'),
    0x41:('VDPPD',4,'Vdq,Hdq,Wdq,Ib'),
    0x42:('VMPSADBW',4,'Vdq,Hdq,Wdq,Ib'),
    0x44:('VPCLMULQDQ',4,'Vdq,Hdq,Wdq,Ib'),
    0x46:('VPERM2I128',4,'Vqq,Hqq,Wqq,Ib'),
    0x48:('VPERMIL2PS',4,'Vdq,Hdq,Wdq,Ib'),
    0x49:('VPERMIL2PD',4,'Vdq,Hdq,Wdq,Ib'),
    0x4A:('VBLENDVPS',4,'Vdq,Hdq,Wdq,Ib'),
    0x4B:('VBLENDVPD',4,'Vdq,Hdq,Wdq,Ib'),
    0x4C:('VPBLENDVB',4,'Vdq,Hdq,Wdq,Ib'),
    0x60:('VPCMPESTRM',4,'Vdq,Wdq,Ib'),
    0x61:('VPCMPESTRI',4,'Vdq,Wdq,Ib'),
    0x62:('VPCMPISTRM',4,'Vdq,Wdq,Ib'),
    0x63:('VPCMPISTRI',4,'Vdq,Wdq,Ib'),
    0xDF:('VAESKEYGENASSIST',4,'Vdq,Wdq,Ib'),
}

# =========================================================================
# GROUP EXTENSION TABLES
# Indexed by ModRM.reg for the corresponding group opcode.
# =========================================================================
GRP1  = {0:'ADD',1:'OR', 2:'ADC',3:'SBB',4:'AND',5:'SUB',6:'XOR',7:'CMP'}
GRP1A = {0:'POP',1:'DB', 2:'DB', 3:'DB', 4:'DB', 5:'DB', 6:'DB', 7:'DB'}
GRP2  = {0:'ROL',1:'ROR',2:'RCL',3:'RCR',4:'SHL',5:'SHR',6:'SAL',7:'SAR'}
GRP3  = {0:'TEST',1:'TEST',2:'NOT',3:'NEG',4:'MUL',5:'IMUL',6:'DIV',7:'IDIV'}
GRP4  = {0:'INC',1:'DEC', 2:'DB', 3:'DB', 4:'DB', 5:'DB', 6:'DB', 7:'DB'}
GRP5  = {0:'INC',1:'DEC', 2:'CALL',3:'CALLF',4:'JMP',5:'JMPF',6:'PUSH',7:'DB'}
GRP6  = {0:'SLDT',1:'STR',2:'LLDT',3:'LTR',4:'VERR',5:'VERW',6:'DB',7:'DB'}
GRP7  = {0:'SGDT',1:'SIDT',2:'LGDT',3:'LIDT',4:'SMSW',5:'DB',6:'LMSW',7:'INVLPG'}
GRP8  = {0:'DB',1:'DB',2:'DB',3:'DB',4:'BT',5:'BTS',6:'BTR',7:'BTC'}
GRP9  = {0:'DB',1:'CMPXCHG8B',2:'DB',3:'DB',4:'DB',5:'DB',6:'VMPTRLD',7:'VMCLEAR'}
GRP10 = {0:'MOVSS',1:'MOVSS',2:'MOVSD',3:'MOVSD',4:'DB',5:'DB',6:'DB',7:'DB'}
GRP11 = {0:'MOV',1:'DB',2:'DB',3:'DB',4:'DB',5:'DB',6:'MOV',7:'DB'}
GRP12 = {0:'DB',1:'DB',2:'PSRLW',3:'DB',4:'PSRAW',5:'DB',6:'PSLLW',7:'DB'}
GRP13 = {0:'DB',1:'DB',2:'PSRLD',3:'DB',4:'PSRAD',5:'DB',6:'PSLLD',7:'DB'}
GRP14 = {0:'DB',1:'DB',2:'PSRLQ',3:'PSRLDQ',4:'DB',5:'DB',6:'PSLLQ',7:'PSLLDQ'}
GRP15 = {
    0:'FXSAVE',1:'FXRSTOR',2:'LDMXCSR',3:'STMXCSR',4:'XSAVE',5:'LFENCE',
    6:'MFENCE',7:'SFENCE',
}
GRP16 = {
    0:'PREFETCHNTA',1:'PREFETCHT0',2:'PREFETCHT1',3:'PREFETCHT2',
    4:'DB',5:'DB',6:'DB',7:'DB',
}
GRP17 = {0:'BLSR',1:'BLSMSK',2:'BLSI',3:'DB',4:'DB',5:'DB',6:'DB',7:'DB'}

# =========================================================================
# REGISTER NAME TABLES
# =========================================================================
REG_64      = ['rax','rcx','rdx','rbx','rsp','rbp','rsi','rdi']
REG_32      = ['eax','ecx','edx','ebx','esp','ebp','esi','edi']
REG_16      = ['ax','cx','dx','bx','sp','bp','si','di']
REG_8       = ['al','cl','dl','bl','ah','ch','dh','bh']
REG_8_REX   = ['al','cl','dl','bl','spl','bpl','sil','dil']

REG_64_REX  = ['r8','r9','r10','r11','r12','r13','r14','r15']
REG_32_REX  = ['r8d','r9d','r10d','r11d','r12d','r13d','r14d','r15d']
REG_16_REX  = ['r8w','r9w','r10w','r11w','r12w','r13w','r14w','r15w']
REG_8_REX   = ['r8b','r9b','r10b','r11b','r12b','r13b','r14b','r15b']

REG_XMM     = ['xmm%d' % i for i in range(16)]
REG_YMM     = ['ymm%d' % i for i in range(16)]
REG_ZMM     = ['zmm%d' % i for i in range(32)]
REG_XMM_REX = ['xmm%d' % i for i in range(16, 32)]
REG_YMM_REX = ['ymm%d' % i for i in range(16, 32)]

REG_SEG     = ['es','cs','ss','ds','fs','gs']
REG_CTRL    = ['cr0','cr2','cr3','cr4','cr8']
REG_DBG     = ['dr0','dr1','dr2','dr3','dr6','dr7']

# x87 register operands
REG_ST      = ['st(0)','st(1)','st(2)','st(3)','st(4)','st(5)','st(6)','st(7)']

# =========================================================================
# PREFIX CONSTANTS
# =========================================================================
PREFIX_LOCK     = 0xF0
PREFIX_REPNE    = 0xF2
PREFIX_REPE     = 0xF3
PREFIX_SEG_ES   = 0x26
PREFIX_SEG_CS   = 0x2E
PREFIX_SEG_SS   = 0x36
PREFIX_SEG_DS   = 0x3E
PREFIX_SEG_FS   = 0x64
PREFIX_SEG_GS   = 0x65
PREFIX_OPSIZE   = 0x66
PREFIX_ADDRSIZE = 0x67
REX_BASE        = 0x40   # through 0x4F
VEX_2BYTE       = 0xC5
VEX_3BYTE       = 0xC4

# =========================================================================
# REX BIT FIELDS
# =========================================================================
REX_W  = 0x08
REX_R  = 0x04
REX_X  = 0x02
REX_B  = 0x01
