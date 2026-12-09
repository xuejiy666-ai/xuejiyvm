/*
 * libvmp.so —— 壳入口 stub (含 anti-frida / anti-xposed / anti-dump / 自校验)
 * payload 追加在本 so 尾部: [ ...so... ][ 'VMPX' | u32 len | salt[16] | targets | 密文 ]
 * 所有字符串都是三层混淆(倒序 + 每串独立 (k1,k2) 的 XOR 流), 运行期才解到栈上, 用完就抹。
 */
#include <jni.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <dirent.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/poll.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <stdarg.h>
#include <sys/syscall.h>
#include <dlfcn.h>
#include <link.h>
#include <elf.h>
#include <android/log.h>
#include <android/dlext.h>

static const unsigned char S_PT[] = {0xcc,0x61,0x3a,0xc6,0x79,0x16,0};
static const unsigned char K_PT[] = {0x66,0xa7,0};
static const unsigned char S_PR[] = {0x47,0x09,0xac,0x53,0x03,0};
static const unsigned char K_PR[] = {0x73,0xae,0};
static const unsigned char S_SY[] = {0xd2,0x65,0x35,0xfc,0x99,0x4c,0xf3,0};
static const unsigned char K_SY[] = {0x80,0xb5,0};
static const unsigned char S_AD[] = {0x7d,0x35,0xf4,0x8a,0x77,0x38,0xd1,0x8a,0x45,0x09,0xee,0x91,0x50,0x12,0xb3,0x61,0x27,0xec,0};
static const unsigned char K_AD[] = {0x8d,0xbc,0};


/* 这些 import 名会出现在 .dynstr 里, 直接给逆向提示; 改成运行期 dlsym 拿, 名字也混淆 */
static void *dsym(const unsigned char *tbl, const unsigned char *key, int n);
static void initSyms(void);

/* OLLVM 函数级注解: 全局开关关闭时依然只对被注解的函数生效 */
#define OBF_FLA   __attribute__((annotate("fla")))
#define OBF_BCF   __attribute__((annotate("bcf")))
#define OBF_SUB   __attribute__((annotate("sub")))
#define OBF_SPLIT __attribute__((annotate("split")))
#define OBF_NOFLA __attribute__((annotate("nofla")))

static long (*p_ptrace)(int, ...) = NULL;
static int (*p_prctl)(int, ...) = NULL;
static long (*p_syscall)(long, ...) = NULL;
static void *(*p_android_dlopen_ext)(const char *, int, const android_dlextinfo *) = NULL;

static void initSyms(void) {
    p_ptrace = (long (*)(int, ...)) dsym(S_PT, K_PT, (int) (sizeof(S_PT) - 1));
    p_prctl = (int (*)(int, ...)) dsym(S_PR, K_PR, (int) (sizeof(S_PR) - 1));
    p_syscall = (long (*)(long, ...)) dsym(S_SY, K_SY, (int) (sizeof(S_SY) - 1));
    p_android_dlopen_ext = (void *(*)(const char *, int, const android_dlextinfo *))
        dsym(S_AD, K_AD, (int) (sizeof(S_AD) - 1));
}

__attribute__((noinline))
static void *dsym(const unsigned char *tbl, const unsigned char *key, int n) {
    char name[64];
    volatile char *vn = name;
    int k1 = key[0], k2 = key[1];
    for (int i = 0; i < n; i++) vn[i] = (char) (tbl[n - 1 - i] ^ (unsigned char) ((k1 + i * k2) & 0xFF));
    name[n] = 0;
    void *r = dlsym(RTLD_DEFAULT, name);
    memset(name, 0, sizeof(name));
    return r;
}
static const unsigned char T0[] = {0x0b,0x75,0x62,0x69,0x4d,0x55,0x45,0};
static const unsigned char KT0[] = {0x13,0x05,0};
static const unsigned char T1[] = {0x11,0x14,0x31,0x24,0x1e,0};
static const unsigned char KT1[] = {0x30,0x10,0};
static const unsigned char T2[] = {0xf3,0x05,0x3b,0};
static const unsigned char KT2[] = {0x4d,0x1b,0};
static const unsigned char T3[] = {0xe3,0x4f,0};
static const unsigned char KT3[] = {0x6a,0x26,0};
static const unsigned char T4[] = {0x8d,0};
static const unsigned char KT4[] = {0x87,0x31,0};
static const unsigned char T5[] = {0xd6,0};
static const unsigned char KT5[] = {0xa4,0x3c,0};
static const unsigned char T6[] = {0xb9,0xf0,0x22,0x6d,0xac,0};
static const unsigned char KT6[] = {0xc1,0x47,0};
static const unsigned char T7[] = {0xd7,0x2a,0xdb,0x91,0x34,0x6d,0xda,0x44,0x62,0xe5,0x2e,0x3c,0xbe,0x00,0x43,0xa0,0xa2,0x44,0xac,0};
static const unsigned char KT7[] = {0xde,0x52,0};
static const unsigned char T8[] = {0xee,0x77,0xc6,0xa6,0x51,0xa0,0x4a,0x3f,0xcd,0x34,0xde,0};
static const unsigned char KT8[] = {0xfb,0x5d,0};
static const unsigned char T9[] = {0x37,0x83,0xa6,0x54,0xca,0x31,0x8a,0xe9,0x74,0};
static const unsigned char KT9[] = {0x18,0x68,0};
static const unsigned char T10[] = {0x22,0x90,0x15,0x89,0xec,0x7b,0xc1,0x42,0xe1,0x3b,0xb5,0x13,0xdd,0x0f,0x61,0xed,0x09,0xdf,0x21,0xae,0x35,0x8b,0x5b,0x60,0xfa,0x7a,0xcc,0x1a,0};
static const unsigned char KT10[] = {0x35,0x73,0};
static const unsigned char T11[] = {0x5f,0xc8,0x51,0xa7,0x3b,0xbe,0x68,0xac,0x23,0xa3,0x3c,0xb4,0x3c,0};
static const unsigned char KT11[] = {0x52,0x7e,0};
static const unsigned char T12[] = {0x0c,0x4f,0x93,0x4d,0xfc,0x3d,0xd6,0x53,0xa7,0x20,0x83,0x40,0x91,0x03,0xef,0x08,0x64,0x89,0};
static const unsigned char KT12[] = {0x6f,0x89,0};
static const unsigned char T13[] = {0x4b,0x81,0x30,0x0f,0xda,0x66,0xed,0x09,0xb8,0x60,0x43,0xf1,0x6d,0xdf,0x48,0xef,0};
static const unsigned char KT13[] = {0x8c,0x94,0};
static const unsigned char T14[] = {0xb3,0x01,0xe1,0};
static const unsigned char KT14[] = {0xa9,0x9f,0};
static const unsigned char T15[] = {0xeb,0};
static const unsigned char KT15[] = {0xc6,0xaa,0};
static const unsigned char T16[] = {0x11,0xe7,0xab,0x6b,0x0b,0xc1,0x9d,0x2c,0xb8,0xfb,0x52,0x1f,0xd9,0x74,0x37,0xef,0x98,0x13,0x0d,0xec,0x34,0x65,0xde,0x9a,0x2f,0xf9,0xf6,0x01,0x4c,0x97,0x67,0x39,0xf7,0x8d,0};
static const unsigned char KT16[] = {0xe3,0xb5,0};
static const unsigned char T17[] = {0x9f,0xfb,0x67,0x7b,0xb3,0xa7,0x1e,0x5d,0xe9,0};
static const unsigned char KT17[] = {0x00,0xc0,0};
static const unsigned char T18[] = {0x06,0x9e,0x9a,0x3d,0};
static const unsigned char KT18[] = {0x1d,0xcb,0};
static const unsigned char T19[] = {0xc4,0x91,0x62,0x1a,0};
static const unsigned char KT19[] = {0x3a,0xd6,0};
static const unsigned char T20[] = {0x51,0xf0,0xd9,0xaf,0x89,0x60,0x4b,0x78,0};
static const unsigned char KT20[] = {0x57,0xe1,0};
static const unsigned char T21[] = {0x3f,0x5c,0x5d,0x3c,0x01,0x5b,0};
static const unsigned char KT21[] = {0x74,0xec,0};
static const unsigned char T22[] = {0x7d,0x29,0x0b,0x09,0x18,0x1a,0xfe,0xbe,0};
static const unsigned char KT22[] = {0x91,0xf7,0};
static const unsigned char T23[] = {0x91,0xc8,0xd9,0xcd,0xd2,0xdb,0xc0,0xc0,0x81,0};
static const unsigned char KT23[] = {0xae,0x02,0};
static const unsigned char T24[] = {0xad,0xc6,0x86,0xeb,0xe3,0xf7,0x16,0x0e,0x36,0x62,0x74,0x05,0x4b,0x6b,0x6d,0xd0,0x90,0x8c,0xb4,0xe4,0};
static const unsigned char KT24[] = {0xcb,0x0d,0};
static const unsigned char T25[] = {0xb3,0x8d,0xb0,0x58,0x40,0x68,0x53,0x7d,0x78,0x8d,0};
static const unsigned char KT25[] = {0xe8,0x18,0};
static const unsigned char T26[] = {0x98,0xfc,0x8b,0xea,0x04,0x3f,0x4b,0x77,0x80,0xb3,0xf7,0x13,0x2c,0x15,0x76,0xca,0xf1,0xc5,0xe7,0x17,0x2f,0x69,0xda,0xf7,0x94,0xb1,0x0d,0x2e,0x50,0x60,0};
static const unsigned char KT26[] = {0x05,0x23,0};
static const unsigned char T27[] = {0xad,0xff,0x0b,0x55,0x27,0xa9,0x89,0x51,0x23,0x07,0};
static const unsigned char KT27[] = {0x22,0x2e,0};
static const unsigned char T28[] = {0x36,0xe0,0xa5,0x72,0x13,0xc4,0x86,0x4a,0x0e,0};
static const unsigned char KT28[] = {0x3f,0x39,0};
static const unsigned char T29[] = {0x67,0x70,0xb8,0x19,0x67,0x99,0xd5,0x18,0x5b,0x9d,0xd3,0x73,0};
static const unsigned char KT29[] = {0x5c,0x44,0};
static const unsigned char T30[] = {0x9a,0x0b,0x73,0xa7,0x56,0};
static const unsigned char KT30[] = {0x79,0x4f,0};
static const unsigned char T31[] = {0xef,0x16,0x7c,0xd3,0x77,0x9f,0xd0,0x2b,0x94,0xb9,0};
static const unsigned char KT31[] = {0x96,0x5a,0};
static const unsigned char T32[] = {0xb1,0x49,0xb9,0x1b,0x25,0xc9,0x21,0xb8,0x19,0x7d,0x83,0x26,0x96,0x1c,0x7c,0x9c,0};
static const unsigned char KT32[] = {0xb3,0x65,0};
static const unsigned char T33[] = {0x1f,0xb2,0x35,0x93,0x05,0x2f,0xf1,0x54,0xd1,0x24,0xff,0};
static const unsigned char KT33[] = {0xd0,0x70,0};
static const unsigned char T34[] = {0x95,0x5b,0xc2,0x44,0xd4,0x5a,0x24,0xb3,0x6d,0xf6,0x60,0xf8,0x02,0xc9,0x4b,0xd8,0x53,0xc9,0x2f,0xa3,0x6a,0xef,0x74,0xec,0x6b,0x97,0x01,0x85,0};
static const unsigned char KT34[] = {0xed,0x7b,0};
static const unsigned char T35[] = {0x4f,0x90,0x7f,0xe9,0x3a,0xba,0x62,0xcc,0x13,0x8d,0x47,0xd2,0x3e,0xfc,0x37,0xb1,0x75,0xe5,0x9d,0x1a,0x8f,0x1a,0xca,0x7c,0xb2,0x75,0xea,0x64,0x9e,0x18,0x92,0x0c,0x86,0x00,0xe9,0x66,0xeb,0x6c,0xe3,0x93,0x1a,0xaf,0x19,0x97,0x3f,0xb4,0x31,0xec,0x32,0xb2,0x5b,0x94,0x0e,0x88,0x12,0xa9,0x7d,0xf8,0x69,0};
static const unsigned char KT35[] = {0x0a,0x86,0};
static const unsigned char T36[] = {0x38,0xa9,0xde,0x4f,0xf1,0x25,0xc3,0x7d,0xf4,0x9f,0x4b,0xf7,0x64,0x95,0x0a,0};
static const unsigned char KT36[] = {0x27,0x91,0};
static const unsigned char T37[] = {0x9c,0x79,0xe0,0x1e,0xa1,0x88,0x27,0x9c,0x71,0x08,0x8e,0x25,0};
static const unsigned char KT37[] = {0x44,0x9c,0};
static const unsigned char T38[] = {0x6a,0x13,0};
static const unsigned char KT38[] = {0x61,0xa7,0};
static const unsigned char T39[] = {0x41,0};
static const unsigned char KT39[] = {0x7e,0xb2,0};
static const unsigned char T40[] = {0x6c,0x21,0xfd,0xfa,0x67,0x37,0xeb,0xcf,0x50,0x03,0xc5,0x85,0x49,0x5d,0xc6,0xdd,0x14,0x1f,0xb5,0x65,0x23,0xa5,0xa9,0x79,0x3c,0xe4,0xbd,0x72,0x1e,0x8d,0xd5,0x07,0x0f,0xcb,0x85,0x55,0x1b,0xcf,0x90,0x25,0xac,0xa3,0x6e,0x2d,0xfd,0xbd,0x61,0x2b,0xb4,0};
static const unsigned char KT40[] = {0x9b,0xbd,0};
static const unsigned char T41[] = {0xff,0xbf,0x64,0x6e,0x08,0xdd,0x9e,0x0f,0x2b,0xf5,0xa4,0x69,0x5e,0x5f,0xdb,0xc5,0x37,0x60,0xa7,0xb2,0x9d,0x43,0x1d,0x8f,0xb9,0x64,0x29,0xe4,0x97,0};
static const unsigned char KT41[] = {0xb8,0xc8,0};
static const unsigned char T42[] = {0x24,0x1f,0xf1,0xe4,0x87,0x49,0x27,0x51,0xd8,0xbd,0x69,0x5b,0x39,0xa3,0xca,0xc3,0x3c,0x21,0x19,0xfb,0xa3,0xdb,0x40,0x3a,0x1a,0xcc,0xfa,0};
static const unsigned char KT42[] = {0xd5,0xd3,0};
static const unsigned char T43[] = {0x3b,0x15,0x77,0x51,0xae,0xc4,0xa0,0x95,0x62,0x4b,0x7a,0x1b,0xf1,0xac,0xc2,0x74,0x4b,0x3e,0x4a,0xb1,0x93,0xed,0xcf,0};
static const unsigned char KT43[] = {0xf2,0xde,0};
static const unsigned char T44[] = {0xb5,0xd1,0xdf,0xb6,0x80,0x63,0x57,0x00,0x21,0x33,0x15,0xe7,0x8d,0xd8,0xa6,0x86,0x94,0x59,0x05,0x78,0x2e,0x12,0xed,0xf5,0xd4,0x82,0xcb,0x9c,0x7c,0x48,0x2c,0x78,0x0f,0xf3,0xfd,0xd9,0x86,0xba,0xb1,0x27,0};
static const unsigned char KT44[] = {0x0f,0xe9,0};
static const unsigned char T45[] = {0x0d,0xa1,0xbf,0xf8,0x8d,0x94,0xa4,0xa9,0xaa,0x81,0x84,0x8f,0x61,0x73,0x45,0x5e,0};
static const unsigned char KT45[] = {0x2c,0xf4,0};
static const unsigned char T46[] = {0x31,0};
static const unsigned char KT46[] = {0x49,0xff,0};
static const unsigned char T47[] = {0xf6,0xad,0x06,0x5a,0x45,0x05,0x3e,0x2f,0x23,0x5b,0x71,0x41,0x7e,0x7f,0x65,0xd3,0x81,0xcd,0xf1,0xe4,0xe5,0xb2,0xd3,0xdf,0xd7,0xb7,0xef,0xf0,0x1b,0x14,0x49,0};
static const unsigned char KT47[] = {0x66,0x0a,0};
static const unsigned char T48[] = {0xac,0};
static const unsigned char KT48[] = {0x83,0x15,0};
static const unsigned char T49[] = {0x6b,0x90,0xa1,0x8e,0};
static const unsigned char KT49[] = {0xa0,0x20,0};
static const unsigned char T50[] = {0xa5,0xb3,0x56,0x23,0x67,0xca,0xd0,0xe7,0x44,0x58,0x7f,0x8d,0xce,0};
static const unsigned char KT50[] = {0xbd,0x2b,0};
static const unsigned char T51[] = {0x48,0xd3,0xfd,0xe9,0x26,0x3e,0x9b,0x97,0x46,0x36,0x7d,0xac,0};
static const unsigned char KT51[] = {0xda,0x36,0};
static const unsigned char T52[] = {0xfb,0x3b,0x7a,0xa6,0xe1,0x35,0x6c,0xb6,0xc8,0x29,0x7f,0xab,0xfd,0x1b,0x6b,0xa7,0xe2,0x21,0x6f,0xae,0xc8,0x6f,0x98,0xd0,0x1c,0x50,0xd4,0xdb,0x0f,0x59,0x9d,0};
static const unsigned char KT52[] = {0xf7,0x41,0};
static const unsigned char T53[] = {0xa8,0xfc,0x31,0x99,0xca,0x05,0x70,0};
static const unsigned char KT53[] = {0x14,0x4c,0};
static const unsigned char T54[] = {0xf6,0x1e,0xc4,0xb7,0x5f,0xab,0xe6,0x50,0};
static const unsigned char KT54[] = {0x31,0x57,0};
static const unsigned char T55[] = {0x46,0xe5,0x63,0x9f,0xe8,0x18,0xec,0x16,0x67,0xc4,0x3d,0};
static const unsigned char KT55[] = {0x4e,0x62,0};
static const unsigned char T56[] = {0x05,0x91,0xeb,0x73,0xcc,0x26,0xf3,0x14,0x9c,0xf8,0x6c,0xdb,0x22,0xbd,0x19,0};
static const unsigned char KT56[] = {0x6b,0x6d,0};
static const unsigned char T57[] = {0x41,0xa4,0x29,0xb5,0x2a,0xc0,0x52,0x92,0x0d,0x74,0xfb,0};
static const unsigned char KT57[] = {0x88,0x78,0};

/* 日志功能已移除: 命中检测不再留任何痕迹 */
#define L(...) do { } while (0)
#define E(...) do { } while (0)


static const unsigned char S_MAPS[] = {0xf7,0xf1,0x1f,0x16,0x57,0x13,0x1e,0x0a,0x1f,0x46,0x05,0x0c,0x12,0x2d,0x75,0};
static const unsigned char K_MAPS[] = {0x5a,0x03,0};
static const unsigned char S_STATUS[] = {0x74,0x88,0x87,0x88,0xab,0xa6,0xe4,0xa7,0xdb,0xc8,0xd0,0xb6,0xec,0xea,0x09,0x01,0x48,0};
static const unsigned char K_STATUS[] = {0x67,0x0a,0};
static const unsigned char S_TASK[] = {0x09,0x22,0x21,0x5b,0x31,0x6b,0x90,0x8e,0xa9,0xe6,0xdb,0xc8,0xe4,0xf5,0x5b,0};
static const unsigned char K_TASK[] = {0x74,0x11,0};
static const unsigned char S_CMD[] = {0x7c,0x6f,0x80,0xbd,0xdd,0xcc,0xea,0x5e,0x3f,0x2d,0x4c,0x62,0xd6,0x82,0xa6,0xc3,0xe9,0xae,0};
static const unsigned char K_CMD[] = {0x81,0x18,0};
static const unsigned char S_TRACER[] = {0xe2,0x0e,0x18,0x5b,0x6f,0x88,0xad,0xdf,0xda,0};
static const unsigned char K_TRACER[] = {0x8e,0x1f,0};
static const unsigned char S_MAGIC[] = {0x55,0xb7,0x8c,0xcd,0};
static const unsigned char K_MAGIC[] = {0x9b,0x26,0};
static const unsigned char S_SONAME[] = {0xf8,0x19,0x13,0x64,0x91,0xe9,0xf9,0x31,0x59,0x60,0xbc,0xc4,0};
static const unsigned char K_SONAME[] = {0xa8,0x2d,0};
static const unsigned char S_Z1[] = {0xd8,0xcf,0};
static const unsigned char K_Z1[] = {0xb5,0x34,0};
static const unsigned char S_Z2[] = {0xcf,0xb8,0};
static const unsigned char K_Z2[] = {0xc2,0x3b,0};
static const unsigned char S_Z3[] = {0x22,0xb5,0};
static const unsigned char K_Z3[] = {0xcf,0x42,0};
static const unsigned char S_F1[] = {0x61,0xd3,0x07,0x57,0xba,0};
static const unsigned char K_F1[] = {0xdc,0x49,0};
static const unsigned char S_F2[] = {0x0a,0x43,0xf4,0xe4,0x4c,0x8e,0};
static const unsigned char K_F2[] = {0xe9,0x50,0};
static const unsigned char S_F3[] = {0xca,0x04,0x7c,0xc1,0x39,0x76,0x80,0x36,0x64,0xc0,0x20,0x9d,0x8a,0x28,0x84,0};
static const unsigned char K_F3[] = {0xf6,0x57,0};
static const unsigned char S_F4[] = {0x75,0xcc,0x3d,0x9f,0xea,0x42,0xfd,0x14,0x73,0xd0,0x29,0x9b,0xb1,0x24,0x91,0xaa,0x57,0xa4,0x1f,0x22,0xc3,0x30,0x90,0xfa,0x5b,0xf6,0x1a,0x69,0xde,0x05,0x2c,0};
static const unsigned char K_F4[] = {0x03,0x5e,0};
static const unsigned char S_X1[] = {0x6d,0xc1,0x4c,0xb5,0x05,0x68,0};
static const unsigned char K_X1[] = {0x10,0x65,0};
static const unsigned char S_X2[] = {0xd5,0x41,0xa9,0x04,0x97,0xe0,0x71,0};
static const unsigned char K_X2[] = {0x1d,0x6c,0};
static const unsigned char S_X3[] = {0xa7,0x3b,0xbd,0x1b,0x82,0xf0,0x72,0xe8,0x59,0};
static const unsigned char K_X3[] = {0x2a,0x73,0};
static const unsigned char S_X4[] = {0x66,0xeb,0x76,0xd7,0x49,0xd8,0x5b,0};
static const unsigned char K_X4[] = {0x37,0x7a,0};
static const unsigned char S_X5[] = {0xa2,0x3b,0xae,0x21,0xbc,0x3e,0};
static const unsigned char K_X5[] = {0x44,0x81,0};
static const unsigned char S_X6[] = {0x92,0x02,0x80,0x06,0xb8,0x3c,0};
static const unsigned char K_X6[] = {0x51,0x88,0};
static const unsigned char S_D1[] = {0x7b,0x11,0x98,0x3a,0};
static const unsigned char K_D1[] = {0x5e,0x8f,0};
static const unsigned char S_D2[] = {0x5d,0xfa,0x74,0x2f,0};
static const unsigned char K_D2[] = {0x6b,0x96,0};
static const unsigned char S_D3[] = {0x9c,0x22,0xc7,0x71,0x1e,0};
static const unsigned char K_D3[] = {0x78,0x9d,0};
static const unsigned char S_D4[] = {0xaf,0x4d,0xe2,0};
static const unsigned char K_D4[] = {0x85,0xa4,0};
static const unsigned char S_D5[] = {0x86,0x4c,0xe3,0x89,0x59,0xfb,0};
static const unsigned char K_D5[] = {0x92,0xab,0};
static const unsigned char S_D6[] = {0x78,0x15,0xd1,0x6a,0x39,0xf8,0};
static const unsigned char K_D6[] = {0x9f,0xb2,0};

static const unsigned char S_L1[] = {0xba,0x6c,0x47,0x30,0xfa,0xc6,0x8c,0};
static const unsigned char K_L1[] = {0xe0,0xd5,0};
static const unsigned char S_L2[] = {0x84,0x66,0x55,0x38,0xef,0xd7,0xac,0x86,0};
static const unsigned char K_L2[] = {0xed,0xdc,0};
static const unsigned char S_L3[] = {0x01,0xe5,0xd7,0xa1,0xad,0x9b,0};
static const unsigned char K_L3[] = {0xfa,0xe3,0};
static const unsigned char S_L4[] = {0x06,0xec,0xf6,0xc7,0xa1,0xb5,0x90,0x74,0};
static const unsigned char K_L4[] = {0x07,0xea,0};
static const unsigned char S_L5[] = {0xdf,0xa7,0xb1,0x97,0x94,0x6c,0x78,0};
static const unsigned char K_L5[] = {0x14,0xf1,0};
static const unsigned char S_L6[] = {0x64,0x65,0x70,0x71,0x56,0};
static const unsigned char K_L6[] = {0x21,0xf8,0};
static const unsigned char S_L7[] = {0x48,0x45,0x5d,0x4b,0};
static const unsigned char K_L7[] = {0x2e,0xff,0};
static const unsigned char S_FA[] = {0x04,0x3b,0x5f,0x78,0x65,0xc4,0xaf,0xd7,0xf1,0x0f,0x04,0};
static const unsigned char K_FA[] = {0x62,0x1b,0};
static const unsigned char S_FG[] = {0x91,0xa6,0xc6,0x1b,0x3c,0x5c,0x34,0x96,0xb1,0xda,0xe3,0x09,0};
static const unsigned char K_FG[] = {0x6f,0x22,0};
static const unsigned char S_GJ[] = {0x66,0x82,0xab,0xf7,0x5f,0x3a,0x4a,0xda,0xa3,0xd0,0x1b,0};
static const unsigned char K_GJ[] = {0x7c,0x29,0};
static const unsigned char S_XA[] = {0xbd,0xeb,0x08,0x66,0x6d,0xbc,0xda,0x16,0x39,0x61,0x8b,0xd0,0xe5,0};
static const unsigned char K_XA[] = {0x89,0x30,0};
static const unsigned char S_XC[] = {0xa1,0xf7,0x0c,0x47,0x9c,0xdf,0xda,0x2a,0x72,0x93,0xc6,0x02,0x43,0x66,0xa4,0xfa,0};
static const unsigned char K_XC[] = {0x96,0x37,0};
static const unsigned char S_SD[] = {0x28,0x71,0xad,0xa6,0x28,0x7b,0xb0,0xe1,0x21,0x64,0xbb,0xee,0x2e,0x7d,0x88,0xcf,0};
static const unsigned char K_SD[] = {0xa3,0x3e,0};
/* ---------- 字符串解码 (倒序 + 位置混合 XOR) ---------- */
__attribute__((noinline))
static void sx(char *out, const unsigned char *tbl, const unsigned char *key, int n) {
    unsigned int k1 = key[0], k2 = key[1];
    volatile char *vo = (volatile char *) out;
    for (int i = 0; i < n; i++) vo[i] = (char) (tbl[n - 1 - i] ^ (unsigned char) ((k1 + i * k2) & 0xFF));
    out[n] = 0;
}
#define SX(dst, NAME) sx(dst, S_##NAME, K_##NAME, (int) (sizeof(S_##NAME) - 1))

/* 运行期解码: DS(id) 返回栈上的明文 (解码后立刻可用, 用完不保留) */
#define DS(id) ({ static char _b_##id[67]; sx(_b_##id, T##id, KT##id, (int)(sizeof(T##id) - 1)); _b_##id; })


/* 加壳时会用随机 32 字节覆盖 DS(0) 之后的内容 */
__attribute__((used, section(".data")))
volatile unsigned char g_keySeed[40] = "VMPKEY:0123456789abcdefghijklmnopqrstu";
/* ================= 签名 / 二次打包 / Hook 检测 (Java 版逻辑转 C) ================= */

/* 期望签名证书 DER 的 MD5 (打包器会覆盖; 默认 = 当前签名证书) */
__attribute__((used, section(".data")))
volatile char g_sigMd5[48] = "SIGMD5:89985ba484692c71b76fbe3d3bc0e1d5";

static void pkgName(char *out, size_t n);

/* 签名校验调试日志: 私有目录 + Android/data 都写一份 */
static void sigLog(const char *fmt, ...) {
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    char pkg[128];
    pkgName(pkg, sizeof(pkg));
    char d1[192], d2[224];
    snprintf(d1, sizeof(d1), "/data/data/%s", pkg);
    snprintf(d2, sizeof(d2), "/storage/emulated/0/Android/data/%s/files", pkg);
    const char *dirs[2] = { d1, d2 };
    for (int i = 0; i < 2; i++) {
        char path[320];
        snprintf(path, sizeof(path), "%s/sig.log", dirs[i]);
        FILE *f = fopen(path, "a");
        if (!f) continue;
        fprintf(f, "%s\n", line);
        fclose(f);
    }
}


/* 签名校验开关: 打包器写入 0=关 1=开 */
__attribute__((used, section(".data")))
volatile unsigned char g_elfCrc[16] = "ELFCRC:00000000";    /* ELF 头+程序头 CRC32 */

__attribute__((used, section(".data")))
volatile unsigned char g_guardFlag[16] = "GUARD:0000000000";   /* 打包后前 8 字节变随机 */
#define GUARD_ON() (g_guardFlag[8] == '1')

/* 调试日志已移除 */
static void pkgName(char *out, size_t n);
static void vmpLogWrite(const char *fmt, ...) { (void) fmt; }   /* 日志已移除 */
#define LOGX(...) do { } while (0)

extern int __android_log_print(int prio, const char *tag, const char *fmt, ...);
#define SLOG(...) do { } while (0)   /* logcat 也关掉 */

static const unsigned int md5K[64] = {
    0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
    0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
    0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
    0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
    0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
    0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
    0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
    0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
};
static const unsigned char md5S[64] = {
    7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
    5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
    4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
    6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
};
#define MD5_ROTL(x, c) (((x) << (c)) | ((x) >> (32 - (c))))

static void md5Of(const unsigned char *msg, size_t len, unsigned char out[16]) {
    unsigned int h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476;
    unsigned char blk[64];
    size_t total = ((len + 8) / 64 + 1) * 64;
    for (size_t off = 0; off < total; off += 64) {
        for (int i = 0; i < 64; i++) blk[i] = 0;
        for (int i = 0; i < 64; i++) {
            size_t idx = off + (size_t) i;
            if (idx < len) blk[i] = msg[idx];
            else if (idx == len) blk[i] = 0x80;
            else if (idx >= total - 8) {
                unsigned long long bits = (unsigned long long) len * 8ULL;
                int shift = (int) ((idx - (total - 8)) * 8);
                blk[i] = (unsigned char) ((bits >> shift) & 0xFF);
            }
        }
        unsigned int w[16];
        for (int i = 0; i < 16; i++)
            w[i] = (unsigned int) blk[i*4] | ((unsigned int) blk[i*4+1] << 8) |
                   ((unsigned int) blk[i*4+2] << 16) | ((unsigned int) blk[i*4+3] << 24);
        unsigned int a = h0, b = h1, c = h2, d = h3;
        for (int i = 0; i < 64; i++) {
            unsigned int f; int g;
            if (i < 16)      { f = (b & c) | (~b & d); g = i; }
            else if (i < 32) { f = (d & b) | (~d & c); g = (5*i + 1) & 15; }
            else if (i < 48) { f = b ^ c ^ d;          g = (3*i + 5) & 15; }
            else             { f = c ^ (b | ~d);       g = (7*i) & 15; }
            unsigned int tmp = d;
            d = c; c = b;
            b = b + MD5_ROTL(a + f + md5K[i] + w[g], md5S[i]);
            a = tmp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d;
    }
    unsigned int hs[4] = { h0, h1, h2, h3 };
    for (int i = 0; i < 4; i++) {
        out[i*4]   = (unsigned char) (hs[i] & 0xFF);
        out[i*4+1] = (unsigned char) ((hs[i] >> 8) & 0xFF);
        out[i*4+2] = (unsigned char) ((hs[i] >> 16) & 0xFF);
        out[i*4+3] = (unsigned char) ((hs[i] >> 24) & 0xFF);
    }
}

static void hexOf(const unsigned char *b, int n, char *out) {
    static const char *H = "0123456789abcdef";
    for (int i = 0; i < n; i++) { out[i*2] = H[(b[i] >> 4) & 0xF]; out[i*2+1] = H[b[i] & 0xF]; }
    out[n*2] = 0;
}

static jobject appOf(JNIEnv *env) {
    jclass at = (*env)->FindClass(env, "android/app/ActivityThread");
    if (!at) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); return NULL; }
    jmethodID cm = (*env)->GetStaticMethodID(env, at, "currentApplication", "()Landroid/app/Application;");
    if (!cm) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); return NULL; }
    jobject app = (*env)->CallStaticObjectMethod(env, at, cm);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return NULL; }
    return app;
}

/* apk 路径 + 包名 */
static int appApkPath(JNIEnv *env, char *outPath, size_t pn, char *outPkg, size_t kn) {
    jobject app = appOf(env);
    if (!app) return -1;
    jclass cls = (*env)->GetObjectClass(env, app);

    jmethodID gai = (*env)->GetMethodID(env, cls, "getApplicationInfo", "()Landroid/content/pm/ApplicationInfo;");
    if (!gai) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); return -1; }
    jobject ai = (*env)->CallObjectMethod(env, app, gai);
    if (!ai) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); return -1; }
    jclass aic = (*env)->GetObjectClass(env, ai);
    jfieldID f = (*env)->GetFieldID(env, aic, "sourceDir", "Ljava/lang/String;");
    if (!f) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); return -1; }
    jstring js = (jstring) (*env)->GetObjectField(env, ai, f);
    if (!js) return -1;
    const char *cs = (*env)->GetStringUTFChars(env, js, NULL);
    if (!cs) return -1;
    snprintf(outPath, pn, "%s", cs);
    (*env)->ReleaseStringUTFChars(env, js, cs);
    (*env)->DeleteLocalRef(env, js);
    (*env)->DeleteLocalRef(env, ai);

    if (kn) {
        jmethodID gpn = (*env)->GetMethodID(env, cls, "getPackageName", "()Ljava/lang/String;");
        if (gpn) {
            jstring pj = (jstring) (*env)->CallObjectMethod(env, app, gpn);
            if (pj) {
                const char *pc = (*env)->GetStringUTFChars(env, pj, NULL);
                if (pc) { snprintf(outPkg, kn, "%s", pc); (*env)->ReleaseStringUTFChars(env, pj, pc); }
                (*env)->DeleteLocalRef(env, pj);
            }
            if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        }
    }
    (*env)->DeleteLocalRef(env, app);
    return 0;
}

/* 系统 date -r <apk> +%s 与 stat 秒数必须一致 (防 hook Java 层时间) */
static int dateMatches(const char *apkPath) {
    char cmd[600];
    snprintf(cmd, sizeof(cmd), "/system/bin/date -r '%s' +%%s 2>/dev/null", apkPath);
    FILE *p = popen(cmd, "r");
    if (!p) return 0;
    char buf[64];
    if (fgets(buf, sizeof(buf) - 1, p) == NULL) { pclose(p); return 0; }
    pclose(p);
    long sysSec = atol(buf);
    struct stat st;
    if (stat(apkPath, &st) != 0) return 0;
    return sysSec == (long) st.st_mtime;
}

static int uidGidOf(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return (int) (st.st_uid + st.st_gid);
}

static int copyWhole(const char *src, const char *dst) {
    int in = open(src, O_RDONLY);
    if (in < 0) return -1;
    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (out < 0) { close(in); return -1; }
    char buf[8192];
    ssize_t n;
    while ((n = read(in, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(out, buf + off, (size_t) (n - off));
            if (w <= 0) { close(in); close(out); return -1; }
            off += w;
        }
    }
    close(in); close(out);
    return 0;
}

static void readWholeFile(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return;
    static unsigned char buf[4096];
    while (read(fd, buf, sizeof(buf)) > 0) { }
    close(fd);
    for (unsigned int i = 0; i < sizeof(buf); i++) buf[i] = 0;
}

/* 证书 DER 的 MD5 (PackageManager.getPackageArchiveInfo + Signature.toByteArray) */
static int certMd5Hex(JNIEnv *env, const char *apkPath, char *outHex) {
    jobject app = appOf(env);
    if (!app) return -1;
    jclass cls = (*env)->GetObjectClass(env, app);
    jmethodID gpm = (*env)->GetMethodID(env, cls, "getPackageManager", "()Landroid/content/pm/PackageManager;");
    if (!gpm) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); return -1; }
    jobject pm = (*env)->CallObjectMethod(env, app, gpm);
    if (!pm) return -1;
    jclass pmc = (*env)->GetObjectClass(env, pm);
    jmethodID gpai = (*env)->GetMethodID(env, pmc, "getPackageArchiveInfo",
            "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;");
    if (!gpai) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); return -1; }
    jstring js = (*env)->NewStringUTF(env, apkPath);
    jobject pi = (*env)->CallObjectMethod(env, pm, gpai, js, (jint) 0x40 /* GET_SIGNATURES */);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return -1; }
    if (!pi) return -1;
    jclass pic = (*env)->GetObjectClass(env, pi);
    jfieldID fs = (*env)->GetFieldID(env, pic, "signatures", "[Landroid/content/pm/Signature;");
    if (!fs) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); return -1; }
    jobjectArray arr = (jobjectArray) (*env)->GetObjectField(env, pi, fs);
    if (!arr) return -1;
    jobject sig = (*env)->GetObjectArrayElement(env, arr, 0);
    if (!sig) return -1;
    jclass sigc = (*env)->GetObjectClass(env, sig);
    jmethodID tba = (*env)->GetMethodID(env, sigc, "toByteArray", "()[B");
    if (!tba) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); return -1; }
    jbyteArray der = (jbyteArray) (*env)->CallObjectMethod(env, sig, tba);
    if (!der) return -1;
    jsize n = (*env)->GetArrayLength(env, der);
    if (n <= 0 || n > 65536) return -1;
    unsigned char *buf = (unsigned char *) malloc((size_t) n);
    if (!buf) return -1;
    (*env)->GetByteArrayRegion(env, der, 0, n, (jbyte *) buf);
    unsigned char dig[16];
    md5Of(buf, (size_t) n, dig);
    for (jsize i = 0; i < n; i++) buf[i] = 0;
    free(buf);
    hexOf(dig, 16, outHex);
    return 0;
}


/* ---------- 直接在 C 里从 APK Signing Block 取证书 DER 算 MD5 ----------
 * 不走 PackageManager (Android 14+ 上 getPackageArchiveInfo+GET_SIGNATURES 常常拿不到,
 * 而且读私有目录副本会被 SELinux 拦), 这里直接解析 v2/v3 签名块。
 */
static unsigned int bl_u32(const unsigned char *p) {
    return (unsigned int) p[0] | ((unsigned int) p[1] << 8) | ((unsigned int) p[2] << 16) | ((unsigned int) p[3] << 24);
}
static unsigned long long bl_u64(const unsigned char *p) {
    return (unsigned long long) bl_u32(p) | ((unsigned long long) bl_u32(p + 4) << 32);
}

/* 返回 0 成功, 并把 32 位十六进制 MD5 写进 out */
static int certMd5FromApk(const char *apkPath, char *out) {
    int fd = open(apkPath, O_RDONLY);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 1024) { close(fd); return -1; }
    size_t size = (size_t) st.st_size;
    unsigned char *map = (unsigned char *) mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) return -1;

    int rc = -2;
    /* 1. 找 EOCD */
    size_t lim = size > 70 * 1024 ? size - 70 * 1024 : 0;
    long long eocd = -1;
    for (long long i = (long long) size - 22; i >= (long long) lim; i--) {
        if (bl_u32(map + i) == 0x06054b50u) { eocd = i; break; }
    }
    if (eocd < 0) goto done;
    unsigned long long cdOff = bl_u32(map + eocd + 16);
    if (cdOff < 32 || cdOff > size) goto done;

    /* 2. 签名块 magic 在 CD 前 16 字节 */
    static const char *MAGIC = "APK Sig Block 42";
    size_t magicPos = (size_t) cdOff - 16;
    for (int i = 0; i < 16; i++) if (map[magicPos + i] != (unsigned char) MAGIC[i]) goto done;
    unsigned long long blkSize = bl_u64(map + magicPos - 8);
    size_t blkStart = magicPos + 16 - 8 - (size_t) blkSize;
    if (blkSize < 32 || blkStart >= magicPos) goto done;

    /* 3. 遍历 ID-value, 找 v2(0x7109871a) / v3(0xf05368c0) */
    size_t p = blkStart + 8;
    size_t end = magicPos - 8;
    const unsigned char *certDer = NULL;
    unsigned int certLen = 0;
    while (p + 12 <= end) {
        unsigned long long pairLen = bl_u64(map + p);
        if (pairLen < 4 || p + 8 + pairLen > end) break;
        unsigned int id = bl_u32(map + p + 8);
        const unsigned char *val = map + p + 12;
        size_t vLen = (size_t) (pairLen - 4);
        if (id == 0x7109871a || id == 0xf05368c0) {
            /* value = lp(signers) ; signer = lp(signedData) lp(sigs) lp(pubkey) ;
               signedData = lp(digests) lp(certs) lp(attrs) ; certs[0] = lp(der) */
            size_t q = 0;
            if (vLen < 4) break;
            unsigned int signersLen = bl_u32(val + q); q += 4;
            if (signersLen == 0 || q + signersLen > vLen) break;
            unsigned int signerLen = bl_u32(val + q); q += 4;
            if (signerLen == 0 || q + signerLen > vLen) break;
            unsigned int sdLen = bl_u32(val + q); q += 4;
            if (sdLen == 0 || q + sdLen > vLen) break;
            unsigned int digestsLen = bl_u32(val + q); q += 4 + digestsLen;
            if (q + 4 > vLen) break;
            unsigned int certsLen = bl_u32(val + q); q += 4;
            if (certsLen < 4 || q + certsLen > vLen) break;
            unsigned int c0 = bl_u32(val + q); q += 4;
            if (c0 == 0 || c0 > certsLen - 4 || q + c0 > vLen) break;
            certDer = val + q;
            certLen = c0;
            break;
        }
        p += 8 + (size_t) pairLen;
    }
    if (certDer && certLen > 0) {
        unsigned char dig[16];
        md5Of(certDer, (size_t) certLen, dig);
        hexOf(dig, 16, out);
        rc = 0;
    }
done:
    munmap(map, size);
    return rc;
}

/* /proc/self/maps: LSPosed / libart 数量 / 可疑匿名可执行页 */
static int hookScanMaps(void) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    char line[512];
    int artCount = 0, bad = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "/dev/zero (deleted)")) bad = 1;
        if (strstr(line, "libart.so")) artCount++;
        if (strstr(line, "r-xp") && strstr(line, "anon") && !strstr(line, "[vdso]")) {
            if (!strstr(line, "jit-cache") && !strstr(line, "jit-zygote-cache") &&
                !strstr(line, "memfd:")) bad = 1;
        }
    }
    fclose(f);
    LOGX("[vmp] maps art=%d bad=%d", artCount, bad);
    if (artCount < 2 || artCount > 12) bad = 1;
    return bad;
}



/* ---------- 日志: logcat + 应用自己的数据目录 (不用 adb 也能看) ---------- */

/* OLLVM 风格的不透明谓词: 结果恒真/恒假, 但反编译器看不出来 */
static inline int opqz(unsigned int x) { return ((x * (x + 1u)) & 1u) == 0; }
static inline int opqo(unsigned int x) { return ((x | (x + 1u)) & 1u) != 0; }

/* ---------- 命中即崩 ---------- */
static JNIEnv *g_env;
static int g_pendingFake = 0;

/* 命中检测: 不留任何"壳"痕迹
 *  - 有 JNIEnv (加载阶段): 抛一个 UnsatisfiedLinkError, 栈里只有 <clinit> 和 app 自己的代码,
 *    看起来就是"app 的某个 native 库没找到", 谁也不会觉得是壳干的
 *  - 没有 env (看门狗线程): 直接 _exit(0), 连 tombstone 都没有, 就是"闪一下就没了"
 */
OBF_FLA OBF_BCF OBF_SPLIT
static JavaVM *g_vm = NULL;

/* 当前线程的 JNIEnv: 没 attach 就先 attach (watchdog 线程必须) */
static JNIEnv *curEnv(void) {
    if (!g_vm) return NULL;
    JNIEnv *env = NULL;
    if ((*g_vm)->GetEnv(g_vm, (void **) &env, JNI_VERSION_1_6) == JNI_OK && env != NULL) return env;
    if ((*g_vm)->AttachCurrentThread(g_vm, &env, NULL) == JNI_OK && env != NULL) return env;
    return NULL;
}

/* 所有检测命中后统一走这里: Process.killProcess(myPid()) + System.exit(0)
   比 _exit(0) 更像"应用自己挂了"(会走 Java 层, 界面直接白掉), 且不留 tombstone */
static void vmpDie(void) {
    JNIEnv *env = curEnv();
    if (env) {
        jclass pc = (*env)->FindClass(env, "android/os/Process");
        if (pc) {
            jmethodID myPid = (*env)->GetStaticMethodID(env, pc, "myPid", "()I");
            jmethodID kill = (*env)->GetStaticMethodID(env, pc, "killProcess", "(I)V");
            if (myPid && kill) {
                jint pid = (*env)->CallStaticIntMethod(env, pc, myPid);
                (*env)->CallStaticVoidMethod(env, pc, kill, pid);
            }
            if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
            (*env)->DeleteLocalRef(env, pc);
        }
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        jclass sys = (*env)->FindClass(env, "java/lang/System");
        if (sys) {
            jmethodID ex = (*env)->GetStaticMethodID(env, sys, "exit", "(I)V");
            if (ex) (*env)->CallStaticVoidMethod(env, sys, ex, (jint) 0);
            if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        }
        return;
    }
    _exit(0);
}
static void vmpDieCode(int code) {
    char p1[64];
    char pkg[128];
    pkgName(pkg, sizeof(pkg));
    snprintf(p1, sizeof(p1), "/data/data/%s/dn", pkg);
    int fd = open(p1, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
        unsigned char b = (unsigned char) (code & 0xFF);
        write(fd, &b, 1);
        close(fd);
    }
    vmpDie();
}


static volatile int g_inOnLoad = 0;
static volatile int g_inNative = 0;   /* 1 = 正在 fwd() 里(有 Java 调用栈), 抛异常才安全 */
   /* 1 = 还在 JNI_OnLoad 里, 不能留 pending 异常 */

static void fire(int id) {
    L("DETECT id=%d (silent)", id);
    if (g_inOnLoad || !g_inNative) vmpDieCode(id);   /* 没 Java 栈(看门狗) 直接杀, 不留 pending 异常 */
    {
      JNIEnv *e = curEnv();
      if (e != NULL) {
        const char *msg = "dlopen failed: library \"libcore-utils.so\" not found";
        jclass ex = (*e)->FindClass(e, "java/lang/UnsatisfiedLinkError");
        if (ex != NULL) {
            (*e)->ThrowNew(e, ex, msg);
            (*e)->DeleteLocalRef(e, ex);
            g_pendingFake = 1;
            return;
        }
      }
    }
    vmpDie();
}

/* ---------- 通用扫描 ---------- */
static int fileHas(const char *path, const char *needle) {
    FILE *f = fopen(path, DS(5));
    if (!f) return 0;
    char buf[4096];
    int hit = 0;
    while (fgets(buf, sizeof(buf), f)) {
        if (strstr(buf, needle)) { hit = 1; break; }
    }
    fclose(f);
    return hit;
}

static int portOpen(const char *ip, int port, int ms) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return 0;
    int flags = fcntl(s, F_GETFL, 0);
    fcntl(s, F_SETFL, flags | O_NONBLOCK);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short) port);
    a.sin_addr.s_addr = inet_addr(ip);
    int r = connect(s, (struct sockaddr *) &a, sizeof(a));
    int hit = 0;
    if (r == 0) hit = 1;
    else if (errno == EINPROGRESS) {
        struct pollfd pfd = {s, POLLOUT, 0};
        if (poll(&pfd, 1, ms) > 0) {
            int err = 0; socklen_t len = sizeof(err);
            getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &len);
            if (err == 0) hit = 1;
        }
    }
    close(s);
    return hit;
}

/* ---------- 自校验: 自身代码段 CRC ---------- */
static uintptr_t g_textAddr = 0;
static size_t g_textLen = 0;
static unsigned int g_textCrc = 0;
#define VMP_CHUNK 4096
static unsigned int g_chunkCrc[512];
static int g_chunkCount = 0;

static int (*g_z1)(JavaVM *, void *);   /* 前向声明: initRtCheck 要用 */
static JNIEnv *g_env = NULL;

static unsigned int crc32Of(const unsigned char *p, size_t n) {
    unsigned int c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (unsigned int) (-(int) (c & 1)));
    }
    return ~c;
}

static void initSelfCheck(void) {
    Dl_info info;
    if (!dladdr((void *) (void (*)(void)) initSelfCheck, &info) || !info.dli_fbase) return;
    const ElfW(Ehdr) *eh = (const ElfW(Ehdr) *) info.dli_fbase;
    const ElfW(Phdr) *ph = (const ElfW(Phdr) *) ((const char *) eh + eh->e_phoff);
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_LOAD && (ph[i].p_flags & PF_X)) {
            g_textAddr = (uintptr_t) eh + ph[i].p_vaddr;
            g_textLen = (size_t) ph[i].p_filesz;
            g_textCrc = crc32Of((const unsigned char *) g_textAddr, g_textLen);
            g_chunkCount = (int) ((g_textLen + VMP_CHUNK - 1) / VMP_CHUNK);
            if (g_chunkCount > 512) g_chunkCount = 512;
            for (int c = 0; c < g_chunkCount; c++) {
                size_t off = (size_t) c * VMP_CHUNK;
                size_t n = g_textLen - off;
                if (n > VMP_CHUNK) n = VMP_CHUNK;
                g_chunkCrc[c] = crc32Of((const unsigned char *) (g_textAddr + off), n);
            }
            return;
        }
    }
}

static uintptr_t g_rtAddr = 0;
static size_t g_rtLen = 0;
static unsigned int g_rtCrc = 0;

static int findRtPhdr(struct dl_phdr_info *info, size_t sz, void *data) {
    (void) sz; (void) data;
    if (!info->dlpi_name || !strstr(info->dlpi_name, DS(6))) return 0;
    const ElfW(Ehdr) *eh = (const ElfW(Ehdr) *) info->dlpi_addr;
    (void) eh;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type == PT_LOAD && (info->dlpi_phdr[i].p_flags & PF_X)) {
            g_rtAddr = info->dlpi_addr + info->dlpi_phdr[i].p_vaddr;
            g_rtLen = (size_t) info->dlpi_phdr[i].p_filesz;
            g_rtCrc = crc32Of((const unsigned char *) g_rtAddr, g_rtLen);
            return 1;
        }
    }
    return 0;
}

static void initRtCheck(void) {
    Dl_info di;
    if (!g_z1 || !dladdr((void *) g_z1, &di) || !di.dli_fbase) return;
    const ElfW(Ehdr) *eh = (const ElfW(Ehdr) *) di.dli_fbase;
    const ElfW(Phdr) *ph = (const ElfW(Phdr) *) ((const char *) eh + eh->e_phoff);
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_LOAD && (ph[i].p_flags & PF_X)) {
            g_rtAddr = (uintptr_t) eh + ph[i].p_vaddr;
            g_rtLen = (size_t) ph[i].p_filesz;
            g_rtCrc = crc32Of((const unsigned char *) g_rtAddr, g_rtLen);
            L(DS(7), (void *) g_rtAddr, g_rtLen);
            return;
        }
    }
}

OBF_FLA OBF_BCF OBF_SPLIT
/* ELF 头 + 程序头 是否被改过 */
static int elfHeaderOk(void) {
    Dl_info info;
    if (!dladdr((void *) (void (*)(void)) elfHeaderOk, &info) || !info.dli_fbase) return 0;
    const unsigned char *eh = (const unsigned char *) info.dli_fbase;
    int is64 = (eh[4] == 2);
    unsigned int phnum = (unsigned int) (is64 ? (eh[0x38] | (eh[0x39] << 8)) : (eh[0x2C] | (eh[0x2D] << 8)));
    unsigned int phentsize = (unsigned int) (is64 ? (eh[0x36] | (eh[0x37] << 8)) : (eh[0x2A] | (eh[0x2B] << 8)));
    size_t len = (size_t) (is64 ? 64 : 52) + (size_t) phnum * phentsize;
    unsigned int crc = crc32Of(eh, len);
    char want[9];
    for (int i = 0; i < 8; i++) want[i] = (char) g_elfCrc[7 + i];
    want[8] = 0;
    char got[9];
    static const char *H = "0123456789abcdef";
    for (int i = 0; i < 4; i++) {
        got[i * 2]     = H[(crc >> (28 - 8 * i)) & 0xF];
        got[i * 2 + 1] = H[(crc >> (24 - 8 * i)) & 0xF];
    }
    got[8] = 0;
    return strcmp(got, want) == 0;
}

static int rtCheckOk(void) {
    if (g_rtAddr == 0) return 1;
    return crc32Of((const unsigned char *) g_rtAddr, g_rtLen) == g_rtCrc;
}

static int selfCheckOk(void) {
    if (g_textAddr == 0) return 1;
    return crc32Of((const unsigned char *) g_textAddr, g_textLen) == g_textCrc;
}


/* ================= ART 内部检测 (class_loaders_ 链表) =================
 * 思路参考 Ark: 通过 JavaVM -> Runtime -> ClassLinker -> class_loaders_ 双向链表
 * 数注入的 ClassLoader 个数; 正常 app 一般 < 8, 注入框架/双开/多开往往 > 16
 */
typedef struct { uintptr_t start, end; int r, w, x, art, named; char name[96]; } VRange;
static VRange g_rg[4096];
static int g_rgN = 0;

static void loadMapsRanges(void) {
    g_rgN = 0;
    char mp[64]; SX(mp, MAPS);
    FILE *f = fopen(mp, DS(5));
    if (!f) return;
    char line[1024];
    while (fgets(line, sizeof(line), f) && g_rgN < 4096) {
        unsigned long a = 0, b = 0;
        char perms[8] = {0};
        if (sscanf(line, DS(8), &a, &b, perms) != 3) continue;
        VRange *r = &g_rg[g_rgN++];
        memset(r, 0, sizeof(*r));
        r->start = (uintptr_t) a; r->end = (uintptr_t) b;
        r->r = perms[0] == 'r'; r->w = perms[1] == 'w'; r->x = perms[2] == 'x';
        char *nm = strchr(line, '/');
        char *br = strchr(line, '[');
        char *use = (br && (!nm || br < nm)) ? br : nm;
        if (use) {
            size_t l = strlen(use);
            while (l && (use[l - 1] == '\n' || use[l - 1] == '\r')) use[--l] = 0;
            r->named = 1;
            if (l > sizeof(r->name) - 1) l = sizeof(r->name) - 1;
            memcpy(r->name, use, l); r->name[l] = 0;
            if (strstr(r->name, DS(9))) r->art = 1;
        }
    }
    fclose(f);
}

static inline uintptr_t untag(uintptr_t a) { return a & 0x00FFFFFFFFFFFFFFull; }

static int rangeIdx(uintptr_t a) {
    a = untag(a);
    int lo = 0, hi = g_rgN - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (a < g_rg[mid].start) hi = mid - 1;
        else if (a >= g_rg[mid].end) lo = mid + 1;
        else return mid;
    }
    return -1;
}

static int vReadable(uintptr_t a, size_t len) {
    a = untag(a);
    int i = rangeIdx(a);
    if (i < 0 || !g_rg[i].r) return 0;
    return a + len <= g_rg[i].end;
}

static int vInArt(uintptr_t a) {
    a = untag(a);
    int i = rangeIdx(a);
    return i >= 0 && g_rg[i].art;
}

static int vReadPtr(uintptr_t a, uintptr_t *out) {
    a = untag(a);
    if (a == 0 || (a & (sizeof(void *) - 1)) != 0 || !vReadable(a, sizeof(void *))) return 0;
    *out = *(const volatile uintptr_t *) a;
    return 1;
}

static int vCheckList(uintptr_t addr, size_t *outCount) {
    uintptr_t prev = 0, next = 0, count = 0;
    if (!vReadPtr(addr, &prev) || !vReadPtr(addr + 8, &next) || !vReadPtr(addr + 16, &count)) return 0;
    if (!prev || !next || prev == addr || next == addr) return 0;
    if (!vReadable(prev, 24) || !vReadable(next, 24)) return 0;
    if (vInArt(prev) || vInArt(next)) return 0;
    uintptr_t chk = 0;
    if (!vReadPtr(prev + 8, &chk) || chk != addr) return 0;
    if (!vReadPtr(next, &chk) || chk != addr) return 0;
    if (count < 2 || count > 512) return 0;
    size_t walked = 0; uintptr_t cur = next;
    while (walked < 64) {
        if (cur == addr) { *outCount = (size_t) count; return 1; }
        uintptr_t nn = 0;
        if (!vReadPtr(cur + 8, &nn) || !nn) return 0;
        ++walked; cur = nn;
    }
    return 0;
}

/* JavaVM -> Runtime 指针 */
OBF_FLA OBF_BCF OBF_SPLIT
static uintptr_t findRuntime(uintptr_t vm) {
    uintptr_t fallback = 0;
    for (size_t off = 0; off <= 0x200; off += sizeof(void *)) {
        uintptr_t cand = 0;
        if (!vReadPtr(vm + off, &cand)) continue;
        if (!cand || (cand & 7) || cand == vm) continue;
        int ri = rangeIdx(cand);
        if (ri < 0 || !g_rg[ri].r) continue;
        if (off == 8) fallback = cand;
        size_t limit = g_rg[ri].end - untag(cand);
        if (limit > 0x40000) limit = 0x40000;
        for (size_t o2 = 0; o2 + sizeof(void *) <= limit; o2 += sizeof(void *)) {
            uintptr_t back = 0;
            if (!vReadPtr(cand + o2, &back)) continue;
            if (back == vm) return cand;
        }
    }
    return fallback;
}

static uintptr_t g_rtDbg = 0;

OBF_FLA OBF_BCF OBF_SPLIT
static int artLoaderCount(void) {
    loadMapsRanges();
    if (g_rgN == 0) return -1;
    if (g_vm == NULL) return -1;
    uintptr_t rt = findRuntime((uintptr_t) g_vm);
    g_rtDbg = rt;
    if (!rt) return -1;
    for (size_t off = 0; off + sizeof(void *) <= 0x800; off += sizeof(void *)) {
        uintptr_t obj = 0;
        if (!vReadPtr(rt + off, &obj)) continue;
        if (!obj || (obj & 7) || !vReadable(obj, 32) || vInArt(obj)) continue;
        uintptr_t vt = 0;
        if (!vReadPtr(obj, &vt) || !vInArt(vt)) continue;
        for (size_t lo = 0; lo + 24 <= 0x400; lo += sizeof(void *)) {
            size_t cnt = 0;
            if (vCheckList(obj + lo, &cnt)) return (int) cnt;
        }
    }
    return -1;
}

/* ---------- 环境检测 ---------- */
static void pkgName(char *out, size_t n);
static int mapsNamedHit(const char *needle, const char *selfPkg);
static int selfCheckOk(void);
static int rtCheckOk(void);
static void hardenProc(void);
static int ptraceTraced(void);
static int selfTestTriggered(void);


/* 只扫 maps 每行的 pathname 列, 并跳过自己的 apk / 数据目录 (避免包名里的词误判) */
OBF_FLA OBF_BCF OBF_SPLIT
static int mapsNamedHit(const char *needle, const char *selfPkg) {
    char mp[64]; SX(mp, MAPS);
    FILE *f = fopen(mp, DS(5));
    if (!f) return 0;
    char line[1024];
    int hit = 0;
    while (fgets(line, sizeof(line), f)) {
        char *name = NULL;
        for (int i = (int) strlen(line) - 2; i > 0; i--) {
            if (line[i] == ' ' && (line[i + 1] == '/' || line[i + 1] == '[')) { name = line + i + 1; break; }
        }
        if (!name) continue;                                /* 匿名段不看 */
        if (selfPkg && *selfPkg && strstr(name, selfPkg)) continue;   /* 只跳自己 */
        if (strstr(name, needle)) { hit = 1; break; }
    }
    fclose(f);
    return hit;
}

/* 关键函数头部快照: 被 inline hook(打跳转) 就会变 */
#define PROBE_N 6
static void *g_probeFn[PROBE_N];
static unsigned char g_probeBytes[PROBE_N][16];

static void initProbes(void) {
    g_probeFn[0] = (void *) open;
    g_probeFn[1] = (void *) read;
    g_probeFn[2] = (void *) write;
    g_probeFn[3] = (void *) connect;
    g_probeFn[4] = (void *) p_ptrace;
    g_probeFn[5] = (void *) fopen;
    for (int i = 0; i < PROBE_N; i++) {
        if (g_probeFn[i]) memcpy(g_probeBytes[i], g_probeFn[i], 16);
    }
}

OBF_FLA OBF_BCF OBF_SPLIT
static int probesOk(void) {
    for (int i = 0; i < PROBE_N; i++) {
        const unsigned char *p = (const unsigned char *) g_probeFn[i];
        if (!p) continue;
        /* AArch64: b/bl 的 opcode 高 6 位是 000101 / 100101 —— 函数第一条就是跳转 = 被 hook */
        unsigned int w;
        memcpy(&w, p, 4);
        unsigned int top = w >> 26;
        if (top == 0x05 || top == 0x25) return 0;
        /* 和我们启动时的快照比, 前 4 字节被改也算 */
        if (g_probeBytes[i][0] != p[0] || g_probeBytes[i][1] != p[1] ||
            g_probeBytes[i][2] != p[2] || g_probeBytes[i][3] != p[3]) return 0;
    }
    return 1;
}

/* 已经被 attach 过的话 TRACEME 会返回 EPERM */
static int ptraceTraced(void) {
    if ((p_ptrace ? p_ptrace : NULL) && ((long (*)(int,...)) p_ptrace)(PTRACE_TRACEME, 0, 0, 0) == -1) {
        return errno == EPERM ? 1 : 0;
    }
    if (p_ptrace) ((long (*)(int,...)) p_ptrace)(PTRACE_DETACH, 0, 0, 0);
    return 0;
}

/* 自测开关: 存在就强制崩, 用来验证检测链路 */
static int selfTestTriggered(void) {
    return access(DS(10), F_OK) == 0;
}

OBF_FLA OBF_BCF OBF_SPLIT
static void hardenProc(void) {
    p_prctl && p_prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    /* 不改线程名: tombstone 里的名字本身就是线索 */
}

OBF_FLA OBF_BCF OBF_SPLIT
/* ---- 独立探针: 每个都很小, 运行时按 ASLR 随机顺序执行 ---- */
static int ptraceTraced(void);

/* /proc/self/status 的 TracerPid 非 0 = 被调试器 attach */
static int tracerPidOf(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return 0;
    char line[256];
    int pid = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "TracerPid:", 10) == 0) { pid = atoi(line + 10); break; }
    }
    fclose(f);
    return pid;
}
static int elfHeaderOk(void);
static int rtCheckOk(void);
static int selfCheckOk(void);
static int mapsNamedHit(const char *needle, const char *selfPkg);
static int pr_ptrace(void)  { return ptraceTraced() ? 1 : 0; }
static int pr_elf(void)     { return elfHeaderOk() ? 0 : 1; }
static int pr_rt(void)      { if (g_rtAddr == 0) return 0; return rtCheckOk() ? 0 : 1; }
static int pr_selfcrc(void) { if (g_textAddr == 0) return 0; return selfCheckOk() ? 0 : 1; }
static int pr_maps1(void)   { return mapsNamedHit(DS(10), NULL) ? 1 : 0; }
static int pr_maps2(void)   { return mapsNamedHit(DS(11), NULL) ? 1 : 0; }
static int pr_tracer(void)  { return tracerPidOf() != 0 ? 1 : 0; }

typedef int (*vmpProbe)(void);
static vmpProbe g_probes[8];
static int g_probeCount = 0;
static int g_probeOrder[8];

static void initProbeOrder(void) {
    /* 只用只读探针: 不做 ptrace(TRACEME) 这类会改变进程状态的操作 */
    /* 只用语义明确的只读探针 (maps 关键词扫描交给 checkEnv 原有逻辑, 避免误判) */
    vmpProbe all[3] = { pr_elf, pr_rt, pr_selfcrc };
    int n = 3;
    unsigned seed = (unsigned) (uintptr_t) &initProbeOrder ^ (unsigned) (uintptr_t) &g_probes[0];
    if (seed == 0) seed = 0x9E3779B9u;
    for (int i = 0; i < n; i++) { g_probes[i] = all[i]; g_probeOrder[i] = i; }
    for (int i = n - 1; i > 0; i--) {
        seed = seed * 1103515245u + 12345u;
        int j = (int) ((seed >> 16) % (unsigned) (i + 1));
        int t = g_probeOrder[i]; g_probeOrder[i] = g_probeOrder[j]; g_probeOrder[j] = t;
    }
    g_probeCount = n;
}

static int probesShuffled(void) {
    if (g_probeCount == 0) return 0;
    for (int i = 0; i < g_probeCount; i++) {
        int idx = g_probeOrder[i];
        if (g_probes[idx]()) return 60 + idx;
    }
    return 0;
}

/* ================= 自定义 VMP (检测策略虚拟化) =================
 * 打包器把"跑哪些探针、怎么累计、和什么期望值比"编成私有字节码,
 * 每包不同的 opcode 置换 + 异或密钥; 运行期由这个小解释器执行。
 */
__attribute__((used, section(".data")))
volatile unsigned char g_recipe[160] = "VMREC:0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

#define VMO_END   0
#define VMO_PUSH  1
#define VMO_PROBE 2
#define VMO_MULADD 3
#define VMO_CMP   4
#define VMO_HIT   5
#define VMO_JZ    6
#define VMO_MAPS  7
#define VMO_SIG   8

static int probeById(int i) {
    switch (i) {
        case 0: return pr_elf();
        case 1: return pr_rt();
        case 2: return pr_selfcrc();
        case 3: return pr_ptrace();
        case 4: return pr_tracer();
        default: return 0;
    }
}

/* 从密文表里取第 idx 个关键词 (表在字节码之后: [cnt][len,bytes]* ) */
static int vmpGetNeedle(const volatile unsigned char *b, int bcLen, int idx,
                        char *out, int n) {
    const volatile unsigned char *p = b + 2 + bcLen;
    int cnt = p[0];
    if (idx < 0 || idx >= cnt) return 0;
    int q = 1;
    for (int i = 0; i <= idx; i++) {
        int l = p[q];
        if (i == idx) {
            if (l <= 0 || l >= n) return 0;
            for (int k = 0; k < l; k++) out[k] = (char) (p[q + 1 + k] ^ p[1]);
            out[l] = 0;
            return 1;
        }
        q += 1 + l;
    }
    return 0;
}

static int findApk(char *out, size_t n);
static int certMd5FromApk(const char *apkPath, char *out);

static int vmpSigHost(void) {
    if (!GUARD_ON()) return 0;
    char apk[512];
    if (findApk(apk, sizeof(apk)) != 0) return 0;
    char pkg[128]; pkgName(pkg, sizeof(pkg));
    if (pkg[0] && strstr(apk, pkg) == NULL) return 0;
    char got[64];
    if (certMd5FromApk(apk, got) != 0) return 0;
    char want[40];
    unsigned char mask = (unsigned char) g_sigMd5[7];
    for (int i = 0; i < 32; i++) want[i] = (char) (g_sigMd5[8 + i] ^ mask);
    want[32] = 0;
    return strncmp(got, want, 32) == 0 ? 0 : 1;
}

static int vmpRunRecipe(void) {
    const volatile unsigned char *b = g_recipe + 6;
    int len = (int) b[0];
    if (len <= 0 || len > 120) return 0;
    unsigned char key = b[1];
    int pc = 2;
    int acc = 0;
    int end = 2 + len;
    while (pc < end) {
        unsigned char op = (unsigned char) (b[pc] ^ key);
        switch (op) {
            case VMO_END: return 0;
            case VMO_PUSH: acc = b[pc + 1]; pc += 2; break;
            case VMO_PROBE: acc = acc * 31 + (probeById(b[pc + 1]) ? 1 : 0); pc += 2; break;
            case VMO_MULADD: acc = acc * (int) b[pc + 1] + (int) b[pc + 2]; pc += 3; break;
            case VMO_CMP: {
                int want = (int) b[pc + 1] | ((int) b[pc + 2] << 8);
                acc = ((acc & 0xFFFF) == want) ? 1 : 0;
                pc += 3;
                break;
            }
            case VMO_JZ: {
                int t = (int) b[pc + 1];
                pc = (acc == 0) ? t : (pc + 2);
                break;
            }
            case VMO_MAPS: {
                int idx = b[pc + 1]; pc += 2;
                char needle[32];
                if (vmpGetNeedle(b, len, idx, needle, sizeof(needle))) {
                    acc = acc * 31 + (mapsNamedHit(needle, NULL) ? 1 : 0);
                }
                break;
            }
            case VMO_SIG: acc = acc * 31 + (vmpSigHost() ? 1 : 0); pc += 1; break;
            case VMO_HIT: return b[pc + 1] ? (int) b[pc + 1] : 70;
            default: return -2;
        }
    }
    return 0;
}

static int checkEnv(void) {
    if (!g_inOnLoad) {
        int vr = vmpRunRecipe();        /* 自定义字节码检测策略 */
        if (vr != 0) return vr;
    }
    char n1[32], n2[32], pkg[256];

    pkgName(pkg, sizeof(pkg));

    /* 1) maps: 只匹配DS(12), 并跳过自己的 apk / 数据目录
          (之前用整行 strstr, 包名里带 epic 直接自杀了) */
    {
        /* ---- 逐项检测 + 日志 (logcat tag=vmp), 便于定位误报 ---- */
#define CHK(NAME, ID) {S_##NAME, K_##NAME, (int) (sizeof(S_##NAME) - 1), ID}
        struct { const unsigned char *t; const unsigned char *k; int len; int id; } tab[] = {
            CHK(FA, 1), CHK(FG, 2), CHK(GJ, 3), CHK(XA, 4), CHK(XC, 5),
            CHK(F1, 6), CHK(X1, 7), CHK(X2, 8), CHK(X3, 9), CHK(SD, 10),
            CHK(X4, 11), CHK(D3, 13), CHK(D5, 14), CHK(D6, 15),
            CHK(L1, 20), CHK(L4, 23), CHK(L5, 24),
        };
        int n = (int) (sizeof(tab) / sizeof(tab[0]));
        for (int i = 0; i < n; i++) {
            char word[64];
            sx(word, tab[i].t, tab[i].k, tab[i].len);
            int hitNow = mapsNamedHit(word, pkg);
            L(DS(13), tab[i].id, word, hitNow ? DS(14) : DS(15));
            if (hitNow) return tab[i].id;
        }
    }
    /* root 框架: 只记 note, 不崩 */
    {
        struct { const unsigned char *t; const unsigned char *k; int len; } roots[] = {
            {S_X5, K_X5, (int) (sizeof(S_X5) - 1)},
            {S_X6, K_X6, (int) (sizeof(S_X6) - 1)},
            {S_L2, K_L2, (int) (sizeof(S_L2) - 1)},
            {S_L3, K_L3, (int) (sizeof(S_L3) - 1)},
        };
        for (int i = 0; i < 4; i++) {
            char w[64];
            sx(w, roots[i].t, roots[i].k, roots[i].len);
            if (mapsNamedHit(w, pkg)) L(DS(16), w);
        }
    }

    /* 2b) 诊断: 列出所有DS(17)的可执行映射 (hook 库一般就在这) */
    {
        char mp[64]; SX(mp, MAPS);
        FILE *mf = fopen(mp, DS(5));
        if (mf) {
            char line[1024];
            int total = 0, shown = 0;
            while (fgets(line, sizeof(line), mf)) {
                if (!strstr(line, DS(18)) && !strstr(line, DS(19))) continue;
                total++;
                if (strstr(line, DS(20)) || strstr(line, DS(21)) || strstr(line, DS(22)) ||
                    strstr(line, DS(23)) || strstr(line, DS(24))) continue;
                if (pkg[0] && strstr(line, pkg)) continue;
                char *nm = strchr(line, '/');
                char *br = strchr(line, '[');
                char *use = (br && (!nm || br < nm)) ? br : nm;
                if (!use) continue;                       /* 匿名段单独统计 */
                size_t l = strlen(use);
                while (l && (use[l - 1] == '\n' || use[l - 1] == '\r')) use[--l] = 0;
                if (shown < 8) { L(DS(25), use); shown++; }
            }
            fclose(mf);
            L(DS(26), total, shown);
        }
    }

    /* 2) TracerPid */
    {
        char st[64]; SX(st, STATUS);
        SX(n1, TRACER);
        FILE *f = fopen(st, DS(5));
        if (f) {
            char line[256];
            while (fgets(line, sizeof(line), f)) {
                if (strncmp(line, n1, 9) == 0) {
                    char *c = strchr(line, ':');
                    if (c && atoi(c + 1) != 0) { fclose(f); return 12; }
                }
            }
            fclose(f);
        }
    }

    /* 3) 每个线程的 comm 里有 frida 名字 */
    {
        char tk[64]; SX(tk, TASK);
        DIR *d = opendir(tk);
        if (d) {
            struct dirent *de;
            SX(n2, F1);
            while ((de = readdir(d)) != NULL) {
                if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
                char tp[256], buf[64];
                snprintf(tp, sizeof(tp), DS(27), tk, de->d_name);
                FILE *tf = fopen(tp, DS(5));
                if (!tf) continue;
                int hit = fgets(buf, sizeof(buf), tf) && strstr(buf, n2);
                fclose(tf);
                if (hit) { closedir(d); return 13; }
            }
            closedir(d);
        }
    }

    /* 4) frida-server 文件 + 默认端口 */
    {
        char fs[64]; SX(fs, F4);
        if (access(fs, F_OK) == 0) return 14;
    }
    if (portOpen(DS(28), 27042, 30)) return 15;
    if (portOpen(DS(28), 27043, 30)) return 16;

    /* 5) 自身 / 运行时 代码段 CRC (inline hook) */
    if (!selfCheckOk()) return 17;
    if (!rtCheckOk()) return 29;

    /* 5b2) 非本包的可执行映射 (LSPosed 模块注入的 base.apk / 临时目录加载的 so) */
    {
        char mp[64]; SX(mp, MAPS);
        FILE *mf = fopen(mp, DS(5));
        if (mf) {
            char line[1024];
            int hit = 0;
            while (fgets(line, sizeof(line), mf)) {
                if (!strstr(line, DS(18)) && !strstr(line, DS(19))) continue;
                char *nm = strchr(line, '/');
                char *br = strchr(line, '[');
                const char *use = (br && (!nm || br < nm)) ? br : nm;
                if (!use) continue;
                if (strstr(use, DS(20)) || strstr(use, DS(21)) || strstr(use, DS(22)) ||
                    strstr(use, DS(23)) || strstr(use, DS(29)) || strstr(use, DS(30))) continue;
                if (pkg[0] && strstr(use, pkg)) continue;                        /* 自己 */
                if (strstr(use, DS(24))) continue;
                if (strstr(use, DS(31)) || strstr(use, DS(32)) ||
                    strstr(use, DS(33)) ) { hit = 1; L(DS(34), use); break; }
            }
            fclose(mf);
            if (hit) return 55;
        }
    }

    /* 5c) ART class_loaders_ 数量异常 (注入框架/双开) */
    {
        int cnt = artLoaderCount();
        L(DS(35), cnt, g_rgN, (void *) g_vm, (void *) g_rtDbg);
        if (cnt > 16) return 50;
    }

    /* 6) libc 关键函数被 inline hook */
    if (!probesOk()) return 40;

    /* 7) ptrace 自我探测 */
    if (ptraceTraced()) return 18;

    /* 7) 自测开关 (套一层不透明谓词) */
    if (opqz(0x5A5A) && selfTestTriggered()) return 19;

    return opqo(0x1234) ? 0 : 0;
}

/* ---------- 看门狗 ---------- */
OBF_FLA OBF_BCF OBF_SPLIT
/* 0 通过; 1 失败(调用方静默退出); -1 时机未到 */
static int sigCheckRun(JNIEnv *env) {
    LOGX("[vmp] sigCheckRun 进入, guard=%d", (int) GUARD_ON());
    if (!GUARD_ON()) { LOGX("[vmp] 签名校验开关关闭"); return 0; }

    char apkPath[512], pkg[256];
    apkPath[0] = 0; pkg[0] = 0;
    if (appApkPath(env, apkPath, sizeof(apkPath), pkg, sizeof(pkg)) != 0) return -1;
    LOGX("[vmp] apk=%s", apkPath);
    LOGX("[vmp] pkg=%s", pkg);

    if (strncmp(apkPath, "/data/app/", 10) != 0) return 0xE2;
    if (pkg[0] && strstr(apkPath, pkg) == NULL) { sigLog("[sig] apk 不是本包(%s), 跳过", apkPath); return 0; }
    size_t pl = strlen(apkPath);
    if (pl < 9 || strcmp(apkPath + pl - 9, "/base.apk") != 0) return 0xE2;
    LOGX("[vmp] ok 路径检查");

    struct stat st0;
    if (stat(apkPath, &st0) != 0) return 0xE3;
    LOGX("[vmp] ok stat mtime=%ld uid=%d", (long) st0.st_mtime, (int) st0.st_uid);

    char got[64];
    got[0] = 0;
    int rc = certMd5FromApk(apkPath, got);
    if (rc != 0) return 0xE4;
    /* 期望值在 .data 里是 (hex ^ mask) 存放, 这里解出来 */
    char expectBuf[40];
    {
        unsigned char mask = (unsigned char) g_sigMd5[7];
        for (int i = 0; i < 32; i++) expectBuf[i] = (char) (g_sigMd5[8 + i] ^ mask);
        expectBuf[32] = 0;
    }
    const char *expect = expectBuf;
    LOGX("[vmp] SO 里的 MD5 = %s", expect);
    LOGX("[vmp] 当前安装包 MD5 = %s", got);
    sigLog("[sig] apk=%s", apkPath);
    sigLog("[sig] so 里存的(原包) MD5 = %s", expect);
    sigLog("[sig] 当前安装包    MD5 = %s", got);
    if (strncmp(got, expect, 32) != 0) { sigLog("[sig] 不一致 -> 退出"); return 0xE1; }
    LOGX("[vmp] ok MD5 一致");

    /* hook/maps 检测 (按要求加回) */
    int bad = hookScanMaps();
    sigLog("[sig] maps 检测 bad=%d", bad);
    if (bad) return 0xE5;
    sigLog("[sig] 通过");
    return 0;
}

/* 滚动代码页 CRC + 签名轮询 */
static int g_crcCursor = 0;
static int crcRollingCheck(void) {
    if (g_chunkCount <= 0) return 0;
    if (g_crcCursor >= g_chunkCount) g_crcCursor = 0;
    size_t off = (size_t) g_crcCursor * VMP_CHUNK;
    size_t n = g_textLen - off;
    if (n > VMP_CHUNK) n = VMP_CHUNK;
    unsigned int want = g_chunkCrc[g_crcCursor];
    g_crcCursor++;
    return crc32Of((const unsigned char *) (g_textAddr + off), n) == want ? 0 : 60;
}

static volatile int g_sigState = 0;
static volatile int g_sigTries = 0;

static void sigCheckTick(void) {
    if (g_sigState == 2 || !g_vm) return;
    if (g_sigTries > 40) return;
    g_sigTries++;
    JNIEnv *env = NULL;
    jint r = (*g_vm)->GetEnv(g_vm, (void **) &env, JNI_VERSION_1_6);
    if (r != JNI_OK || env == NULL) {
        if ((*g_vm)->AttachCurrentThread(g_vm, &env, NULL) != JNI_OK || env == NULL) return;
    }
    int bad = sigCheckRun(env);
    if (bad > 0 && bad != -1) { vmpDieCode(bad); }
    if (bad == 0) g_sigState = 2;
}

static void *watchdog(void *arg) {
    (void) arg;
    unsigned seed = (unsigned) (uintptr_t) &watchdog;
    for (;;) {
        L(DS(36));
        seed = seed * 1103515245u + 12345u;
        usleep((useconds_t) (200000 + (seed >> 16) % 300000));   /* 0.2~0.5s 随机 */
        int h = checkEnv();
        if (h != 0) { fire(h); }
        if (!elfHeaderOk()) { fire(70); }
        int c = crcRollingCheck();
        if (c != 0) { fire(c); }
        sigCheckTick();
    }
    return NULL;
}

static void startWatchdog(void) {
    pthread_t t;
    if (pthread_create(&t, NULL, watchdog, NULL) == 0) pthread_detach(t);
}

/* ================= 运行时加载 ================= */

static int (*g_z1)(JavaVM *, void *) = NULL;
#define VMP_MAX_SEG 8
static int (*g_z1s[VMP_MAX_SEG])(JavaVM *, void *);
static jobject (*g_z3s[VMP_MAX_SEG])(JNIEnv *, jclass, jint, jobjectArray);
static int g_segCount = 0;
static void (*g_z2)(const void *, size_t, const void *, size_t) = NULL;
static jobject (*g_z3)(JNIEnv *, jclass, jint, jobjectArray) = NULL;
static int g_rc = -100;
static unsigned char g_tgt[4096];
static size_t g_tgtLen = 0;

/* RC4: key = FNV1a(pkg) -> FNV1a(salt) -> ^len -> 32 字节 */
static unsigned int fnv1a(const unsigned char *p, int n, unsigned int h) {
    for (int i = 0; i < n; i++) { h ^= p[i]; h *= 16777619u; }
    return h;
}
OBF_FLA OBF_BCF OBF_SPLIT
static void deriveKey(const char *pkg, const unsigned char *salt, unsigned int len, unsigned char *key) {
    (void) pkg;
    unsigned int h = 2166136261u;
    h = fnv1a(salt, 16, h);
    h ^= len;
    const unsigned char *seed = (const unsigned char *) g_keySeed + 7;   /* 跳过 DS(0) */
    for (int i = 0; i < 32; i++) {
        key[i] = (unsigned char) (seed[i] ^ ((h >> (8 * (i & 3))) & 0xFF));
    }
}
static void rc4(const unsigned char *key, int klen, unsigned char *data, size_t n) {
    unsigned char s[256]; int i, j = 0;
    for (i = 0; i < 256; i++) s[i] = (unsigned char) i;
    for (i = 0; i < 256; i++) {
        j = (j + s[i] + key[i % klen]) & 0xFF;
        unsigned char t = s[i]; s[i] = s[j]; s[j] = t;
    }
    i = 0; j = 0;
    for (size_t k = 0; k < n; k++) {
        i = (i + 1) & 0xFF; j = (j + s[i]) & 0xFF;
        unsigned char t = s[i]; s[i] = s[j]; s[j] = t;
        data[k] ^= s[(s[i] + s[j]) & 0xFF];
    }
}

static void pkgName(char *out, size_t n) {
    char path[64]; SX(path, CMD);
    out[0] = 0;
    FILE *f = fopen(path, DS(38));
    if (!f) { snprintf(out, n, DS(39)); return; }
    size_t r = fread(out, 1, n - 1, f);
    fclose(f);
    out[r < n ? r : n - 1] = 0;
    for (size_t i = 0; i < r; i++) if (out[i] == 0) { out[i] = 0; break; }
    if (!out[0]) snprintf(out, n, DS(39));
}

OBF_FLA OBF_BCF OBF_SPLIT
static int extractPayload(const unsigned char *map, size_t size, unsigned char **outBuf, size_t *outLen) {
    /* 魔数按包随机: keySeed ^ "VMPX" */
    unsigned char magic[4];
    magic[0] = (unsigned char) (((unsigned char) g_keySeed[7]) ^ 0x56);
    magic[1] = (unsigned char) (((unsigned char) g_keySeed[8]) ^ 0x4D);
    magic[2] = (unsigned char) (((unsigned char) g_keySeed[9]) ^ 0x50);
    magic[3] = (unsigned char) (((unsigned char) g_keySeed[10]) ^ 0x58);

    size_t pos = 0; int found = 0;
    for (size_t i = 0; i + 24 < size; i++) {
        if (map[i] == (unsigned char) magic[0] && map[i + 1] == (unsigned char) magic[1] &&
            map[i + 2] == (unsigned char) magic[2] && map[i + 3] == (unsigned char) magic[3]) { pos = i; found = 1; break; }
    }
    if (!found) return -5;

    unsigned int plen = (unsigned int) map[pos + 4] | ((unsigned int) map[pos + 5] << 8) |
                        ((unsigned int) map[pos + 6] << 16) | ((unsigned int) map[pos + 7] << 24);
    if (plen == 0 || plen > (64u << 20)) return -6;
    if (pos + 24 + plen > size) return -6;

    /* 布局: VMPX | u32 cipherLen | salt[16] | u32 tgtLen | u32 rawLen | cipher(zlib(targets+payload)) */
    size_t cipherStart = pos + 32;
    if (cipherStart + plen > size) return -6;
    unsigned int tgtLen = (unsigned int) map[pos + 24] | ((unsigned int) map[pos + 25] << 8) |
                          ((unsigned int) map[pos + 26] << 16) | ((unsigned int) map[pos + 27] << 24);
    unsigned int rawLen = (unsigned int) map[pos + 28] | ((unsigned int) map[pos + 29] << 8) |
                          ((unsigned int) map[pos + 30] << 16) | ((unsigned int) map[pos + 31] << 24);
    if (tgtLen > sizeof(g_tgt) || tgtLen > plen) return -6;

    unsigned char *buf = (unsigned char *) malloc(plen);
    if (!buf) return -7;
    memcpy(buf, map + cipherStart, plen);

    char pkg[256];
    pkgName(pkg, sizeof(pkg));
    unsigned char key[32];
    deriveKey(pkg, map + pos + 8, plen, key);
    /* 分块 RC4: 4 段, 每段独立密钥 */
    {
        const unsigned char *salt = map + pos + 8;
        int nseg = 4;
        size_t base = plen / (size_t) nseg;
        const unsigned char *seed = (const unsigned char *) g_keySeed + 7;
        for (int c = 0; c < nseg; c++) {
            size_t off = (size_t) c * base;
            size_t len = (c == nseg - 1) ? (plen - off) : base;
            if (len == 0) continue;
            unsigned char k[32];
            for (int j = 0; j < 32; j++) {
                k[j] = (unsigned char) ((seed[j] ^ salt[(c * 5 + j) % 16] ^ ((c * 37 + j * 11) & 0xFF)) & 0xFF);
            }
            rc4(k, 32, buf + off, len);
        }
    }

    /* zlib 解压 */
    if (rawLen > 0 && rawLen < (72u << 20)) {
        unsigned char *raw = (unsigned char *) malloc(rawLen);
        if (raw) {
            z_stream zs;
            memset(&zs, 0, sizeof(zs));
            if (inflateInit(&zs) == Z_OK) {
                zs.next_in = buf; zs.avail_in = plen;
                zs.next_out = raw; zs.avail_out = rawLen;
                int zr = inflate(&zs, Z_FINISH);
                inflateEnd(&zs);
                if (zr == Z_STREAM_END) {
                    memset(buf, 0, plen);
                    free(buf);
                    buf = raw;
                    plen = rawLen;
                    raw = NULL;
                }
            }
            if (raw) free(raw);
        }
        if (plen != rawLen) { free(buf); return -9; }
    }

    g_tgtLen = tgtLen;
    memcpy(g_tgt, buf, tgtLen);
    memmove(buf, buf + tgtLen, plen - tgtLen);
    plen -= tgtLen;
    memset(buf + plen, 0, tgtLen);

    if (buf[0] != 0x7f || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'F') { free(buf); return -8; }
    *outBuf = buf;
    *outLen = plen;
    return 0;
}

OBF_FLA OBF_BCF OBF_SPLIT
static jobject fwd(JNIEnv *env, jclass cls, jint id, jobjectArray args) {
    g_inNative = 1;
    int slot = ((unsigned int) id >> 24) & 0xFF;
    int local = id & 0x00FFFFFF;
    jobject r = NULL;
    if (slot >= 0 && slot < VMP_MAX_SEG && g_z3s[slot]) r = g_z3s[slot](env, cls, local, args);
    else if (g_segCount == 1 && g_z3s[0]) r = g_z3s[0](env, cls, id, args);
    g_inNative = 0;
    return r;
}

OBF_FLA OBF_BCF OBF_SPLIT
static int findApk(char *out, size_t n);

/* 快速签名校验: 不需要 Java, 直接用 maps 里的 base.apk 算证书 MD5 */
static void sigCheckFast(void) {
    if (!GUARD_ON()) return;
    char apk[512];
    if (findApk(apk, sizeof(apk)) != 0) return;      /* 拿不到 apk 路径: 放行 */
    {
        char pkg[128]; pkgName(pkg, sizeof(pkg));
        if (pkg[0] && strstr(apk, pkg) == NULL) { sigLog("[fast] apk 不是本包(%s), 跳过", apk); return; }
    }
    char got[64];
    got[0] = 0;
    if (certMd5FromApk(apk, got) != 0) return;       /* 解析失败: 放行 */
    char expectBuf[40];
    unsigned char mask = (unsigned char) g_sigMd5[7];
    for (int i = 0; i < 32; i++) expectBuf[i] = (char) (g_sigMd5[8 + i] ^ mask);
    expectBuf[32] = 0;
    sigLog("[fast] apk=%s", apk);
    sigLog("[fast] so 里存的(原包) MD5 = %s", expectBuf);
    sigLog("[fast] 当前安装包    MD5 = %s", got);
    if (strncmp(got, expectBuf, 32) != 0) { sigLog("[fast] 不一致 -> 退出"); vmpDieCode(0xE1); }
}

static int registerTargets(JNIEnv *env) {
    if (g_tgtLen < 2) return -1;
    const unsigned char *p = g_tgt;
    unsigned int n = (unsigned int) p[0] | ((unsigned int) p[1] << 8);
    p += 2;
    const unsigned char *end = g_tgt + g_tgtLen;
    int ok = 0;
    for (unsigned int i = 0; i < n && p < end; i++) {
        unsigned int clen = *p++;
        if (p + clen > end) break;
        char cls[256];
        if (clen >= sizeof(cls)) break;
        memcpy(cls, p, clen); cls[clen] = 0; p += clen;
        if (p >= end) break;
        unsigned int mlen = *p++;
        if (p + mlen > end) break;
        char mname[128];
        if (mlen >= sizeof(mname)) break;
        memcpy(mname, p, mlen); mname[mlen] = 0; p += mlen;

        jclass c = (*env)->FindClass(env, cls);
        if (!c) { (*env)->ExceptionClear(env); continue; }
        JNINativeMethod nm;
        nm.name = mname;
        nm.signature = DS(44);
        nm.fnPtr = (void *) fwd;
        if ((*env)->RegisterNatives(env, c, &nm, 1) == 0) ok++;
        else (*env)->ExceptionClear(env);
        (*env)->DeleteLocalRef(env, c);
    }
    L(DS(45), ok, n);
    return ok > 0 ? 0 : -14;
}

OBF_FLA OBF_BCF OBF_SPLIT
static char g_symName[8][8];
static int g_symCount = 0;

/* 从 targets 表尾部解析导出符号名: [u16 n][{u8 len, name}*] 之后 [u8 nSym][{u8 len,name}*] */
static void parseSymNames(void) {
    g_symCount = 0;
    if (g_tgtLen < 2) return;
    const unsigned char *p = g_tgt;
    const unsigned char *end = g_tgt + g_tgtLen;
    unsigned int n = (unsigned int) p[0] | ((unsigned int) p[1] << 8);
    p += 2;
    for (unsigned int i = 0; i < n && p < end; i++) {
        unsigned int cl = *p++;
        if (p + cl > end) return;
        p += cl;
        if (p >= end) return;
        unsigned int ml = *p++;
        if (p + ml > end) return;
        p += ml;
    }
    if (p >= end) return;
    unsigned int sn = *p++;
    for (unsigned int i = 0; i < sn && i < 8 && p < end; i++) {
        unsigned int l = *p++;
        if (l == 0 || l > 7 || p + l > end) return;
        memcpy(g_symName[i], p, l);
        g_symName[i][l] = 0;
        p += l;
        g_symCount = (int) i + 1;
    }
}

static int continueLoadAt(unsigned char *buf, size_t plen, int slot) {
    LOGX("[vmp] continueLoadAt slot=%d plen=%zu", slot, plen);
    if (slot < 0 || slot >= VMP_MAX_SEG) return -13;
    char soname[64]; SX(soname, SONAME);
    {
        size_t l = strlen(soname);
        if (l + 2 < sizeof(soname)) { soname[l] = (char) ('0' + slot); soname[l + 1] = 0; }
    }

    int mfd = p_syscall ? (int) p_syscall(SYS_memfd_create, DS(46), 0) : -1;
    void *h = NULL;
    if (mfd >= 0) {
        if (write(mfd, buf, plen) == (ssize_t) plen) {
            android_dlextinfo info;
            memset(&info, 0, sizeof(info));
            info.flags = ANDROID_DLEXT_USE_LIBRARY_FD;
            info.library_fd = mfd;
            h = (p_android_dlopen_ext ? p_android_dlopen_ext(soname, RTLD_NOW, &info) : NULL);
        }
        if (!h) close(mfd);
    }
    if (!h) {
        char pkg[256]; pkgName(pkg, sizeof(pkg));
        char path[512];
        snprintf(path, sizeof(path), DS(47), pkg, (int) (plen & 0xFFFF));
        int ofd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0700);
        if (ofd >= 0) {
            if (write(ofd, buf, plen) == (ssize_t) plen) { close(ofd); h = dlopen(path, RTLD_NOW); }
            else close(ofd);
            unlink(path);
        }
        if (!h) return -11;
    }

    char n1[8], n2[8], n3[8];
    if (g_symCount >= 3) {
        memset(n1, 0, sizeof(n1)); memset(n2, 0, sizeof(n2)); memset(n3, 0, sizeof(n3));
        memcpy(n1, g_symName[0], sizeof(n1) - 1);
        memcpy(n2, g_symName[1], sizeof(n2) - 1);
        memcpy(n3, g_symName[2], sizeof(n3) - 1);
    } else {
        SX(n1, Z1); SX(n2, Z2); SX(n3, Z3);
    }
    g_z1 = (int (*)(JavaVM *, void *)) dlsym(h, n1);
    g_z2 = (void (*)(const void *, size_t, const void *, size_t)) dlsym(h, n2);
    g_z3 = (jobject (*)(JNIEnv *, jclass, jint, jobjectArray)) dlsym(h, n3);
    if (g_z2) g_z2(buf, plen, (const void *) (g_keySeed + 7), 32);
    g_z1s[slot] = g_z1;
    g_z3s[slot] = g_z3;
    if (g_segCount <= slot) g_segCount = slot + 1;
    LOGX("[vmp] dlsym z1=%p z3=%p", (void *) g_z1, (void *) g_z3);
    if (!g_z1 || !g_z3) return -12;
    return 0;
}

/* 尾魔数按包派生: keySeed ^ "GSMV" */
static unsigned int segMagic(void) {
    return ((((unsigned int) g_keySeed[7]) ^ 0x47) << 0) |
           ((((unsigned int) g_keySeed[8]) ^ 0x53) << 8) |
           ((((unsigned int) g_keySeed[9]) ^ 0x4D) << 16) |
           ((((unsigned int) g_keySeed[10]) ^ 0x56) << 24);
}
static int loadSegments(unsigned char *buf, size_t plen) {
    LOGX("[vmp] loadSegments plen=%zu", plen);
    if (plen < 8) return -20;
    unsigned int magic = (unsigned int) buf[plen - 4] | ((unsigned int) buf[plen - 3] << 8) |
                         ((unsigned int) buf[plen - 2] << 16) | ((unsigned int) buf[plen - 1] << 24);
    unsigned int count = 1;
    size_t lens[VMP_MAX_SEG];
    size_t tail = plen;
    if (magic == segMagic()) {
        count = (unsigned int) buf[plen - 8] | ((unsigned int) buf[plen - 7] << 8) |
                ((unsigned int) buf[plen - 6] << 16) | ((unsigned int) buf[plen - 5] << 24);
        if (count == 0 || count > VMP_MAX_SEG) return -21;
        size_t p = plen - 8 - (size_t) count * 4;
        for (unsigned int i = 0; i < count; i++) {
            lens[i] = (size_t) buf[p] | ((size_t) buf[p + 1] << 8) |
                      ((size_t) buf[p + 2] << 16) | ((size_t) buf[p + 3] << 24);
            p += 4;
        }
        tail = plen - 8 - (size_t) count * 4;
    } else {
        lens[0] = plen;
    }
    /* 顺序表: count 字节, 位于 [段数据][顺序表][长度表][段数][魔数] */
    const unsigned char *ord = NULL;
    if (tail >= (size_t) count) {
        ord = buf + tail - (size_t) count;
        tail -= (size_t) count;
    }
    size_t off = 0;
    int loaded = 0;
    for (unsigned int i = 0; i < count; i++) {
        if (lens[i] < 64 || off + lens[i] > tail) break;
        int slot = ord ? (int) ord[i] : (int) i;
        if (slot < 0 || slot >= VMP_MAX_SEG) slot = (int) i;
        int rr = continueLoadAt(buf + off, lens[i], slot);
        if (rr == 0) loaded++;
        off += lens[i];
    }
    return loaded > 0 ? 0 : -22;
}

static int findApk(char *out, size_t n) {
    char pkg[128];
    pkgName(pkg, sizeof(pkg));
    char mp[64]; SX(mp, MAPS);
    FILE *f = fopen(mp, DS(5));
    if (!f) return -1;

    char best[512]; best[0] = 0;
    char baseApk[512]; baseApk[0] = 0;
    char anyApk[512]; anyApk[0] = 0;

    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        char *p = strstr(line, " /");
        if (!p) continue;
        p++;
        size_t l = strlen(p);
        while (l && (p[l - 1] == '\n' || p[l - 1] == '\r')) p[--l] = 0;
        if (l < 5) continue;
        if (strcmp(p + l - 4, ".apk") != 0) continue;      /* 只认 .apk */
        if (strstr(p, " (deleted)")) continue;
        if (pkg[0] && strstr(p, pkg)) { snprintf(best, sizeof(best), "%s", p); continue; }   /* 本包优先 */
        if (l > 9 && strcmp(p + l - 9, "/base.apk") == 0) { snprintf(baseApk, sizeof(baseApk), "%s", p); continue; }
        if (anyApk[0] == 0) snprintf(anyApk, sizeof(anyApk), "%s", p);
    }
    fclose(f);

    const char *pick = best[0] ? best : (baseApk[0] ? baseApk : anyApk);
    if (!pick[0]) return -1;
    snprintf(out, n, "%s", pick);
    return 0;
}

OBF_FLA OBF_BCF OBF_SPLIT
static int loadRuntime(void) {
    unsigned char *buf = NULL; size_t plen = 0; int r;
    parseSymNames();


    Dl_info info;
    if (dladdr((void *) (void (*)(void)) loadRuntime, &info) && info.dli_fname) {
        int sfd = open(info.dli_fname, O_RDONLY);
        if (sfd >= 0) {
            struct stat sst;
            if (fstat(sfd, &sst) == 0 && sst.st_size > 0) {
                size_t ssize = (size_t) sst.st_size;
                unsigned char *smap = (unsigned char *) mmap(NULL, ssize, PROT_READ, MAP_PRIVATE, sfd, 0);
                if (smap != MAP_FAILED) {
                    r = extractPayload(smap, ssize, &buf, &plen);
                    munmap(smap, ssize);
                    if (r == 0) { r = loadSegments(buf, plen); memset(buf, 0, plen); free(buf); return r; }
                    L(DS(50), r);
                }
            }
            close(sfd);
        }
    }

    char apk[512];
    if (findApk(apk, sizeof(apk)) != 0) return -1;
    int fd = open(apk, O_RDONLY);
    if (fd < 0) return -2;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) { close(fd); return -3; }
    size_t size = (size_t) st.st_size;
    unsigned char *map = (unsigned char *) mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) return -4;

    r = extractPayload(map, size, &buf, &plen);
    munmap(map, size);
    if (r != 0) return r;
    r = loadSegments(buf, plen);
    memset(buf, 0, plen);
    free(buf);
    return r;
}

static void throwRc(JNIEnv *env, const char *where) {
    char msg[96];
    snprintf(msg, sizeof(msg), DS(51), where, g_rc);
    jclass ex = (*env)->FindClass(env, DS(52));
    if (ex) (*env)->ThrowNew(env, ex, msg);
}

__attribute__((visibility("default")))
/* 真正的入口逻辑: 不再直接暴露为 JNI_OnLoad, 只通过间接表调用 */
__attribute__((section(".vmpboot"), noinline, used, no_stack_protector, optnone))
static jint realOnLoad(JavaVM *vm, void *reserved);
static jint realOnLoad(JavaVM *vm, void *reserved) {
    g_inOnLoad = 1;
    initSyms();
    g_vm = vm;
    {   /* 先拿 env, 检测命中时才能抛那个"看起来像 app 自己的 so 缺失"的异常 */
        JNIEnv *e0 = NULL;
        if ((*vm)->GetEnv(vm, (void **) &e0, JNI_VERSION_1_6) == JNI_OK && e0 != NULL) g_env = e0;
    }
    hardenProc();
    initSelfCheck();
    initProbes();
    initProbeOrder();
    int hit = 0;                       /* onLoad 期间不跑检测: 有误判会直接闪退, 交给 watchdog */
    if (hit != 0) {
        E(DS(54), hit);
        fire(hit);
        return JNI_VERSION_1_6;
    }
    g_rc = loadRuntime();
    if (g_rc != 0) { E(DS(55), g_rc); return JNI_VERSION_1_6; }
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **) &env, JNI_VERSION_1_6) != JNI_OK || !env) return JNI_VERSION_1_6;
    g_env = env;
    g_vm = vm;
    sigCheckFast();
    if (registerTargets(env) != 0) { E(DS(56)); g_rc = -14; return JNI_VERSION_1_6; }
    for (int i = 0; i < g_segCount; i++) if (g_z1s[i]) g_z1s[i](vm, reserved);
    initRtCheck();
    startWatchdog();
    L(DS(57));
    g_inOnLoad = 0;
    return JNI_VERSION_1_6;
}

/* ================== 自解密引导 ==================
 * 打包器会把 .text 整段加密 (跳过本段), 参数写进 .vmpbootdata。
 * 本段必须保持明文, 且不能调用 libc (PLT 也在 .text 里), 所以 mprotect 用裸系统调用。
 */
/* 引导段: 明文 + 不优化 (避免编译器生成 memcpy/memset 调用, PLT 在被加密的 .text 里) */
#define VMPBOOT     __attribute__((section(".vmpboot"), noinline, used, no_stack_protector, optnone))
#define VMPBOOTDATA __attribute__((used, section(".vmpbootdata")))

VMPBOOTDATA static volatile unsigned char g_bootParam[104] = "VMPBOOT1";

/* 引导段自带 memcpy/memset: 编译器生成的调用必须落在明文段里 (libc 的实现在 .text, 已被加密) */
VMPBOOT __attribute__((visibility("hidden"))) void *memcpy(void *d, const void *s, size_t n) {
    unsigned char *dp = (unsigned char *) d;
    const unsigned char *sp = (const unsigned char *) s;
    while (n--) *dp++ = *sp++;
    return d;
}
VMPBOOT __attribute__((visibility("hidden"))) void *memset(void *d, int c, size_t n) {
    unsigned char *dp = (unsigned char *) d;
    while (n--) *dp++ = (unsigned char) c;
    return d;
}

#if defined(__aarch64__)
#define SYS_MPROTECT_N 226
VMPBOOT static long raw3(long n, long a, long b, long c) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}
#elif defined(__arm__)
#define SYS_MPROTECT_N 125
static long raw3(long n, long a, long b, long c) {
    register long r7 __asm__("r7") = n;
    register long r0 __asm__("r0") = a;
    register long r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2) : "memory");
    return r0;
}
#elif defined(__x86_64__)
#define SYS_MPROTECT_N 10
static long raw3(long n, long a, long b, long c) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return r;
}
#else
#define SYS_MPROTECT_N 125
static long raw3(long n, long a, long b, long c) {
    long r;
    __asm__ volatile("int $0x80" : "=a"(r) : "a"(n), "b"(a), "c"(b), "d"(c) : "memory");
    return r;
}
#endif

VMPBOOT static unsigned long long rd8(const volatile unsigned char *p) {
    unsigned long long v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

VMPBOOT static void vmpXorRange(unsigned char *t, unsigned long long size,
                        unsigned long long skipOff, unsigned long long skipLen,
                        const unsigned char *key) {
    unsigned int s = ((unsigned int) key[0]) | ((unsigned int) key[1] << 8) |
                     ((unsigned int) key[2] << 16) | ((unsigned int) key[3] << 24);
    for (unsigned long long i = 0; i < size; i++) {
        s = s * 1103515245u + 12345u;
        if (i >= skipOff && i < skipOff + skipLen) continue;
        t[i] ^= (unsigned char) ((s >> 16) & 0xFF);
    }
}

VMPBOOT static void vmpClearCache(void *start, unsigned long len) {
#if defined(__aarch64__)
    unsigned long ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    unsigned long dline = 4UL << ((ctr >> 16) & 0xF);
    unsigned long iline = 4UL << (ctr & 0xF);
    unsigned long a = (unsigned long) start;
    unsigned long e = a + len;
    for (unsigned long p = a & ~(dline - 1); p < e; p += dline)
        __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");
    for (unsigned long p = a & ~(iline - 1); p < e; p += iline)
        __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");
    __asm__ volatile("isb" ::: "memory");
#elif defined(__arm__)
    /* __ARM_NR_cacheflush = 0x0f0002 */
    register long r0 __asm__("r0") = (long) start;
    register long r1 __asm__("r1") = (long) start + (long) len;
    register long r2 __asm__("r2") = 0;
    register long r7 __asm__("r7") = 0x0f0002;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
#else
    (void) start; (void) len;   /* x86 指令缓存与数据缓存一致, 不需要 */
#endif
}

VMPBOOT static unsigned long long rdN(const unsigned char *p, int n) {
    unsigned long long v = 0;
    for (int i = n - 1; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

/* 按 PT_LOAD 分段 mprotect: 直接对 64K 对齐区间调用会因为段间空洞返回 ENOMEM */
VMPBOOT static long vmpProtect(unsigned long long bias, unsigned long long addr,
                               unsigned long long size, int prot) {
    long rc = 0;
    const unsigned char *eh = (const unsigned char *) (unsigned long) bias;
    int is64 = (eh[4] == 2);
    unsigned long long phoff = is64 ? rdN(eh + 0x20, 8) : rdN(eh + 0x1C, 4);
    unsigned int phentsize = (unsigned int) rdN(eh + (is64 ? 0x36 : 0x2A), 2);
    unsigned int phnum = (unsigned int) rdN(eh + (is64 ? 0x38 : 0x2C), 2);
    unsigned long long pg = 0xFFFULL;
    for (unsigned int i = 0; i < phnum; i++) {
        const unsigned char *ph = eh + phoff + (unsigned long long) i * phentsize;
        if ((unsigned int) rdN(ph, 4) != 1u) continue;
        unsigned long long pa = is64 ? rdN(ph + 0x30, 8) : rdN(ph + 0x1C, 4);   /* p_align */
        if (pa > pg + 1 && (pa & (pa - 1)) == 0) pg = pa - 1;
    }
    if (pg < 0xFFFULL) pg = 0xFFFULL;
    unsigned long long w0 = addr & ~pg;
    unsigned long long w1 = (addr + size + pg) & ~pg;
    for (unsigned int i = 0; i < phnum; i++) {
        const unsigned char *ph = eh + phoff + (unsigned long long) i * phentsize;
        if ((unsigned int) rdN(ph, 4) != 1u) continue;              /* PT_LOAD */
        unsigned long long pv = is64 ? rdN(ph + 0x10, 8) : rdN(ph + 0x08, 4);
        unsigned long long pm = is64 ? rdN(ph + 0x28, 8) : rdN(ph + 0x14, 4);
        unsigned long long vs = bias + (pv & ~pg);
        unsigned long long ve = bias + ((pv + pm + pg) & ~pg);
        unsigned long long a0 = vs > w0 ? vs : w0;
        unsigned long long a1 = ve < w1 ? ve : w1;
        if (a1 > a0) { long r = raw3(SYS_MPROTECT_N, (long) a0, (long) (a1 - a0), prot); if (r != 0) rc = r; }
    }
    return rc;
}

VMPBOOT static unsigned long long vmpFnv(const unsigned char *p, int n) {
    unsigned long long h = 1469598103934665603ULL;
    for (int i = 0; i < n; i++) { h ^= (unsigned long long) p[i]; h *= 1099511628211ULL; }
    return h;
}

#if defined(__aarch64__)
VMPBOOT static long raw4(long n, long a, long b, long c, long d) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
}
#define SYS_OPENAT_N 56
#define SYS_CLOSE_N  57
#define SYS_READ_N   63
#define SYS_WRITE_N  64
#else
VMPBOOT static long raw4(long n, long a, long b, long c, long d) {
#if defined(__arm__)
    register long r0 __asm__("r0") = a; register long r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c; register long r3 __asm__("r3") = d;
    register long r7 __asm__("r7") = n;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3), "r"(r7) : "memory");
    return r0;
#else
    (void) n; (void) a; (void) b; (void) c; (void) d; return -1;
#endif
}
#define SYS_OPENAT_N 322
#define SYS_CLOSE_N  6
#define SYS_READ_N   3
#define SYS_WRITE_N  4
#endif

VMPBOOTDATA static char g_trCmdline[24] = "/proc/self/cmdline";
VMPBOOTDATA static char g_trP1[8] = "/data/da";      /* /data/data/<pkg>/bt.txt   (拼) */
VMPBOOTDATA static char g_trP2[8] = "ta/";
VMPBOOTDATA static char g_trP3[8] = "/bt.txt";
VMPBOOTDATA static char g_trE1[24] = "/storage/emulated/0/And";
VMPBOOTDATA static char g_trE2[24] = "roid/data/";
VMPBOOTDATA static char g_trE3[16] = "/files/bt.txt";

VMPBOOT static int vmpTraceOpen(const char *pkg, int len, int which) {
    char path[192];
    int o = 0;
    if (which == 0) {
        for (int i = 0; i < 8; i++) path[o++] = g_trP1[i];
        for (int i = 0; i < len && o < 150; i++) path[o++] = pkg[i];
        for (int i = 0; i < 3; i++) path[o++] = g_trP2[i];
        for (int i = 0; i < 7; i++) path[o++] = g_trP3[i];
    } else {
        for (int i = 0; i < 24; i++) path[o++] = g_trE1[i];
        for (int i = 0; i < len && o < 140; i++) path[o++] = pkg[i];
        for (int i = 0; i < 10; i++) path[o++] = g_trE2[i];
        for (int i = 0; i < 13; i++) path[o++] = g_trE3[i];
    }
    path[o] = 0;
    return (int) raw4(SYS_OPENAT_N, -100, (long) path, 0x441 /*W|CREAT|APPEND*/, 0600);
}

/* 失败时故意触发 SIGSEGV, 把状态字符编进 fault addr: 0xBAD00000 | char */
VMPBOOT static void vmpMark(int c) {
    volatile unsigned long *p = (volatile unsigned long *) (0xBAD00000UL | (unsigned long) (c & 0xFF));
    *p = 0x1;                       /* 一定不可写 -> SIGSEGV, fault addr 就是状态码 */
    for (;;) { }                    /* 万一没崩, 也别往下跑 */
}

VMPBOOT static void vmpTrace(char c) {
    char pkg[96];
    long fd = raw3(SYS_OPENAT_N, -100 /*AT_FDCWD*/, (long) g_trCmdline, 0);
    if (fd < 0) return;
    long n = raw3(SYS_READ_N, fd, (long) pkg, 90);
    raw3(SYS_CLOSE_N, fd, 0, 0);
    if (n <= 0) return;
    int len = (int) n;
    for (int i = 0; i < len; i++) { if (pkg[i] == 0 || pkg[i] == '\n') { len = i; break; } }   /* cmdline 以 NUL 结尾 */
    if (len <= 0) return;
    pkg[len] = 0;

    int ofd = vmpTraceOpen(pkg, len, 0);
    if (ofd < 0) ofd = vmpTraceOpen(pkg, len, 1);
    if (ofd < 0) return;
    raw3(SYS_WRITE_N, ofd, (long) &c, 1);
    char nl = '\n';
    raw3(SYS_WRITE_N, ofd, (long) &nl, 1);
    raw3(SYS_CLOSE_N, ofd, 0, 0);
}

/* 按各 PT_LOAD 的原始权限恢复, 避免"R 段和 RX 段同页"时把代码页的 X 位抹掉 */
VMPBOOT static void vmpRestoreSegs(unsigned long long bias, unsigned long long addr,
                                   unsigned long long size) {
    const unsigned char *eh = (const unsigned char *) (unsigned long) bias;
    int is64 = (eh[4] == 2);
    unsigned long long phoff = is64 ? rdN(eh + 0x20, 8) : rdN(eh + 0x1C, 4);
    unsigned int phentsize = (unsigned int) rdN(eh + (is64 ? 0x36 : 0x2A), 2);
    unsigned int phnum = (unsigned int) rdN(eh + (is64 ? 0x38 : 0x2C), 2);
    unsigned long long pg = 0xFFFULL;
    for (unsigned int i = 0; i < phnum; i++) {
        const unsigned char *ph = eh + phoff + (unsigned long long) i * phentsize;
        if ((unsigned int) rdN(ph, 4) != 1u) continue;
        unsigned long long pa = is64 ? rdN(ph + 0x30, 8) : rdN(ph + 0x1C, 4);
        if (pa > pg + 1 && (pa & (pa - 1)) == 0) pg = pa - 1;
    }
    unsigned long long w0 = addr & ~pg;
    unsigned long long w1 = (addr + size + pg) & ~pg;
    for (unsigned int i = 0; i < phnum; i++) {
        const unsigned char *ph = eh + phoff + (unsigned long long) i * phentsize;
        if ((unsigned int) rdN(ph, 4) != 1u) continue;
        unsigned long long pv = is64 ? rdN(ph + 0x10, 8) : rdN(ph + 0x08, 4);
        unsigned long long pm = is64 ? rdN(ph + 0x28, 8) : rdN(ph + 0x14, 4);
        unsigned int pf = is64 ? (unsigned int) rdN(ph + 0x04, 4) : (unsigned int) rdN(ph + 0x18, 4);
        unsigned long long vs = bias + (pv & ~pg);
        unsigned long long ve = bias + ((pv + pm + pg) & ~pg);
        unsigned long long a0 = vs > w0 ? vs : w0;
        unsigned long long a1 = ve < w1 ? ve : w1;
        if (a1 <= a0) continue;
        int prot = 0;
        if (pf & 4) prot |= 4;      /* PF_R -> PROT_READ  */
        if (pf & 2) prot |= 2;      /* PF_W -> PROT_WRITE */
        if (pf & 1) prot |= 1;      /* PF_X -> PROT_EXEC  */
        raw3(SYS_MPROTECT_N, (long) a0, (long) (a1 - a0), prot);
    }
}

VMPBOOT static void vmpDecryptText(void) {
    const volatile unsigned char *q = g_bootParam;
    if (q[0] != 'V' || q[1] != 'M' || q[2] != 'P' || q[3] != 'B') return;
    if (q[8] != 1) return;
    unsigned char key[32];
    unsigned long long fp = vmpFnv((const unsigned char *) (q + 44), 56);
    for (int i = 0; i < 32; i++) {
        unsigned char m = (unsigned char) ((fp >> ((i % 8) * 8)) & 0xFF) ^ (unsigned char) (i * 31);
        key[i] = (unsigned char) (q[12 + i] ^ m);
    }
    unsigned long long roV   = rd8(q + 44);
    unsigned long long roS   = rd8(q + 52);
    unsigned long long textV = rd8(q + 60);
    unsigned long long textS = rd8(q + 68);
    unsigned long long skipO = rd8(q + 76);
    unsigned long long skipL = rd8(q + 84);
    unsigned long long paramV = rd8(q + 92);
    unsigned long long base = (unsigned long long) (unsigned long) q - paramV;

    if (roS > 0) {
        unsigned char *r = (unsigned char *) (unsigned long) (base + roV);
        long pr = vmpProtect(base, base + roV, roS, 3 /*RW*/);
        vmpTrace(pr == 0 ? 'R' : 'r');
        if (pr != 0) { vmpTrace('p'); vmpMark('p'); }
        vmpXorRange(r, roS, 0, 0, key);
        vmpClearCache((void *) r, (unsigned long) roS);
        vmpRestoreSegs(base, base + roV, roS);       /* 按原始权限恢复 (不会误伤代码页) */
        vmpTrace('S');
        vmpClearCache((void *) r, (unsigned long) roS);
    }
    if (textS > 0) {
        unsigned char *t = (unsigned char *) (unsigned long) (base + textV);
        vmpTrace('T');
        long pt = vmpProtect(base, base + textV, textS, 7 /*RWX*/);
        vmpTrace(pt == 0 ? 'U' : 'u');
        if (pt != 0) { vmpTrace('u'); vmpMark('u'); }
        vmpXorRange(t, textS, skipO, skipL, key);
        /* 整段校验: FNV-1a(解密后 .text) 低 32 位必须等于参数块里的值 */
        {
            const volatile unsigned char *chk = g_bootParam + 100;
            unsigned int want = (unsigned int) chk[0] | ((unsigned int) chk[1] << 8) |
                                ((unsigned int) chk[2] << 16) | ((unsigned int) chk[3] << 24);
            unsigned int got = (unsigned int) (vmpFnv((const unsigned char *) t, (int) textS) & 0xFFFFFFFFULL);
            if (got != want) { vmpTrace('v'); vmpMark('v'); }
        }
        vmpTrace('V');
        /* 关键: 改完代码必须刷 I-cache/DCache, 否则 CPU 可能执行到旧行(密文) -> SIGILL/SIGSEGV */
        vmpClearCache((void *) t, (unsigned long) textS);
        vmpRestoreSegs(base, base + textV, textS);   /* 按原始权限恢复 (R-X) */
        vmpTrace('W');
    }
    for (int i = 0; i < 32; i++) key[i] = 0;
    for (int i = 0; i < 104; i++) ((volatile unsigned char *) g_bootParam)[i] = 0;
}

/* 真正的 JNI_OnLoad: 明文段, 先解密再跳 */
VMPBOOT JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    vmpDecryptText();
    return realOnLoad(vm, reserved);      /* 直接调用, 不经过函数指针 (避开 BTI 校验) */
}
