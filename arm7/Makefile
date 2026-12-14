# SPDX-License-Identifier: Apache-2.0
#
# Builds the ARM7 DSi Wi-Fi payload and boot stub for one game.
#
#   make -C arm7 GAME=CPUE SYMS=../build/CPUE/game_syms.h OUT=../build/CPUE
#
# game_syms.h is generated from the user's ROM by patch/locate_arm7.py.

PREFIX   ?= arm-none-eabi-
CC       := $(PREFIX)gcc
OBJCOPY  := $(PREFIX)objcopy
NM       := $(PREFIX)nm

GAME     ?= dummy
OUT      ?= ../build/$(GAME)
SYMS     ?= $(OUT)/game_syms.h

PAYLOAD_ADDR ?= 0x027C0000
PAYLOAD_MAX  ?= 0x18000

ARCH     := -mcpu=arm7tdmi -mthumb -mthumb-interwork
CFLAGS   := $(ARCH) -Os -g -std=gnu11 -ffreestanding -fno-common \
            -ffunction-sections -fdata-sections -fno-strict-aliasing \
            -Wall -Wextra -Werror -Wno-unused-parameter \
            -Isrc -Isrc/crypto -I$(dir $(SYMS))
ASFLAGS  := -mcpu=arm7tdmi -mthumb-interwork
LDFLAGS  := $(ARCH) -nostdlib -nostartfiles -Wl,--gc-sections \
            -Wl,--defsym=PAYLOAD_ADDR=$(PAYLOAD_ADDR) \
            -Wl,--defsym=PAYLOAD_MAX=$(PAYLOAD_MAX) \
            -Wl,-T,payload.ld -Wl,-Map,$(OUT)/payload.map

SRCS_C   := src/wm_twl.c src/wifi.c src/ath.c src/sdio.c src/eapol.c \
            src/apcfg.c src/libc_min.c src/crypto/sha1_md5.c \
            src/crypto/aes_rc4.c
SRCS_S   := src/irq.S

OBJS     := $(patsubst src/%.c,$(OUT)/obj/%.o,$(SRCS_C)) \
            $(patsubst src/%.S,$(OUT)/obj/%.o,$(SRCS_S))

.PHONY: all clean
all: $(OUT)/payload.bin $(OUT)/payload.syms $(OUT)/stub.bin

$(OUT)/obj/%.o: src/%.c $(SYMS) $(wildcard src/*.h src/crypto/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

# apcfg_load runs on the game's SPI thread (512-byte stack, from the NVRAM
# hooks): keep large buffers out of its frames.
$(OUT)/obj/apcfg.o: CFLAGS += -Wstack-usage=256

# PBKDF2 runs entirely in SHA-1: optimise the hash code for speed.
$(OUT)/obj/crypto/sha1_md5.o: CFLAGS := $(subst -Os,-O2,$(CFLAGS))

$(OUT)/obj/%.o: src/%.S
	@mkdir -p $(dir $@)
	$(CC) $(ASFLAGS) -c -o $@ $<

$(OUT)/payload.elf: $(OBJS) payload.ld
	$(CC) $(LDFLAGS) -o $@ $(OBJS) -lgcc

$(OUT)/payload.bin: $(OUT)/payload.elf
	$(OBJCOPY) -O binary -R .bss $< $@

# Symbol table consumed by patch/build.py (hook entry points etc.)
$(OUT)/payload.syms: $(OUT)/payload.elf
	$(NM) -n $< > $@

$(OUT)/stub.elf: stub/stub.S
	@mkdir -p $(OUT)
	$(CC) $(ASFLAGS) -nostdlib -Wl,-Ttext=0 -Wl,-e,stub_entry -o $@ $<

$(OUT)/stub.bin: $(OUT)/stub.elf
	$(OBJCOPY) -O binary $< $@

clean:
	rm -rf $(OUT)/obj $(OUT)/payload.* $(OUT)/stub.*
