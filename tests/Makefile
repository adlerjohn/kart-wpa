# Host-side unit tests (run on the build machine, not on the DS).

CC      ?= cc
CFLAGS  ?= -O2 -g -Wall -Wextra -Werror -std=c11 -fsanitize=address,undefined
SRC     := ../arm7/src
INC     := -I$(SRC) -I$(SRC)/crypto -Ihost

CRYPTO  := $(SRC)/crypto/sha1_md5.c $(SRC)/crypto/aes_rc4.c

TESTS   := test_crypto test_eapol test_apcfg test_sdio

.PHONY: all run clean
all: $(TESTS)

test_crypto: test_crypto.c $(CRYPTO)
	$(CC) $(CFLAGS) $(INC) -o $@ $^

test_eapol: test_eapol.c $(SRC)/eapol.c $(CRYPTO)
	$(CC) $(CFLAGS) $(INC) -DHOST_TEST -o $@ $^

test_apcfg: test_apcfg.c $(SRC)/apcfg.c
	$(CC) $(CFLAGS) $(INC) -DHOST_TEST -o $@ $^

test_sdio: test_sdio.c $(SRC)/sdio.c $(SRC)/ath.c
	$(CC) $(CFLAGS) -D_GNU_SOURCE $(INC) -DHOST_TEST -o $@ $^

run: all
	@set -e; for t in $(TESTS); do echo "== $$t"; ./$$t; done

clean:
	rm -f $(TESTS)
