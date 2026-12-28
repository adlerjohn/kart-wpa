// SPDX-License-Identifier: MIT AND Apache-2.0
//
// Atheros AR600x (DSi/3DS wifi module) access over SDIO: mailbox transport,
// BMI firmware start and HTC service setup. Higher level WMI handling lives
// in wifi.c.

#ifndef KARTWPA_ATH_H
#define KARTWPA_ATH_H

#include "hw.h"

#define MBOXPKT_HTC    0
#define MBOXPKT_WMI    1
#define MBOXPKT_DATA   2

#define MBOXPKT_NOACK  0
#define MBOXPKT_REQACK 1

// Driver status for debugging on a console. It sits at the very start of the
// payload (0x027C0000), where nds-bootstrap's in-game RAM viewer can show it;
// see "Diagnosing a failure on a console" in docs/DESIGN.md.
enum
{
    ATH_STAGE_NONE = 0,   // DSi Wi-Fi not used yet
    ATH_STAGE_SDIO,       // bringing up the SDIO card
    ATH_STAGE_BOOTLOADER, // talking to the module's boot loader
    ATH_STAGE_FIRMWARE,   // waiting for the restarted firmware
    ATH_STAGE_HANDSHAKE,  // HTC/WMI handshake
    ATH_STAGE_READY,      // up; scans and connections can run
};

typedef struct
{
    char magic[4];   // +00 "KWPA"
    u8 version;      // +04 layout version, 1
    u8 stage;        // +05 ATH_STAGE_* reached by the last start
    s8 result;       // +06 0, or the error that ended the last start
    u8 starts;       // +07 number of starts
    u32 chip_id;     // +08
    u32 fw_state;    // +0C 1 if the firmware was running before the restart
    u32 errors;      // +10 failed SDIO commands
    u32 timeouts;    // +14 ... of which the controller never finished
    u16 err_cmd;     // +18 last failed command: TMIO command word,
    u16 err_stat0;   // +1A SDIO_IRQ_STAT0 and
    u16 err_stat1;   // +1C SDIO_IRQ_STAT1 at its end,
    u16 pad;
    u32 err_arg;     // +20 and its argument
} ath_diag_t;

extern ath_diag_t ath_diag;

// Power the module up in DSi (Atheros) mode, initialise SDIO and restart the
// already-loaded firmware. The HTC handshake then runs from ath_poll().
// Returns 0 on success.
int ath_init(void);

// True once the card has stopped answering (until the next ath_init()).
bool ath_failed(void);

// Stop receiving and switch the radio path back to the old NDS wifi.
void ath_shutdown(void);

// Process all pending packets from the card (non-blocking).
void ath_poll(void);

// Send a WMI command (`data` excludes the 2-byte command id).
void ath_wmi_send(u16 cmd, const void *data, u16 len);

// Set the value of the 16-bit "unknown" mailbox header field used for the
// following WMI commands (0x2008 for the first SYNCHRONIZE before connect).
void ath_wmi_set_hdr(u16 v);

// Send a data packet (802.3-style header as built by wifi.c).
void ath_data_send(const u8 *pkt, u16 len, u16 hdr);

// Callbacks implemented by wifi.c
void wifi_on_wmi_event(u16 id, const u8 *data, u32 len);
void wifi_on_data(const u8 *pkt, u32 len);

// Card information
u32 ath_chip_id(void);
u32 ath_host_interest(void);
u32 ath_read_intern(u32 addr);
void ath_write_intern(u32 addr, u32 val);

#endif // KARTWPA_ATH_H
