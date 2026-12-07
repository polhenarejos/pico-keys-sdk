/*
 * This file is part of the Pico Keys SDK distribution (https://github.com/polhenarejos/pico-keys-sdk).
 * Copyright (c) 2022 Pol Henarejos.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

#include "picokeys.h"
#include "apdu.h"
#include "led/led.h"
#include "usb.h"
#include <stdio.h>
#ifdef ESP_PLATFORM
#include "compat/esp_compat.h"
#endif
#ifdef ENABLE_EMULATION
#include "emulation.h"
#endif
#ifdef USB_ITF_HID
extern bool is_nk;
#endif

uint8_t *rdata_gr = NULL;
uint16_t rdata_bk = 0x0;
static bool response_pending = false;
extern uint32_t timeout;
bool is_chaining = false;
#define APDU_CHAIN_DATA_SIZE 2038u
#define APDU_CHAIN_HEADER_SIZE 7u
#define APDU_STAGING_DATA_SIZE (USB_BUFFER_SIZE > APDU_CHAIN_DATA_SIZE ? USB_BUFFER_SIZE : APDU_CHAIN_DATA_SIZE)
uint8_t chain_buf[APDU_CHAIN_HEADER_SIZE + APDU_STAGING_DATA_SIZE];
uint8_t *chain_ptr = NULL;
static uint8_t chain_header[4];
static bool apdu_data_staged = false;

#define APDU_CHAIN_DATA (chain_buf + APDU_CHAIN_HEADER_SIZE)

struct apdu apdu;

typedef enum {
    APDU_CONTEXT_NONE,
    APDU_CONTEXT_CCID,
    APDU_CONTEXT_HID
} apdu_context_t;

static bool apdu_from_ccid = false;
static apdu_context_t active_apdu_context = APDU_CONTEXT_NONE;
static apdu_context_t last_apdu_context = APDU_CONTEXT_NONE;
/* Keep only the selected app identity; interface handoffs always reset its context. */
static app_t *ccid_app = NULL;

static void reset_apdu_context(void) {
    if (current_app && current_app->unload) {
        current_app->unload();
    }

    current_app = NULL;
    is_chaining = false;
    chain_ptr = NULL;
    memset(chain_buf, 0, sizeof(chain_buf));
    apdu_data_staged = false;
    response_pending = false;
    rdata_gr = NULL;
    rdata_bk = 0;
    apdu.header = NULL;
    apdu.data = NULL;
    apdu.nc = 0;
    apdu.ne = 0;
    apdu.rlen = 0;
    apdu.sw = 0;
}

static void switch_apdu_context(apdu_context_t context) {
    if (active_apdu_context == context) {
        return;
    }

    reset_apdu_context();
    active_apdu_context = context;
}

static void restore_ccid_app(void) {
#ifdef USB_ITF_HID
    is_nk = false;
#endif
    if (active_apdu_context == APDU_CONTEXT_CCID) {
        return;
    }

    switch_apdu_context(APDU_CONTEXT_CCID);
    if (ccid_app == NULL) {
        return;
    }

    current_app = ccid_app;
    if (current_app->select_aid(current_app, 1) == PICOKEYS_OK) {
        return;
    }

    if (current_app->unload) {
        current_app->unload();
    }
    current_app = NULL;
    active_apdu_context = APDU_CONTEXT_NONE;
}

int select_app_hid(const_byte_array_t aid) {
    switch_apdu_context(APDU_CONTEXT_HID);
    return select_app(aid);
}

static int process_apdu_selected(void);

int process_apdu(void) {
    bool from_ccid = apdu_from_ccid;
    last_apdu_context = from_ccid ? APDU_CONTEXT_CCID : APDU_CONTEXT_HID;
    if (from_ccid) {
        restore_ccid_app();
    }
    else {
        switch_apdu_context(APDU_CONTEXT_HID);
    }

    int result = process_apdu_selected();
    if (from_ccid) {
        if (current_app) {
            ccid_app = current_app;
            active_apdu_context = APDU_CONTEXT_CCID;
        }
    }
    apdu_from_ccid = false;
    return result;
}

static int process_apdu_selected(void) {
    bool is_select = INS(apdu) == 0xA4 && P1(apdu) == 0x04 && (P2(apdu) == 0x00 || P2(apdu) == 0x04);
    bool chain_assembled = false;
    int result;

    led_set_mode(MODE_PROCESSING);
    if (CLA(apdu) & 0x10) {
        size_t chain_used = 0;
        if (!is_chaining) {
            chain_ptr = APDU_CHAIN_DATA;
            chain_header[0] = CLA(apdu) & (uint8_t)~0x10;
            chain_header[1] = INS(apdu);
            chain_header[2] = P1(apdu);
            chain_header[3] = P2(apdu);
        }
        else if ((CLA(apdu) & (uint8_t)~0x10) != chain_header[0] || INS(apdu) != chain_header[1] || P1(apdu) != chain_header[2] || P2(apdu) != chain_header[3]) {
            memset(chain_buf, 0, sizeof(chain_buf));
            chain_ptr = NULL;
            is_chaining = false;
            return SW_LAST_CHAIN_EXPECTED();
        }
        chain_used = (size_t)(chain_ptr - APDU_CHAIN_DATA);
        if (chain_used + apdu.nc >= APDU_CHAIN_DATA_SIZE) {
            memset(chain_buf, 0, sizeof(chain_buf));
            chain_ptr = NULL;
            is_chaining = false;
            return SW_WRONG_LENGTH();
        }
        if (apdu.nc > 0) {
            memcpy(chain_ptr, apdu.data, apdu.nc);
        }
        chain_ptr += apdu.nc;
        is_chaining = true;
        return SW_OK();
    }
    else {
        if (is_chaining) {
            if (is_select || (CLA(apdu) & (uint8_t)~0x10) != chain_header[0] || INS(apdu) != chain_header[1] || P1(apdu) != chain_header[2] || P2(apdu) != chain_header[3]) {
                memset(chain_buf, 0, sizeof(chain_buf));
                chain_ptr = NULL;
                is_chaining = false;
                if (!is_select) {
                    return SW_LAST_CHAIN_EXPECTED();
                }
            }
        }
        if (is_chaining) {
            size_t chain_used = (size_t)(chain_ptr - APDU_CHAIN_DATA);
            if (chain_used + apdu.nc >= APDU_CHAIN_DATA_SIZE) {
                memset(chain_buf, 0, sizeof(chain_buf));
                chain_ptr = NULL;
                is_chaining = false;
                return SW_WRONG_LENGTH();
            }

            size_t header_size = (size_t)(apdu.data - apdu.header);
            if (header_size > APDU_CHAIN_HEADER_SIZE) {
                memset(chain_buf, 0, sizeof(chain_buf));
                chain_ptr = NULL;
                is_chaining = false;
                return SW_WRONG_LENGTH();
            }
            memcpy(APDU_CHAIN_DATA - header_size, apdu.header, header_size);
            if (apdu.nc > 0) {
                memcpy(chain_ptr, apdu.data, apdu.nc);
            }
            apdu.header = APDU_CHAIN_DATA - header_size;
            apdu.data = APDU_CHAIN_DATA;
            apdu.nc += (uint32_t)chain_used;
            chain_ptr = NULL;
            is_chaining = false;
            chain_assembled = true;
        }
    }
    if (!(CLA(apdu) & 0x10) && (CLA(apdu) & 0x0C) && (!current_app || !current_app->supports_secure_messaging)) {
        result = SW_CLA_NOT_SUPPORTED();
    }
    else if (INS(apdu) == 0xA4 && P1(apdu) == 0x04 && (P2(apdu) == 0x00 || P2(apdu) == 0x4)) { //select by AID
        int select_result;
        if (apdu_from_ccid) {
            select_result = select_app(CONST_BYTE_ARRAY(apdu.data, apdu.nc));
        }
        else {
            select_result = select_app_hid(CONST_BYTE_ARRAY(apdu.data, apdu.nc));
        }
        if (select_result == PICOKEYS_OK) {
            result = SW_OK();
        }
        else {
            result = SW_FILE_NOT_FOUND();
        }
    }
    else if (current_app && current_app->process_apdu) {
        result = current_app->process_apdu();
    }
    else {
        result = SW_FILE_NOT_FOUND();
    }

    if (chain_assembled || apdu_data_staged) {
        memset(chain_buf, 0, sizeof(chain_buf));
        apdu_data_staged = false;
    }
    return result;
}

static uint16_t apdu_process_internal(uint8_t itf, const_byte_array_t buffer, bool stage_data) {
    uint32_t expected_size;
    uint16_t buffer_size = 0;

    apdu_data_staged = false;
    if (buffer.len < 4 || buffer.len > UINT16_MAX || buffer.data == NULL) {
        return 0;
    }
    buffer_size = (uint16_t)buffer.len;
    apdu.header = (uint8_t *)buffer.data;
    apdu.nc = apdu.ne = 0;
    if (buffer_size == 4) {
        apdu.nc = apdu.ne = 0;
        apdu.data = apdu.header + 4;
        if (apdu.ne == 0) {
            apdu.ne = 256;
        }
    }
    else if (buffer_size == 5) {
        apdu.nc = 0;
        apdu.data = apdu.header + 5;
        apdu.ne = apdu.header[4];
        if (apdu.ne == 0) {
            apdu.ne = 256;
        }
    }
    else if (apdu.header[4] == 0x0 && buffer_size >= 7) {
        if (buffer_size == 7) {
            apdu.data = apdu.header + 7;
            apdu.ne = get_uint16_be(apdu.header + 5);
            if (apdu.ne == 0) {
                apdu.ne = 65536;
            }
        }
        else {
            apdu.ne = 0;
            apdu.nc = get_uint16_be(apdu.header + 5);
            apdu.data = apdu.header + 7;
            expected_size = apdu.nc + 7;
            if (buffer_size != expected_size && buffer_size != expected_size + 2) {
                return 0;
            }
            if (buffer_size == expected_size + 2) {
                apdu.ne = get_uint16_be(apdu.header + buffer_size - 2);
                if (apdu.ne == 0) {
                    apdu.ne = 65536;
                }
            }
        }
    }
    else {
        apdu.nc = apdu.header[4];
        apdu.data = apdu.header + 5;
        apdu.ne = 0;
        expected_size = apdu.nc + 5;
        if (buffer_size != expected_size && buffer_size != expected_size + 1) {
            return 0;
        }
        if (buffer_size == expected_size + 1) {
            apdu.ne = apdu.header[buffer_size - 1];
            if (apdu.ne == 0) {
                apdu.ne = 256;
            }
        }
    }
    if (stage_data && !(CLA(apdu) & 0x10) && !is_chaining) {
        if (apdu.nc > APDU_STAGING_DATA_SIZE) {
            return 0;
        }
        size_t header_size = (size_t)(apdu.data - apdu.header);
        if (header_size > APDU_CHAIN_HEADER_SIZE) {
            return 0;
        }
        memcpy(APDU_CHAIN_DATA - header_size, apdu.header, header_size);
        if (apdu.nc > 0) {
            memcpy(APDU_CHAIN_DATA, apdu.data, apdu.nc);
        }
        apdu.header = APDU_CHAIN_DATA - header_size;
        apdu.data = APDU_CHAIN_DATA;
        apdu_data_staged = true;
    }
    //printf("apdu.nc %u, apdu.ne %u\n",apdu.nc,apdu.ne);
    if (apdu.header[1] == 0xc0) {
        //printf("apdu.ne %u, apdu.rlen %d, bk %x\n",apdu.ne,apdu.rlen,rdata_bk);
        if (!response_pending || !rdata_gr) {
            rdata_gr = apdu.rdata;
            return 1;
        }
        timeout_stop();
        rdata_gr[0] = rdata_bk >> 8;
        rdata_gr[1] = rdata_bk & 0xff;
        if (apdu.rlen <= apdu.ne) {
#ifndef ENABLE_EMULATION
#ifdef USB_ITF_HID
            if (itf == ITF_HID_CTAP) {
                driver_exec_finished_cont_hid(itf, apdu.rlen + 2, (uint16_t)(rdata_gr - apdu.rdata));
            }
#endif
#ifdef USB_ITF_CCID
            if (itf == ITF_SC_CCID || itf == ITF_SC_WCID) {
                driver_exec_finished_cont_ccid(itf, apdu.rlen + 2, (uint16_t)(rdata_gr - apdu.rdata));
            }
#endif
#else
            driver_exec_finished_cont_emul(itf, apdu.rlen + 2, (uint16_t)(rdata_gr - apdu.rdata));
#endif
            //Prepare next RAPDU
            apdu.sw = 0;
            apdu.rlen = 0;
            rdata_gr = apdu.rdata;
            response_pending = false;
        }
        else {
            rdata_gr += apdu.ne;
            rdata_bk = (rdata_gr[0] << 8) | rdata_gr[1];
            rdata_gr[0] = 0x61;
            if (apdu.rlen - apdu.ne >= 256) {
                rdata_gr[1] = 0;
            }
            else {
                rdata_gr[1] = (uint8_t)(apdu.rlen - apdu.ne);
            }
#ifndef ENABLE_EMULATION
#ifdef USB_ITF_HID
            if (itf == ITF_HID_CTAP) {
                driver_exec_finished_cont_hid(itf, (uint16_t)(apdu.ne + 2), (uint16_t)(rdata_gr - apdu.ne - apdu.rdata));
            }
#endif
#ifdef USB_ITF_CCID
            if (itf == ITF_SC_CCID || itf == ITF_SC_WCID) {
                driver_exec_finished_cont_ccid(itf, (uint16_t)(apdu.ne + 2), (uint16_t)(rdata_gr - apdu.ne - apdu.rdata));
            }
#endif
#else
            driver_exec_finished_cont_emul(itf, (uint16_t)(apdu.ne + 2), (uint16_t)(rdata_gr - apdu.ne - apdu.rdata));
#endif
            apdu.rlen -= (uint16_t)apdu.ne;
            response_pending = true;
        }
    }
    else {
        apdu.sw = 0;
        apdu.rlen = 0;
        rdata_gr = apdu.rdata;
        response_pending = false;
        return 1;
    }
    if (apdu_data_staged) {
        memset(chain_buf, 0, sizeof(chain_buf));
        apdu_data_staged = false;
    }
    return 0;
}

uint16_t apdu_process(uint8_t itf, const_byte_array_t buffer) {
    apdu_from_ccid = false;
    switch_apdu_context(APDU_CONTEXT_HID);
    return apdu_process_internal(itf, buffer, false);
}

uint16_t apdu_process_ccid(uint8_t itf, const_byte_array_t buffer) {
    apdu_from_ccid = true;
    restore_ccid_app();
    return apdu_process_internal(itf, buffer, true);
}

uint16_t set_res_sw(uint8_t sw1, uint8_t sw2) {
    apdu.sw = make_uint16_be(sw1, sw2);
    if (sw1 != 0x90 && sw1 != 0x61) {
        res_APDU_size = 0;
    }
    return make_uint16_be(sw1, sw2);
}

void *apdu_thread(void *arg) {
    (void)arg;
    card_init_core1();
    while (1) {
        uint32_t m = 0;
        queue_remove_blocking(&usb_to_card_q, &m);
        uint32_t flag = m + 1;
        if (m == EV_EXIT) {
            break;
        }
        if (m != EV_CMD_AVAILABLE) {
            queue_add_blocking(&card_to_usb_q, &flag);
        }

        if (m == EV_VERIFY_CMD_AVAILABLE || m == EV_MODIFY_CMD_AVAILABLE) {
            set_res_sw(0x6f, 0x00);
            goto done;
        }
        else if (m == EV_EXIT) {
            break;
        }

        process_apdu();

done:   ;
        apdu_finish();

        finished_data_size = apdu_next();
        flag = EV_EXEC_FINISHED;
        queue_add_blocking(&card_to_usb_q, &flag);
#ifdef ESP_PLATFORM
        vTaskDelay(pdMS_TO_TICKS(10));
#endif
    }
    //printf("EXIT !!!!!!\n");
    if (last_apdu_context != APDU_CONTEXT_NONE && active_apdu_context == last_apdu_context) {
        reset_apdu_context();
        active_apdu_context = APDU_CONTEXT_NONE;
    }
    apdu_from_ccid = false;
    uint32_t exit_flag = EV_EXIT + 1;
    queue_add_blocking(&card_to_usb_q, &exit_flag);
    return NULL;
}

void apdu_finish(void) {
    put_uint16_be(apdu.sw, apdu.rdata + apdu.rlen);
    // timeout_stop();
#ifndef ENABLE_EMULATION
    /* It was fixed in the USB handling. Keep it just in case */
    //if ((apdu.rlen + 2 + 10) % 64 == 0) {     // FIX for strange behaviour with PSCS and multiple of 64
    //    apdu.ne = apdu.rlen - 2;
    //}
#endif
}

uint16_t apdu_next(void) {
    if (apdu.sw != 0) {
        if (apdu.rlen <= apdu.ne) {
            response_pending = false;
            return apdu.rlen + 2;
        }
        else {
            rdata_gr = apdu.rdata + apdu.ne;
            rdata_bk = (rdata_gr[0] << 8) | rdata_gr[1];
            rdata_gr[0] = 0x61;
            if (apdu.rlen - apdu.ne >= 256) {
                rdata_gr[1] = 0;
            }
            else {
                rdata_gr[1] = (uint8_t)(apdu.rlen - apdu.ne);
            }
            apdu.rlen -= (uint16_t)apdu.ne;
            response_pending = true;
        }
        return (uint16_t)(apdu.ne + 2);
    }
    response_pending = false;
    return 0;
}

uint16_t apdu_limit_response(uint16_t size_next, uint16_t max_size) {
    if (apdu.sw == 0 || max_size < 2 || size_next <= max_size) {
        return size_next;
    }

    uint16_t ne = (uint16_t)(max_size - 2);
    if (apdu.rlen <= ne) {
        return size_next;
    }

    rdata_gr = apdu.rdata + ne;
    rdata_bk = (rdata_gr[0] << 8) | rdata_gr[1];
    rdata_gr[0] = 0x61;
    if (apdu.rlen - ne >= 256) {
        rdata_gr[1] = 0;
    }
    else {
        rdata_gr[1] = (uint8_t)(apdu.rlen - ne);
    }
    apdu.rlen -= ne;
    response_pending = true;
    return max_size;
}

int bulk_cmd(int (*cmd)(void)) {
    uint8_t *p = apdu.data;
    uint8_t *rapdu = apdu.rdata;
    uint16_t rapdu_size = 0;
    uint8_t *top = apdu.data + apdu.nc;
    while (p < top) {
        P1(apdu) = p[0];
        P2(apdu) = p[1];
        apdu.nc = p[2];
        apdu.data = p + 3;
        *apdu.rdata++ = p[0];
        *apdu.rdata++ = p[1];
        *apdu.rdata++ = 0;
        *apdu.rdata++ = 0;
        apdu.rlen = 0;
        cmd();
        put_uint16_be(apdu.rlen, apdu.rdata - 2);
        put_uint16_be(apdu.sw, apdu.rdata + apdu.rlen);
        rapdu_size += 4 + apdu.rlen + 2;
        apdu.rdata += apdu.rlen + 2;
        p += 3 + apdu.nc;
    }
    apdu.rlen = rapdu_size;
    apdu.rdata = rapdu;
    return SW_OK();
}
