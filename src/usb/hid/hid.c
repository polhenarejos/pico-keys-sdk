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

#include <stdio.h>
#include "picokeys.h"
#include "serial.h"
#include "pico_time.h"
#ifndef ENABLE_EMULATION
#include "tusb.h"
#else
#include "emulation.h"
#endif
#include "ctap_hid.h"
#include "picokeys_version.h"
#include "apdu.h"
#include "usb.h"
#include "button.h"

extern void init_fido(void);
bool is_nk = false;
uint8_t (*get_version_major)(void) = NULL;
uint8_t (*get_version_minor)(void) = NULL;

#define CTAPHID_KEEPALIVE_CANCEL_STATUS 0x2D

static usb_buffer_t *hid_tx = NULL;
static queue_t hid_rx;
#ifdef ESP_PLATFORM
static queue_t hid_tx_complete;
#endif
static queue_t control_replies;
static CTAPHID_FRAME request_frame;
static CTAPHID_FRAME resync_request;
static bool cancel_requested;
static bool control_reply_in_flight;

PACK(
typedef struct msg_packet {
    uint16_t len;
    uint16_t current_len;
    uint8_t data[CTAP_MAX_PACKET_SIZE];
}) msg_packet_t;

msg_packet_t msg_packet = { 0 };

static uint16_t *send_buffer_size = NULL;
static write_status_t *last_write_result = NULL;

CTAPHID_FRAME *ctap_req = &request_frame, *ctap_resp = NULL;
static void send_keepalive(void);
int driver_write_hid(uint8_t itf, const_byte_array_t buffer);
static int driver_process_usb_nopacket_hid(void);
void hid_init(void);
void hid_task(void);
#ifdef ENABLE_EMULATION
uint16_t tud_hid_get_report_cb(uint8_t itf, uint8_t report_id, hid_report_type_t report_type, uint8_t *buffer, uint16_t reqlen);
void tud_hid_set_report_cb(uint8_t itf, uint8_t report_id, hid_report_type_t report_type, uint8_t const *buffer, uint16_t bufsize);
#endif

void hid_init(void) {
    if (ITF_HID_TOTAL == 0) {
        return;
    }
    if (send_buffer_size == NULL) {
        send_buffer_size = (uint16_t *)calloc(ITF_HID_TOTAL, sizeof(uint16_t));
    }
    if (last_write_result == NULL) {
        last_write_result = (write_status_t *)calloc(ITF_HID_TOTAL, sizeof(write_status_t));
    }
    if (hid_tx == NULL) {
        hid_tx = (usb_buffer_t *)calloc(ITF_HID_TOTAL, sizeof(usb_buffer_t));
        queue_init(&hid_rx, sizeof(CTAPHID_FRAME), 16);
#ifdef ESP_PLATFORM
        queue_init(&hid_tx_complete, sizeof(CTAPHID_FRAME), 1);
#endif
        queue_init(&control_replies, sizeof(CTAPHID_FRAME), 16);
    }
}

int driver_init_hid(void) {
#ifndef ENABLE_EMULATION
    static bool _init = false;
    if (_init == false) {
#if defined(ESP_PLATFORM)
        const tusb_rhport_init_t rh_init = {
            .role = TUSB_ROLE_DEVICE,
            .speed = TUSB_SPEED_AUTO,
        };

        tusb_init(BOARD_TUD_RHPORT, &rh_init);
#else
        tud_init(BOARD_TUD_RHPORT);
#endif
        _init = true;
    }
#endif
    apdu.header = ctap_req->init.data;

    ctap_resp = (CTAPHID_FRAME *) (hid_tx[ITF_HID_CTAP].buffer);
    apdu.rdata = ctap_resp->init.data;
    memset(ctap_resp, 0, sizeof(CTAPHID_FRAME));

    usb_set_timeout_counter(ITF_HID, 200);

    is_nk = false;

    hid_tx[ITF_HID_CTAP].w_ptr = hid_tx[ITF_HID_CTAP].r_ptr = 0;
    send_buffer_size[ITF_HID_CTAP] = 0;
    return 0;
}

//--------------------------------------------------------------------+
// USB HID
//--------------------------------------------------------------------+

uint16_t (*hid_get_report_cb)(uint8_t, uint8_t, hid_report_type_t, uint8_t *, uint16_t) = NULL;
// Invoked when received GET_REPORT control request
// Application must fill buffer report's content and return its length.
// Return zero will cause the stack to STALL request

uint16_t tud_hid_get_report_cb(uint8_t itf, uint8_t report_id, hid_report_type_t report_type, uint8_t *buffer, uint16_t reqlen) {
    // TODO not Implemented
    (void) itf;
    (void) report_id;
    (void) report_type;
    printf("get_report %d %d %d\n", itf, report_id, report_type);
    memset(buffer, 0, reqlen);
    DEBUG_PAYLOAD(buffer, reqlen);
    if (hid_get_report_cb) {
        uint16_t report_size = hid_get_report_cb(itf, report_id, report_type, buffer, reqlen);
        return report_size <= reqlen ? report_size : 0;
    }
    return reqlen;
}

static uint32_t hid_write_offset(uint16_t size, uint16_t offset) {
    if (hid_tx[ITF_HID_CTAP].buffer[offset] != 0x81) {
        DEBUG_PAYLOAD(&hid_tx[ITF_HID_CTAP].buffer[offset], size);
    }
    hid_tx[ITF_HID_CTAP].w_ptr += size + offset;
    hid_tx[ITF_HID_CTAP].r_ptr += offset;
    return size;
}

static uint32_t hid_write(uint16_t size) {
    return hid_write_offset(size, 0);
}

#ifndef ENABLE_EMULATION
static uint8_t keyboard_buffer[256];
static uint8_t keyboard_buffer_len = 0;
static const uint8_t conv_table[128][2] =  { HID_ASCII_TO_KEYCODE };
static uint8_t keyboard_w = 0;
static bool sent_key = false;
static bool keyboard_encode = false;

void add_keyboard_buffer(const_byte_array_t data, bool encode) {
    keyboard_buffer_len = (uint8_t)MIN(sizeof(keyboard_buffer), data.len);
    memcpy(keyboard_buffer, data.data, keyboard_buffer_len);
    keyboard_encode = encode;
}

void append_keyboard_buffer(const_byte_array_t data) {
    if (keyboard_buffer_len + data.len < sizeof(keyboard_buffer)) {
        memcpy(keyboard_buffer + keyboard_buffer_len, data.data, MIN(sizeof(keyboard_buffer) - keyboard_buffer_len, data.len));
        keyboard_buffer_len += (uint8_t)MIN(sizeof(keyboard_buffer) - keyboard_buffer_len, data.len);
    }
}

static void send_hid_report(uint8_t report_id) {
    if (!tud_hid_ready()) {
        return;
    }

    switch (report_id) {
        case REPORT_ID_KEYBOARD: {
            if (keyboard_w < keyboard_buffer_len) {
                if (sent_key == false) {
                    uint8_t keycode[6] = { 0 };
                    uint8_t modifier = 0;
                    uint8_t chr = keyboard_buffer[keyboard_w];
                    if (keyboard_encode) {
                        if (conv_table[chr][0]) {
                            modifier = KEYBOARD_MODIFIER_LEFTSHIFT;
                        }
                        keycode[0] = conv_table[chr][1];
                    }
                    else {
                        if (chr & 0x80) {
                            modifier = KEYBOARD_MODIFIER_LEFTSHIFT;
                        }
                        keycode[0] = chr & 0x7f;
                    }
                    if (tud_hid_n_keyboard_report(ITF_HID_KB, REPORT_ID_KEYBOARD, modifier, keycode) == true) {
                        sent_key = true;
                    }
                }
                else {
                    if (tud_hid_n_keyboard_report(ITF_HID_KB, REPORT_ID_KEYBOARD, 0, NULL) == true) {
                        keyboard_w++;
                        sent_key = false;

                    }
                }
            }
            else if (keyboard_w == keyboard_buffer_len && keyboard_buffer_len > 0) {
                keyboard_w = keyboard_buffer_len = 0;
            }
        }
        break;

        default: break;
    }
}
#endif

static void hid_report_complete(const CTAPHID_FRAME *req) {
    uint8_t itf = ITF_HID_CTAP;
    if (last_write_result[itf] != WRITE_PENDING) {
        return;
    }
    last_write_result[itf] = WRITE_SUCCESS;
    if (control_reply_in_flight) {
        control_reply_in_flight = false;
        return;
    }

    bool first = FRAME_TYPE(req) == TYPE_INIT;
    if (first && req->init.cmd == CTAPHID_KEEPALIVE) {
        return;
    }

    send_buffer_size[itf] -= MIN(first ? 57 : 59, send_buffer_size[itf]);
    if (send_buffer_size[itf] > 0) {
        ctap_resp = (CTAPHID_FRAME *)((uint8_t *)ctap_resp + 59);
        ctap_resp->cid = req->cid;
        ctap_resp->cont.seq = first ? 0 : FRAME_SEQ(req) + 1;
        hid_tx[itf].r_ptr += 59;
    }
    else {
        hid_tx[itf].r_ptr += HID_RPT_SIZE;
    }
    if (hid_tx[itf].r_ptr >= hid_tx[itf].w_ptr) {
        hid_tx[itf].r_ptr = hid_tx[itf].w_ptr = 0;
    }
}

void tud_hid_report_complete_cb(uint8_t instance, uint8_t const *report, uint16_t len) {
    if (instance == ITF_HID_CTAP && len == HID_RPT_SIZE) {
#ifdef ESP_PLATFORM
        queue_try_add(&hid_tx_complete, report);
#else
        hid_report_complete((const CTAPHID_FRAME *)report);
#endif
    }
}

int driver_write_hid(uint8_t itf, const_byte_array_t buffer) {
    if ((!buffer.data && buffer.len > 0) || buffer.len > UINT16_MAX) {
        return 0;
    }
    uint16_t buffer_len = (uint16_t)buffer.len;
    if (last_write_result[itf] == WRITE_PENDING) {
        return 0;
    }
    last_write_result[itf] = WRITE_PENDING;
    if (!tud_hid_n_report(itf, 0, buffer.data, buffer_len)) {
        last_write_result[itf] = WRITE_FAILED;
        return 0;
    }
#ifdef ENABLE_EMULATION
    tud_hid_report_complete_cb(ITF_HID_CTAP, buffer.data, buffer_len);
#endif
    return buffer_len > 64 ? 64 : buffer_len;
}

int (*hid_set_report_cb)(uint8_t, uint8_t, hid_report_type_t, uint8_t const *, uint16_t) = NULL;
// Invoked when received SET_REPORT control request or
// received data on OUT endpoint ( Report ID = 0, Type = 0 )

void tud_hid_set_report_cb(uint8_t itf, uint8_t report_id, hid_report_type_t report_type, uint8_t const *buffer, uint16_t bufsize) {
    // This example doesn't use multiple report and report ID
    (void) itf;
    (void) report_id;
    (void) report_type;
    printf("set_report %d %d %d\n", itf, report_id, report_type);
    if (!hid_set_report_cb || hid_set_report_cb(itf, report_id, report_type, buffer, bufsize) == 0) {
        //usb_rx(itf, buffer, bufsize);
        if (itf == ITF_HID_CTAP) {
            if (bufsize != HID_RPT_SIZE) {
                return;
            }
            queue_try_add(&hid_rx, buffer);
        }
    }
}

static uint32_t last_packet_time = 0;
int ctap_error(uint8_t error) {
    memset((uint8_t *)ctap_resp, 0, sizeof(CTAPHID_FRAME));
    ctap_resp->cid = ctap_req->cid;
    ctap_resp->init.cmd = CTAPHID_ERROR;
    ctap_resp->init.bcntl = 1;
    ctap_resp->init.data[0] = error;
    hid_write(64);
    last_packet_time = 0;
    msg_packet.len = msg_packet.current_len = 0;
    return 0;
}

uint8_t last_cmd = 0;
uint8_t last_seq = 0;
uint32_t lock = 0;
uint32_t lock_cid = 0;
static uint32_t next_cid = 1;

static uint32_t allocate_cid(void) {
    uint32_t cid;
    do {
        cid = next_cid++;
        if (next_cid == 0 || next_cid == CID_BROADCAST) {
            next_cid = 1;
        }
    } while (cid == 0 || cid == CID_BROADCAST);
    return cid;
}

uint8_t thread_type = 0; //1 is APDU, 2 is CBOR
extern int cbor_process(uint8_t last_cmd, const uint8_t *data, size_t len);
static uint32_t last_keepalive_time = 0;

int driver_process_usb_nopacket_hid(void) {
    if (last_packet_time > 0 && board_millis() - last_packet_time > 500) {
        ctap_error(CTAP1_ERR_MSG_TIMEOUT);
    }
    return 0;
}

extern const uint8_t fido_aid[], u2f_aid[], oath_aid[];
extern void *cbor_thread(void *);

uint16_t *get_send_buffer_size(uint8_t itf) {
    return &send_buffer_size[itf];
}

static void queue_hid_error(uint32_t cid, uint8_t error) {
    CTAPHID_FRAME reply = { 0 };
    reply.cid = cid;
    reply.init.cmd = CTAPHID_ERROR;
    reply.init.bcntl = 1;
    reply.init.data[0] = error;
    queue_try_add(&control_replies, &reply);
}

static void format_init_reply(const CTAPHID_FRAME *request, CTAPHID_FRAME *reply) {
    CTAPHID_INIT_RESP *resp = (CTAPHID_INIT_RESP *)reply->init.data;
    memcpy(resp->nonce, request->init.data, sizeof(resp->nonce));
    resp->cid = request->cid == CID_BROADCAST ? allocate_cid() : request->cid;
    resp->versionInterface = CTAPHID_IF_VERSION;
    resp->versionMajor = get_version_major ? get_version_major() : PICOKEYS_SDK_VERSION_MAJOR;
    resp->versionMinor = get_version_minor ? get_version_minor() : PICOKEYS_SDK_VERSION_MINOR;
    resp->capFlags = CAPFLAG_WINK | CAPFLAG_CBOR;
    reply->cid = request->cid;
    reply->init.cmd = CTAPHID_INIT;
    reply->init.bcntl = 17;
}

static bool hid_response_pending(void) {
    return hid_tx[ITF_HID_CTAP].w_ptr > 0 ||
           (last_write_result[ITF_HID_CTAP] == WRITE_PENDING && !control_reply_in_flight);
}

static bool accept_hid_request(const CTAPHID_FRAME *incoming) {
    bool first = FRAME_TYPE(incoming) == TYPE_INIT;
    bool init = first && incoming->init.cmd == CTAPHID_INIT;
    bool executing = card_is_busy(ITF_HID);
    bool sending = hid_response_pending();
    bool active = msg_packet.len > 0 || executing || sending;

    if (first && incoming->init.cmd == CTAPHID_CANCEL) {
        if (executing && incoming->cid == ctap_req->cid && last_cmd == CTAPHID_CBOR && MSG_LEN(incoming) == 0) {
            cancel_requested = true;
            cancel_button = true;
        }
        return false;
    }
    if (incoming->cid == 0 || (incoming->cid == CID_BROADCAST && !init)) {
        queue_hid_error(incoming->cid, CTAP1_ERR_INVALID_CHANNEL);
        return false;
    }
    if (init && MSG_LEN(incoming) != sizeof(CTAPHID_INIT_REQ)) {
        queue_hid_error(incoming->cid, CTAP1_ERR_INVALID_LEN);
        return false;
    }
    if (init && incoming->cid == CID_BROADCAST && (active || is_busy())) {
        // Channel allocation can proceed without touching the current transaction.
        CTAPHID_FRAME reply = { 0 };
        format_init_reply(incoming, &reply);
        queue_try_add(&control_replies, &reply);
        return false;
    }
    if ((active && incoming->cid != ctap_req->cid) || (!executing && is_busy()) ||
        (board_millis() < lock && incoming->cid != lock_cid && incoming->cid != CID_BROADCAST)) {
        if (first) {
            queue_hid_error(incoming->cid, CTAP1_ERR_CHANNEL_BUSY);
        }
        return false;
    }
    if (executing || sending) {
        if (init) {
            resync_request = *incoming;
            if (executing && last_cmd == CTAPHID_CBOR) {
                cancel_requested = true;
                cancel_button = true;
            }
        }
        else if (first) {
            queue_hid_error(incoming->cid, CTAP1_ERR_CHANNEL_BUSY);
        }
        return false;
    }
    if (!first && msg_packet.len == 0) {
        return false;
    }

    return true;
}

static void driver_process_usb_packet_hid(const CTAPHID_FRAME *incoming) {
    if (accept_hid_request(incoming)) {
        int apdu_sent = 0;
        request_frame = *incoming;
        driver_init_hid();
        last_packet_time = board_millis();
        DEBUG_PAYLOAD((uint8_t *)ctap_req, HID_RPT_SIZE);
        bool init = FRAME_TYPE(ctap_req) == TYPE_INIT && ctap_req->init.cmd == CTAPHID_INIT;
        if (FRAME_TYPE(ctap_req) == TYPE_INIT) {
            if (MSG_LEN(ctap_req) > CTAP_MAX_PACKET_SIZE) {
                ctap_error(CTAP1_ERR_INVALID_LEN);
                return;
            }
            if (msg_packet.len > 0 && !init) {
                ctap_error(CTAP1_ERR_INVALID_SEQ);
                return;
            }
            printf("command %x\n", FRAME_CMD(ctap_req));
            printf("len %d\n", MSG_LEN(ctap_req));
            msg_packet.len = msg_packet.current_len = 0;
            if (MSG_LEN(ctap_req) > 64 - 7) {
                msg_packet.len = MSG_LEN(ctap_req);
                memcpy(msg_packet.data + msg_packet.current_len, ctap_req->init.data, 64 - 7);
                msg_packet.current_len += 64 - 7;
            }
            last_cmd = ctap_req->init.cmd;
            last_seq = 0;
        }
        else {
            if (last_seq != ctap_req->cont.seq) {
                ctap_error(CTAP1_ERR_INVALID_SEQ);
                return;
            }
            size_t chunk_len = MIN(64 - 5, msg_packet.len - msg_packet.current_len);
            memcpy(msg_packet.data + msg_packet.current_len, ctap_req->cont.data, chunk_len);
            msg_packet.current_len += chunk_len;
            last_seq++;
        }
        if (init) {
            card_exit();
            timeout_stop();
            init_fido();
            format_init_reply(ctap_req, ctap_resp);
            hid_write(64);
            msg_packet.len = msg_packet.current_len = 0;
            last_packet_time = 0;
        }
        else if (ctap_req->init.cmd == CTAPHID_WINK) {
            if (MSG_LEN(ctap_req) != 0) {
                ctap_error(CTAP1_ERR_INVALID_LEN);
                return;
            }
            last_packet_time = 0;
            memcpy(ctap_resp, ctap_req, sizeof(CTAPHID_FRAME));
#if defined(PICO_PLATFORM) || defined(ESP_PLATFORM)
            sleep_ms(1000); //For blinking the device during 1 seg
#endif
            hid_write(64);
            msg_packet.len = msg_packet.current_len = 0;
        }
        else if ((last_cmd == CTAPHID_PING || last_cmd == CTAPHID_SYNC) &&
                 (msg_packet.len == 0 ||
                  (msg_packet.len == msg_packet.current_len && msg_packet.len > 0))) {
            if (msg_packet.current_len == msg_packet.len && msg_packet.len > 0) {
                memcpy(ctap_resp->init.data, msg_packet.data, msg_packet.len);
                driver_exec_finished_hid(msg_packet.len);
            }
            else {
                memcpy(ctap_resp->init.data, ctap_req->init.data, MSG_LEN(ctap_req));
                ctap_resp->cid = ctap_req->cid;
                ctap_resp->init.cmd = last_cmd;
                ctap_resp->init.bcnth = MSG_LEN(ctap_req) >> 8;
                ctap_resp->init.bcntl = MSG_LEN(ctap_req) & 0xff;
                hid_write(64);
            }
            msg_packet.len = msg_packet.current_len = 0;
            last_packet_time = 0;
        }
        else if (ctap_req->init.cmd == CTAPHID_LOCK) {
            if (MSG_LEN(ctap_req) != 1) {
                ctap_error(CTAP1_ERR_INVALID_LEN);
                return;
            }
            if (ctap_req->init.data[0] > 10) {
                ctap_error(CTAP1_ERR_INVALID_PARAMETER);
                return;
            }
            if (board_millis() < lock && ctap_req->cid != lock_cid) {
                ctap_error(CTAP1_ERR_CHANNEL_BUSY);
                return;
            }
            if (ctap_req->init.data[0] == 0) {
                lock = 0;
                lock_cid = 0;
            }
            else {
                lock = board_millis() + ctap_req->init.data[0] * 1000;
                lock_cid = ctap_req->cid;
            }
            ctap_resp->cid = ctap_req->cid;
            ctap_resp->init.cmd = ctap_req->init.cmd;
            hid_write(64);
            msg_packet.len = msg_packet.current_len = 0;
            last_packet_time = 0;
        }
        else if (ctap_req->init.cmd == CTAPHID_UUID) {
            ctap_resp->cid = ctap_req->cid;
            ctap_resp->init.cmd = ctap_req->init.cmd;
            memcpy(ctap_resp->init.data, pico_serial.id, sizeof(pico_serial.id));
            ctap_resp->init.bcntl = 16;
            hid_write(64);
            msg_packet.len = msg_packet.current_len = 0;
            last_packet_time = 0;
        }
        else if (ctap_req->init.cmd == CTAPHID_VERSION) {
            ctap_resp->cid = ctap_req->cid;
            ctap_resp->init.cmd = ctap_req->init.cmd;
            ctap_resp->init.data[0] = PICOKEYS_SDK_VERSION_MAJOR;
            ctap_resp->init.data[1] = PICOKEYS_SDK_VERSION_MINOR;
            ctap_resp->init.bcntl = 4;
            hid_write(64);
            msg_packet.len = msg_packet.current_len = 0;
            last_packet_time = 0;
        }
        else if (ctap_req->init.cmd == CTAPHID_ADMIN) {
            ctap_resp->cid = ctap_req->cid;
            ctap_resp->init.cmd = ctap_req->init.cmd;
            if (ctap_req->init.data[0] == 0x80) { // Status
                memcpy(ctap_resp->init.data, "\x00\xff\xff\xff\x00", 5);
                ctap_resp->init.bcntl = 5;
            }
            hid_write(64);
            msg_packet.len = msg_packet.current_len = 0;
            last_packet_time = 0;
        }
        else if ((last_cmd == CTAPHID_MSG || last_cmd == CTAPHID_OTP) &&
                 (msg_packet.len == 0 ||
                  (msg_packet.len == msg_packet.current_len && msg_packet.len > 0))) {
            if (last_cmd == CTAPHID_OTP) {
                is_nk = true;
#ifdef ENABLE_OATH_APP
                select_app(CONST_BYTE_ARRAY(oath_aid + 1, oath_aid[0]));
#endif
            }
            else {
                select_app(CONST_BYTE_ARRAY(u2f_aid + 1, u2f_aid[0]));
            }

            thread_type = 1;

            if (msg_packet.current_len == msg_packet.len && msg_packet.len > 0) {
                apdu_sent = apdu_process(ITF_HID_CTAP, CONST_BYTE_ARRAY(msg_packet.data, msg_packet.len));
            }
            else {
                apdu_sent = apdu_process(ITF_HID_CTAP, CONST_BYTE_ARRAY(ctap_req->init.data, MSG_LEN(ctap_req)));
            }
            DEBUG_PAYLOAD(apdu.data, (int) apdu.nc);
            msg_packet.len = msg_packet.current_len = 0;
            last_packet_time = 0;
        }
        else if ((last_cmd == CTAPHID_CBOR || last_cmd >= CTAPHID_VENDOR_FIRST) &&
                 (msg_packet.len == 0 || (msg_packet.len == msg_packet.current_len && msg_packet.len > 0))) {
            thread_type = 2;
            cancel_button = false;
            select_app(CONST_BYTE_ARRAY(fido_aid + 1, fido_aid[0]));
            if (msg_packet.current_len == msg_packet.len && msg_packet.len > 0) {
                apdu_sent = cbor_process(last_cmd, msg_packet.data, msg_packet.len);
            }
            else {
                apdu_sent = cbor_process(last_cmd, ctap_req->init.data, MSG_LEN(ctap_req));
            }
            msg_packet.len = msg_packet.current_len = 0;
            last_packet_time = 0;
            if (apdu_sent < 0) {
                ctap_error((uint8_t)(-apdu_sent));
                return;
            }
            last_keepalive_time = 0;
            send_keepalive();
        }
        else {
            if (msg_packet.len == 0) {
                ctap_error(CTAP1_ERR_INVALID_CMD);
                return;
            }
        }
        // echo back anything we received from host
        //tud_hid_report(0, buffer, bufsize);
        //printf("END\n");
        if (apdu_sent > 0) {
            if (apdu_sent == 1) {
                card_start(ITF_HID, apdu_thread);
            }
            else if (apdu_sent == 2) {
                card_start(ITF_HID, cbor_thread);
            }
            usb_send_event(EV_CMD_AVAILABLE);
        }
    }
}

static void send_keepalive(void) {
    if (thread_type == 1 || cancel_button) {
        return;
    }
    uint32_t now = board_millis();
    if (last_keepalive_time != 0 && now - last_keepalive_time < 250) {
        return;
    }
    CTAPHID_FRAME *resp = (CTAPHID_FRAME *) (hid_tx[ITF_HID_CTAP].buffer + sizeof(hid_tx[ITF_HID_CTAP].buffer) - 64);
    //memset(ctap_resp, 0, sizeof(CTAPHID_FRAME));
    resp->cid = ctap_req->cid;
    resp->init.cmd = CTAPHID_KEEPALIVE;
    resp->init.bcntl = 1;
    resp->init.data[0] = is_req_button_pending() ? 2 : 1;
    //send_buffer_size[ITF_HID_CTAP] = 0;
    if (driver_write_hid(ITF_HID_CTAP, CONST_BYTE_ARRAY((const uint8_t *)resp, 64)) > 0) {
        last_keepalive_time = now;
    }
}

void driver_exec_finished_hid(uint16_t size_next) {
    if (size_next > 0) {
        if (thread_type == 2 && apdu.sw != 0) {
            ctap_error(apdu.sw & 0xff);
        }
        else {
            if (is_nk) {
                memmove(apdu.rdata + 2, apdu.rdata, size_next - 2);
                put_uint16_be(apdu.sw, apdu.rdata);
            }
            driver_exec_finished_cont_hid(ITF_HID_CTAP, size_next, 7);
        }
    }
    apdu.sw = 0;
}

void driver_exec_finished_cont_hid(uint8_t itf, uint16_t size_next, uint16_t offset) {
    offset -= 7;
    ctap_resp = (CTAPHID_FRAME *) (hid_tx[itf].buffer + offset);
    ctap_resp->cid = ctap_req->cid;
    ctap_resp->init.bcnth = size_next >> 8;
    ctap_resp->init.bcntl = size_next & 0xff;
    send_buffer_size[itf] = size_next;
    ctap_resp->init.cmd = last_cmd;
    if (hid_write_offset(size_next+7, offset) > 0) {
        //ctap_resp = (CTAPHID_FRAME *) ((uint8_t *) ctap_resp + 64 - 5);
        //send_buffer_size[ITF_HID_CTAP] -= MIN(64 - 7, send_buffer_size[ITF_HID_CTAP]);
    }
}

static void ctap_hid_task(void) {
#ifdef ESP_PLATFORM
    CTAPHID_FRAME completed;
    if (queue_try_remove(&hid_tx_complete, &completed)) {
        hid_report_complete(&completed);
    }
#endif
    const uint32_t status_poll_interval_ms = 1;
    static uint32_t last_status_poll_ms = 0;
#ifdef ENABLE_EMULATION
    uint16_t rx_len = emul_read(ITF_HID);
    if (rx_len) {
        uint16_t rptr = 0;
        while (rx_len > 0) {
            tud_hid_set_report_cb(ITF_HID, 0, 0, emul_rx + rptr, 64);
            rx_len -= 64;
            rptr += 64;
        }
        emul_rx_size = 0;
    }
#endif
    driver_process_usb_nopacket_hid();
    uint32_t now_ms = board_millis();
    if (now_ms - last_status_poll_ms >= status_poll_interval_ms) {
        last_status_poll_ms = now_ms;
        int status = card_status(ITF_HID);
        if (status == PICOKEYS_OK) {
            if (resync_request.cid == 0) {
                if (cancel_requested) {
                    ctap_resp->init.data[0] = CTAPHID_KEEPALIVE_CANCEL_STATUS;
                    apdu.sw = 0;
                    driver_exec_finished_hid(1);
                }
                else {
                    driver_exec_finished_hid(finished_data_size);
                }
            }
            cancel_requested = false;
        }
        else if (status == PICOKEYS_ERR_BLOCKED && !cancel_requested && resync_request.cid == 0) {
            send_keepalive();
        }
        if (cancel_requested) {
            cancel_button = true;
        }
    }

    if (resync_request.cid != 0 && !card_is_busy(ITF_HID) && !hid_response_pending()) {
        driver_process_usb_packet_hid(&resync_request);
        resync_request.cid = 0;
    }

    CTAPHID_FRAME incoming;
    while (!queue_is_full(&control_replies) && queue_try_remove(&hid_rx, &incoming)) {
        driver_process_usb_packet_hid(&incoming);
    }
    if (last_write_result[ITF_HID_CTAP] != WRITE_PENDING) {
        static CTAPHID_FRAME reply;
        if (hid_tx[ITF_HID_CTAP].w_ptr > hid_tx[ITF_HID_CTAP].r_ptr) {
            driver_write_hid(ITF_HID_CTAP, CONST_BYTE_ARRAY(hid_tx[ITF_HID_CTAP].buffer + hid_tx[ITF_HID_CTAP].r_ptr, 64));
        }
        // A control reply must leave the active response's buffer and sequence untouched.
        else if (reply.init.cmd != 0 || queue_try_remove(&control_replies, &reply)) {
            control_reply_in_flight = true;
            if (driver_write_hid(ITF_HID_CTAP, CONST_BYTE_ARRAY((const uint8_t *)&reply, sizeof(reply))) > 0) {
                reply.init.cmd = 0;
            }
            else {
                control_reply_in_flight = false;
            }
        }
    }
}

void hid_task(void) {
    if (ITF_HID_CTAP != ITF_INVALID) {
        ctap_hid_task();
    }
#ifndef ENABLE_EMULATION
    /* Keyboard ITF */
    // Poll every 10ms
    const uint32_t interval_ms = 10;
    static uint32_t start_ms = 0;

    if (board_millis() - start_ms < interval_ms) {
        return;
    }
    start_ms += interval_ms;

    // Remote wakeup
    if (tud_suspended() && keyboard_buffer_len > 0) {
        tud_remote_wakeup();
    }
    else {
        send_hid_report(REPORT_ID_KEYBOARD);
    }
#endif
}
