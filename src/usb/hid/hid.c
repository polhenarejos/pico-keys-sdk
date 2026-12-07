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
#if defined(ESP_PLATFORM)
#include <stdatomic.h>
static portMUX_TYPE mutex = portMUX_INITIALIZER_UNLOCKED;
#endif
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

// On ESP32 the USB callbacks and hid_task run in separate tasks.
#ifdef ESP_PLATFORM
#define HID_FLAG atomic_bool
#define HID_LOAD(flag) atomic_load(&(flag))
#define HID_STORE(flag, value) atomic_store(&(flag), (value))
#else
#define HID_FLAG bool
#define HID_LOAD(flag) (flag)
#define HID_STORE(flag, value) ((flag) = (value))
#endif

#define CTAPHID_KEEPALIVE_CANCEL_STATUS 0x2D

static usb_buffer_t *hid_rx = NULL, *hid_tx = NULL;
static queue_t control_replies;
static CTAPHID_FRAME control_reply, resync_reply;
static bool control_write;
static HID_FLAG command_pending, cancel_requested, resync_pending;

PACK(
typedef struct msg_packet {
    uint16_t len;
    uint16_t current_len;
    uint8_t data[CTAP_MAX_PACKET_SIZE];
}) msg_packet_t;

msg_packet_t msg_packet = { 0 };

static uint16_t *send_buffer_size = NULL;
static write_status_t *last_write_result = NULL;

CTAPHID_FRAME *ctap_req = NULL, *ctap_resp = NULL;
static void send_keepalive(void);
static bool accept_hid_report(const CTAPHID_FRAME *incoming);
int driver_process_usb_packet_hid(uint16_t read);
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
    if (hid_rx == NULL) {
        hid_rx = (usb_buffer_t *)calloc(ITF_HID_TOTAL, sizeof(usb_buffer_t));
        queue_init(&control_replies, sizeof(CTAPHID_FRAME), 16);
    }
    if (hid_tx == NULL) {
        hid_tx = (usb_buffer_t *)calloc(ITF_HID_TOTAL, sizeof(usb_buffer_t));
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
    ctap_req = (CTAPHID_FRAME *) (hid_rx[ITF_HID_CTAP].buffer + hid_rx[ITF_HID_CTAP].r_ptr);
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

void tud_hid_report_complete_cb(uint8_t instance, uint8_t const *report, uint16_t len) {
    //printf("report_complete %d %d %d\n", instance, len, send_buffer_size[instance]);
    if (instance == ITF_HID_CTAP && len == 64) {
#ifdef ESP_PLATFORM
        taskENTER_CRITICAL(&mutex);
#endif
        if (control_write) {
            control_write = false;
            last_write_result[instance] = WRITE_SUCCESS;
#ifdef ESP_PLATFORM
            taskEXIT_CRITICAL(&mutex);
#endif
            return;
        }
        CTAPHID_FRAME *req = (CTAPHID_FRAME *) report;
        if (last_write_result[instance] == WRITE_PENDING) {
            last_write_result[instance] = WRITE_SUCCESS;
            if (FRAME_TYPE(req) == TYPE_INIT) {
                if (req->init.cmd != CTAPHID_KEEPALIVE) {
                    send_buffer_size[instance] -= MIN(64 - 7, send_buffer_size[instance]);
                }
            }
            else {
                send_buffer_size[instance] -= MIN(64 - 5, send_buffer_size[instance]);
            }
        }
        if (last_write_result[instance] == WRITE_SUCCESS) {
            if (FRAME_TYPE(req) != TYPE_INIT || req->init.cmd != CTAPHID_KEEPALIVE) {
                if (send_buffer_size[instance] > 0) {
                    ctap_resp = (CTAPHID_FRAME *) ((uint8_t *) ctap_resp + 64 - 5);
                    uint8_t seq = FRAME_TYPE(req) == TYPE_INIT ? 0 : FRAME_SEQ(req) + 1;
                    ctap_resp->cid = req->cid;
                    ctap_resp->cont.seq = seq;

                    hid_tx[ITF_HID_CTAP].r_ptr += 64 - 5;
                }
                else {
                    hid_tx[ITF_HID_CTAP].r_ptr += 64;
                }
            }
        }
        if (hid_tx[ITF_HID_CTAP].r_ptr >= hid_tx[ITF_HID_CTAP].w_ptr) {
            hid_tx[ITF_HID_CTAP].r_ptr = hid_tx[ITF_HID_CTAP].w_ptr = 0;
        }
#ifdef ESP_PLATFORM
        taskEXIT_CRITICAL(&mutex);
#endif
    }
}

int driver_write_hid(uint8_t itf, const_byte_array_t buffer) {
    if ((!buffer.data && buffer.len > 0) || buffer.len > UINT16_MAX) {
        return 0;
    }
    uint16_t buffer_len = (uint16_t)buffer.len;
#ifdef ESP_PLATFORM
    taskENTER_CRITICAL(&mutex);
#endif
    bool ready = last_write_result[itf] != WRITE_PENDING;
    if (ready) {
        control_write = buffer.data == (const uint8_t *)&control_reply;
        last_write_result[itf] = WRITE_PENDING;
    }
#ifdef ESP_PLATFORM
    taskEXIT_CRITICAL(&mutex);
#endif
    if (!ready) {
        return 0;
    }
    if (!tud_hid_n_report(itf, 0, buffer.data, buffer_len)) {
#ifdef ESP_PLATFORM
        taskENTER_CRITICAL(&mutex);
#endif
        control_write = false;
        last_write_result[itf] = WRITE_FAILED;
#ifdef ESP_PLATFORM
        taskEXIT_CRITICAL(&mutex);
#endif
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
            if (!accept_hid_report((const CTAPHID_FRAME *)buffer)) {
                return;
            }
            memcpy(hid_rx[itf].buffer + hid_rx[itf].w_ptr, buffer, bufsize);
            hid_rx[itf].w_ptr += bufsize;
            int proc_pkt = driver_process_usb_packet_hid(bufsize);
            if (proc_pkt == 0) {
                driver_process_usb_nopacket_hid();
            }
        }
    }
}

uint32_t last_packet_time = 0;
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

static bool accept_hid_report(const CTAPHID_FRAME *incoming) {
    bool first = FRAME_TYPE(incoming) == TYPE_INIT;
    bool init = first && incoming->init.cmd == CTAPHID_INIT;
    bool executing = HID_LOAD(command_pending);
    bool resync = HID_LOAD(resync_pending);
    bool sending = hid_tx[ITF_HID_CTAP].w_ptr != 0;
    bool active = executing || sending || resync || msg_packet.len != 0;
    bool owner = active && incoming->cid == ctap_req->cid;

    if (first && incoming->init.cmd == CTAPHID_CANCEL) {
        if (executing && owner && last_cmd == CTAPHID_CBOR && MSG_LEN(incoming) == 0) {
            HID_STORE(cancel_requested, true);
            cancel_button = true;
        }
        return false;
    }

    uint8_t error = 0;
    if (incoming->cid == 0 || (incoming->cid == CID_BROADCAST && !init)) {
        error = CTAP1_ERR_INVALID_CHANNEL;
    }
    else if (init && MSG_LEN(incoming) != sizeof(CTAPHID_INIT_REQ)) {
        error = CTAP1_ERR_INVALID_LEN;
    }
    else if (init && incoming->cid == CID_BROADCAST && (active || is_busy())) {
        CTAPHID_FRAME reply = { 0 };
        format_init_reply(incoming, &reply);
        queue_try_add(&control_replies, &reply);
        return false;
    }
    else if (init && owner && !resync && (executing || sending)) {
        format_init_reply(incoming, &resync_reply);
        if (executing && last_cmd == CTAPHID_CBOR) {
            HID_STORE(cancel_requested, true);
            cancel_button = true;
        }
        HID_STORE(resync_pending, true);
        return false;
    }
    else if (executing || sending || resync || (active && !owner) || is_busy() ||
             (board_millis() < lock && incoming->cid != lock_cid && incoming->cid != CID_BROADCAST)) {
        if (!first) {
            return false;
        }
        error = CTAP1_ERR_CHANNEL_BUSY;
    }
    if (error == 0) {
        return true;
    }

    // Reply without touching the active channel's request or response.
    CTAPHID_FRAME reply = { 0 };
    reply.cid = incoming->cid;
    reply.init.cmd = CTAPHID_ERROR;
    reply.init.bcntl = 1;
    reply.init.data[0] = error;
    queue_try_add(&control_replies, &reply);
    return false;
}

uint8_t thread_type = 0; //1 is APDU, 2 is CBOR
extern int cbor_process(uint8_t last_cmd, const uint8_t *data, size_t len);
static uint32_t last_keepalive_time = 0;

int driver_process_usb_nopacket_hid(void) {
    if (last_packet_time > 0 && last_packet_time + 500 < board_millis()) {
        ctap_error(CTAP1_ERR_MSG_TIMEOUT);
        last_packet_time = 0;
        msg_packet.len = msg_packet.current_len = 0;
    }
    return 0;
}

extern const uint8_t fido_aid[], u2f_aid[], oath_aid[];
extern void *cbor_thread(void *);

uint16_t *get_send_buffer_size(uint8_t itf) {
    return &send_buffer_size[itf];
}

int driver_process_usb_packet_hid(uint16_t read) {
    int apdu_sent = 0;
    if (read == HID_RPT_SIZE) {
        driver_init_hid();

        hid_rx[ITF_HID_CTAP].r_ptr += HID_RPT_SIZE;
        if (hid_rx[ITF_HID_CTAP].r_ptr >= hid_rx[ITF_HID_CTAP].w_ptr) {
            hid_rx[ITF_HID_CTAP].r_ptr = hid_rx[ITF_HID_CTAP].w_ptr = 0;
        }
        last_packet_time = board_millis();
        DEBUG_PAYLOAD((uint8_t *)ctap_req, HID_RPT_SIZE);
        if (FRAME_TYPE(ctap_req) == TYPE_CONT && msg_packet.len == 0) {
            last_packet_time = 0;
            return 0;
        }
        if (FRAME_TYPE(ctap_req) == TYPE_INIT) {
            if (MSG_LEN(ctap_req) > CTAP_MAX_PACKET_SIZE) {
                return ctap_error(CTAP1_ERR_INVALID_LEN);
            }
            if (msg_packet.len > 0 && ctap_req->init.cmd != CTAPHID_INIT) {
                return ctap_error(CTAP1_ERR_INVALID_SEQ);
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
                return ctap_error(CTAP1_ERR_INVALID_SEQ);
            }
            size_t chunk_len = MIN(64 - 5, msg_packet.len - msg_packet.current_len);
            memcpy(msg_packet.data + msg_packet.current_len, ctap_req->cont.data, chunk_len);
            msg_packet.current_len += chunk_len;
            last_seq++;
        }
        if (ctap_req->init.cmd == CTAPHID_INIT) {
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
                return ctap_error(CTAP1_ERR_INVALID_LEN);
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
                return ctap_error(CTAP1_ERR_INVALID_LEN);
            }
            if (ctap_req->init.data[0] > 10) {
                return ctap_error(CTAP1_ERR_INVALID_PARAMETER);
            }
            if (board_millis() < lock && ctap_req->cid != lock_cid) {
                return ctap_error(CTAP1_ERR_CHANNEL_BUSY);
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
                return ctap_error((uint8_t)(-apdu_sent));
            }
            last_keepalive_time = 0;
            send_keepalive();
        }
        else {
            if (msg_packet.len == 0) {
                return ctap_error(CTAP1_ERR_INVALID_CMD);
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
            HID_STORE(cancel_requested, false);
            HID_STORE(command_pending, true);
            usb_send_event(EV_CMD_AVAILABLE);
        }
    }
    return apdu_sent;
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

void hid_task(void) {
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
    int proc_pkt = 0;
    if (hid_rx[ITF_HID_CTAP].w_ptr - hid_rx[ITF_HID_CTAP].r_ptr >= 64) {
        //proc_pkt = driver_process_usb_packet_hid(64);
    }
    if (proc_pkt == 0) {
        driver_process_usb_nopacket_hid();
    }
    uint32_t now_ms = board_millis();
    if (now_ms - last_status_poll_ms >= status_poll_interval_ms) {
        last_status_poll_ms = now_ms;
        int status = card_status(ITF_HID);
        if (status == PICOKEYS_OK) {
            if (HID_LOAD(resync_pending)) {
                apdu.sw = 0;
            }
            else if (HID_LOAD(cancel_requested)) {
                ctap_resp->init.data[0] = CTAPHID_KEEPALIVE_CANCEL_STATUS;
                apdu.sw = 0;
                driver_exec_finished_hid(1);
            }
            else {
                driver_exec_finished_hid(finished_data_size);
            }
            HID_STORE(cancel_requested, false);
            HID_STORE(command_pending, false);
        }
        else if (status == PICOKEYS_ERR_BLOCKED) {
            send_keepalive();
        }
        else if (HID_LOAD(command_pending) && !card_is_busy(ITF_HID)) {
            HID_STORE(cancel_requested, false);
            HID_STORE(command_pending, false);
        }
        if (HID_LOAD(command_pending) && HID_LOAD(cancel_requested)) {
            cancel_button = true;
        }
    }
    if (HID_LOAD(resync_pending) && !HID_LOAD(command_pending) && !is_busy() &&
        hid_tx[ITF_HID_CTAP].w_ptr == 0 && queue_try_add(&control_replies, &resync_reply)) {
        card_exit();
        init_fido();
        HID_STORE(resync_pending, false);
    }
    if (hid_tx[ITF_HID_CTAP].w_ptr > hid_tx[ITF_HID_CTAP].r_ptr) {
        driver_write_hid(ITF_HID_CTAP, CONST_BYTE_ARRAY(hid_tx[ITF_HID_CTAP].buffer + hid_tx[ITF_HID_CTAP].r_ptr, 64));
    }
    else if (control_reply.init.cmd != 0 || queue_try_remove(&control_replies, &control_reply)) {
        if (driver_write_hid(ITF_HID_CTAP, CONST_BYTE_ARRAY((const uint8_t *)&control_reply, sizeof(control_reply))) > 0) {
            control_reply.init.cmd = 0;
        }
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
