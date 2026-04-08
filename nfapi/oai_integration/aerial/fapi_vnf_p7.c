/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
* \brief OAI FAPI VNF P7 message handler procedures
 */

#include "fapi_vnf_p7.h"
#include "nr_nfapi_p7.h"
#include "nr_fapi_p7.h"
#include "nr_fapi_p7_utils.h"

static uint8_t aerial_skip_bytes(uint8_t **ppReadPackedMsg, size_t len, uint8_t *end);
static uint8_t aerial_unpack_ul_meas_common(uint8_t *ul_cqi,
                                            uint16_t *timing_advance,
                                            uint16_t *rssi,
                                            uint8_t **ppReadPackedMsg,
                                            uint8_t *end);

static uint8_t aerial_unpack_nr_rx_data_indication_body(nfapi_nr_rx_data_pdu_t *value,
                                                        uint8_t **ppReadPackedMsg,
                                                        uint8_t *end,
                                                        nfapi_p7_codec_config_t *config)
{
  uint8_t rapid = 0;
  uint8_t pdu_tag = 0;
  if (!(pull32(ppReadPackedMsg, &value->handle, end) && pull16(ppReadPackedMsg, &value->rnti, end)
        && pull8(ppReadPackedMsg, &rapid, end) && pull8(ppReadPackedMsg, &value->harq_id, end)
        && pull32(ppReadPackedMsg, &value->pdu_length, end) && pull8(ppReadPackedMsg, &pdu_tag, end))) {
    return 0;
  }
  (void)rapid;
  (void)pdu_tag;

  value->ul_cqi = UINT8_MAX;
  value->timing_advance = UINT16_MAX;
  value->rssi = UINT16_MAX;

  if (value->pdu_length > 0) {
    // Aerial SHM carries the RX payload in the nvIPC data buffer, not inline with the PDU header.
    value->pdu = nfapi_p7_allocate(sizeof(*value->pdu) * value->pdu_length, config);
    if (value->pdu == NULL) {
      return 0;
    }
  }

  return 1;
}

static uint8_t aerial_unpack_nr_crc_indication_body(nfapi_nr_crc_t *value,
                                                    uint8_t **ppReadPackedMsg,
                                                    uint8_t *end)
{
  uint8_t rapid = 0;
  if (!(pull32(ppReadPackedMsg, &value->handle, end) && pull16(ppReadPackedMsg, &value->rnti, end)
        && pull8(ppReadPackedMsg, &rapid, end) && pull8(ppReadPackedMsg, &value->harq_id, end)
        && pull8(ppReadPackedMsg, &value->tb_crc_status, end) && pull16(ppReadPackedMsg, &value->num_cb, end))) {
    return 0;
  }
  (void)rapid;

  if (value->num_cb != 0) {
    const uint16_t cb_len = (value->num_cb + 7) / 8;
    const uint16_t oai_cb_len = (value->num_cb / 8) + 1;
    value->cb_crc_status = calloc(oai_cb_len, sizeof(*value->cb_crc_status));
    if (value->cb_crc_status == NULL) {
      return 0;
    }
    if (!pullarray8(ppReadPackedMsg, value->cb_crc_status, cb_len, cb_len, end)) {
      return 0;
    }
  }

  if (!aerial_unpack_ul_meas_common(&value->ul_cqi, &value->timing_advance, &value->rssi, ppReadPackedMsg, end)) {
    return 0;
  }

  return 1;
}

uint8_t aerial_unpack_nr_crc_indication(uint8_t **ppReadPackedMsg,
                                        uint8_t *end,
                                        void *msg,
                                        nfapi_p7_codec_config_t *config)
{
  (void)config;
  nfapi_nr_crc_indication_t *pNfapiMsg = (nfapi_nr_crc_indication_t *)msg;
  pNfapiMsg->crc_list = NULL;

  if (!(pull16(ppReadPackedMsg, &pNfapiMsg->sfn, end) && pull16(ppReadPackedMsg, &pNfapiMsg->slot, end)
        && pull16(ppReadPackedMsg, &pNfapiMsg->number_crcs, end))) {
    return 0;
  }

  if (pNfapiMsg->number_crcs > 0) {
    pNfapiMsg->crc_list = calloc(pNfapiMsg->number_crcs, sizeof(*pNfapiMsg->crc_list));
    if (pNfapiMsg->crc_list == NULL) {
      return 0;
    }
  }

  for (int i = 0; i < pNfapiMsg->number_crcs; i++) {
    if (!aerial_unpack_nr_crc_indication_body(&pNfapiMsg->crc_list[i], ppReadPackedMsg, end)) {
      return 0;
    }
  }

  return 1;
}

uint8_t aerial_unpack_nr_rx_data_indication(uint8_t **ppReadPackedMsg,
                                            uint8_t *end,
                                            uint8_t **pDataMsg,
                                            uint8_t *data_end,
                                            nfapi_nr_rx_data_indication_t *msg,
                                            nfapi_p7_codec_config_t *config)
{
  // For Aerial unpacking, the PDU data is packed in pDataMsg, and we read it after unpacking the PDU headers

  nfapi_nr_rx_data_indication_t *pNfapiMsg = (nfapi_nr_rx_data_indication_t *)msg;
  pNfapiMsg->pdu_list = NULL;
  uint16_t control_length = 0;
  // Unpack SFN, slot, SCF 10.04 control_length, nPDU.
  if (!(pull16(ppReadPackedMsg, &pNfapiMsg->sfn, end) && pull16(ppReadPackedMsg, &pNfapiMsg->slot, end)
        && pull16(ppReadPackedMsg, &control_length, end)
        && pull16(ppReadPackedMsg, &pNfapiMsg->number_of_pdus, end))) {
    return 0;
  }
  if (control_length != 0 && !aerial_skip_bytes(ppReadPackedMsg, control_length, end)) {
    return 0;
  }
  // Allocate the PDU list for number of PDUs
  if (pNfapiMsg->number_of_pdus > 0) {
    pNfapiMsg->pdu_list = nfapi_p7_allocate(sizeof(*pNfapiMsg->pdu_list) * pNfapiMsg->number_of_pdus, config);
    if (pNfapiMsg->pdu_list == NULL) {
      return 0;
    }
    memset(pNfapiMsg->pdu_list, 0, sizeof(*pNfapiMsg->pdu_list) * pNfapiMsg->number_of_pdus);
  }
  // For each PDU, unpack its header
  for (int i = 0; i < pNfapiMsg->number_of_pdus; i++) {
    if (!aerial_unpack_nr_rx_data_indication_body(&pNfapiMsg->pdu_list[i], ppReadPackedMsg, end, config))
      return 0;
  }
  // After unpacking the PDU headers, unpack the PDU data from the separate buffer
  for (int i = 0; i < pNfapiMsg->number_of_pdus; i++) {
    if (pNfapiMsg->pdu_list[i].pdu_length == 0) {
      continue;
    }
    if (pDataMsg == NULL || *pDataMsg == NULL || data_end == NULL) {
      return 0;
    }
    if (!pullarray8(pDataMsg,
                    pNfapiMsg->pdu_list[i].pdu,
                    pNfapiMsg->pdu_list[i].pdu_length,
                    pNfapiMsg->pdu_list[i].pdu_length,
                    data_end)) {
      return 0;
    }
  }

  return 1;
}

uint8_t aerial_unpack_nr_srs_indication(uint8_t **ppReadPackedMsg,
                                        uint8_t *end,
                                        uint8_t **pDataMsg,
                                        uint8_t *data_end,
                                        void *msg,
                                        nfapi_p7_codec_config_t *config)
{
  uint8_t retval = unpack_nr_srs_indication(ppReadPackedMsg, end, msg, config);
  nfapi_nr_srs_indication_t *srs_ind = (nfapi_nr_srs_indication_t *)msg;
  for (uint8_t pdu_idx = 0; pdu_idx < srs_ind->number_of_pdus; pdu_idx++) {
    nfapi_nr_srs_indication_pdu_t *pdu = &srs_ind->pdu_list[pdu_idx];
    if (!unpack_nr_srs_report_tlv_value(&pdu->report_tlv, pDataMsg, data_end)) {
      return 0;
    }
  }
  return retval;
}

static uint16_t aerial_bits_to_bytes(uint16_t bit_len)
{
  return (bit_len + 7U) / 8U;
}

static uint8_t aerial_skip_bytes(uint8_t **ppReadPackedMsg, size_t len, uint8_t *end)
{
  if ((size_t)(end - *ppReadPackedMsg) < len) {
    return 0;
  }
  *ppReadPackedMsg += len;
  return 1;
}

static void aerial_log_hex_prefix(const char *label, const uint8_t *buf, size_t len)
{
  char line[160];
  line[0] = '\0';
  size_t off = 0;
  const size_t dump_len = len < 48 ? len : 48;
  for (size_t i = 0; i < dump_len && off < sizeof(line); ++i) {
    int wrote = snprintf(line + off, sizeof(line) - off, "%02x%s", buf[i], i + 1 == dump_len ? "" : " ");
    if (wrote < 0) {
      line[0] = '\0';
      break;
    }
    off += (size_t)wrote;
  }
  if (off >= sizeof(line)) {
    line[sizeof(line) - 1] = '\0';
  }
  LOG_I(NFAPI_VNF, "%s first %zu/%zu bytes: %s\n", label, dump_len, len, line);
}

static uint8_t aerial_metric_to_ul_cqi(uint16_t raw_ul_sinr_metric,
                                       uint16_t raw_timing_advance,
                                       uint16_t raw_timing_advance_ns,
                                       uint16_t raw_rssi,
                                       uint16_t raw_rsrp)
{
  if (raw_ul_sinr_metric == UINT16_MAX && raw_timing_advance == UINT16_MAX && raw_timing_advance_ns == UINT16_MAX
      && raw_rssi == UINT16_MAX && raw_rsrp == UINT16_MAX) {
    return UINT8_MAX;
  }

  const int16_t ul_sinr_metric = (int16_t)raw_ul_sinr_metric;
  int ul_cqi = 128;
  if (ul_sinr_metric >= 0) {
    ul_cqi += (ul_sinr_metric + 125) / 250;
  } else {
    ul_cqi += (ul_sinr_metric - 125) / 250;
  }

  if (ul_cqi < 0) {
    return 0;
  }
  if (ul_cqi > UINT8_MAX) {
    return UINT8_MAX;
  }
  return (uint8_t)ul_cqi;
}

static uint8_t aerial_unpack_ul_meas_common(uint8_t *ul_cqi,
                                            uint16_t *timing_advance,
                                            uint16_t *rssi,
                                            uint8_t **ppReadPackedMsg,
                                            uint8_t *end)
{
  uint16_t raw_ul_sinr_metric = 0;
  uint16_t raw_timing_advance = 0;
  uint16_t raw_timing_advance_ns = 0;
  uint16_t raw_rssi = 0;
  uint16_t raw_rsrp = 0;
  if (!(pull16(ppReadPackedMsg, &raw_ul_sinr_metric, end) && pull16(ppReadPackedMsg, &raw_timing_advance, end)
        && pull16(ppReadPackedMsg, &raw_timing_advance_ns, end) && pull16(ppReadPackedMsg, &raw_rssi, end)
        && pull16(ppReadPackedMsg, &raw_rsrp, end))) {
    return 0;
  }

  *ul_cqi =
      aerial_metric_to_ul_cqi(raw_ul_sinr_metric, raw_timing_advance, raw_timing_advance_ns, raw_rssi, raw_rsrp);
  *timing_advance = raw_timing_advance;
  *rssi = raw_rssi;
  return 1;
}

static uint8_t aerial_pull_optional_payload(uint8_t **ppReadPackedMsg,
                                            uint8_t *end,
                                            uint16_t bit_len,
                                            uint8_t **payload,
                                            nfapi_p7_codec_config_t *config)
{
  const uint16_t len = aerial_bits_to_bytes(bit_len);
  (void)config;
  *payload = NULL;
  if (len == 0) {
    return 1;
  }

  *payload = calloc(len, sizeof(**payload));
  if (*payload == NULL) {
    NFAPI_TRACE(NFAPI_TRACE_ERROR, "%s failed to allocate optional UCI payload\n", __FUNCTION__);
    return 0;
  }
  return pullarray8(ppReadPackedMsg, *payload, len, len, end);
}

static uint8_t aerial_unpack_nr_uci_pusch(nfapi_nr_uci_pusch_pdu_t *value,
                                          uint8_t **ppReadPackedMsg,
                                          uint8_t *end,
                                          nfapi_p7_codec_config_t *config)
{
  if (!(pull8(ppReadPackedMsg, &value->pduBitmap, end) && pull32(ppReadPackedMsg, &value->handle, end)
        && pull16(ppReadPackedMsg, &value->rnti, end))) {
    return 0;
  }
  if (!aerial_unpack_ul_meas_common(&value->ul_cqi, &value->timing_advance, &value->rssi, ppReadPackedMsg, end)) {
    return 0;
  }

  // Bit 0 is not used for PUSCH UCI.
  if ((value->pduBitmap >> 1) & 0x01) {
    if (!(pull8(ppReadPackedMsg, &value->harq.harq_crc, end)
          && pull16(ppReadPackedMsg, &value->harq.harq_bit_len, end))) {
      return 0;
    }
    if (!aerial_pull_optional_payload(ppReadPackedMsg, end, value->harq.harq_bit_len, &value->harq.harq_payload, config)) {
      return 0;
    }
  }

  if ((value->pduBitmap >> 2) & 0x01) {
    if (!(pull8(ppReadPackedMsg, &value->csi_part1.csi_part1_crc, end)
          && pull16(ppReadPackedMsg, &value->csi_part1.csi_part1_bit_len, end))) {
      return 0;
    }
    if (!aerial_pull_optional_payload(ppReadPackedMsg,
                                      end,
                                      value->csi_part1.csi_part1_bit_len,
                                      &value->csi_part1.csi_part1_payload,
                                      config)) {
      return 0;
    }
  }

  if ((value->pduBitmap >> 3) & 0x01) {
    if (!(pull8(ppReadPackedMsg, &value->csi_part2.csi_part2_crc, end)
          && pull16(ppReadPackedMsg, &value->csi_part2.csi_part2_bit_len, end))) {
      return 0;
    }
    if (!aerial_pull_optional_payload(ppReadPackedMsg,
                                      end,
                                      value->csi_part2.csi_part2_bit_len,
                                      &value->csi_part2.csi_part2_payload,
                                      config)) {
      return 0;
    }
  }

  return 1;
}

static uint8_t aerial_unpack_nr_uci_pucch_0_1(nfapi_nr_uci_pucch_pdu_format_0_1_t *value,
                                              uint8_t **ppReadPackedMsg,
                                              uint8_t *end,
                                              nfapi_p7_codec_config_t *config)
{
  if (!(pull8(ppReadPackedMsg, &value->pduBitmap, end) && pull32(ppReadPackedMsg, &value->handle, end)
        && pull16(ppReadPackedMsg, &value->rnti, end) && pull8(ppReadPackedMsg, &value->pucch_format, end))) {
    return 0;
  }
  if (!aerial_unpack_ul_meas_common(&value->ul_cqi, &value->timing_advance, &value->rssi, ppReadPackedMsg, end)) {
    return 0;
  }

  if (value->pduBitmap & 0x01) {
    if (!(pull8(ppReadPackedMsg, &value->sr.sr_indication, end)
          && pull8(ppReadPackedMsg, &value->sr.sr_confidence_level, end))) {
      return 0;
    }
  }

  if ((value->pduBitmap >> 1) & 0x01) {
    uint8_t raw_num_harq = 0;
    if (!(pull8(ppReadPackedMsg, &raw_num_harq, end) && pull8(ppReadPackedMsg, &value->harq.harq_confidence_level, end))) {
      return 0;
    }

    const size_t max_num_harq = sizeof(value->harq.harq_list) / sizeof(value->harq.harq_list[0]);
    if (raw_num_harq > max_num_harq) {
      if (!aerial_skip_bytes(ppReadPackedMsg, raw_num_harq, end)) {
        return 0;
      }

      static unsigned harq_truncation_logs = 0;
      if (harq_truncation_logs < 5) {
        LOG_D(NFAPI_VNF,
              "%s: dropping non-spec PUCCH 0/1 HARQ count raw=%u rnti=0x%04x\n",
              __FUNCTION__,
              raw_num_harq,
              value->rnti);
        harq_truncation_logs++;
      }
      value->pduBitmap = 0;
      memset(&value->sr, 0, sizeof(value->sr));
      memset(&value->harq, 0, sizeof(value->harq));
      value->ul_cqi = UINT8_MAX;
      return 1;
    }

    value->harq.num_harq = raw_num_harq;
    for (int i = 0; i < value->harq.num_harq; i++) {
      if (!pull8(ppReadPackedMsg, &value->harq.harq_list[i].harq_value, end)) {
        return 0;
      }
    }
  }

  return 1;
}

static uint8_t aerial_unpack_nr_uci_pucch_2_3_4(nfapi_nr_uci_pucch_pdu_format_2_3_4_t *value,
                                                uint8_t **ppReadPackedMsg,
                                                uint8_t *end,
                                                nfapi_p7_codec_config_t *config)
{
  if (!(pull8(ppReadPackedMsg, &value->pduBitmap, end) && pull32(ppReadPackedMsg, &value->handle, end)
        && pull16(ppReadPackedMsg, &value->rnti, end) && pull8(ppReadPackedMsg, &value->pucch_format, end))) {
    return 0;
  }
  if (!aerial_unpack_ul_meas_common(&value->ul_cqi, &value->timing_advance, &value->rssi, ppReadPackedMsg, end)) {
    return 0;
  }

  if (value->pduBitmap & 0x01) {
    if (!pull16(ppReadPackedMsg, &value->sr.sr_bit_len, end)) {
      return 0;
    }
    if (!aerial_pull_optional_payload(ppReadPackedMsg, end, value->sr.sr_bit_len, &value->sr.sr_payload, config)) {
      return 0;
    }
  }

  if ((value->pduBitmap >> 1) & 0x01) {
    if (!(pull8(ppReadPackedMsg, &value->harq.harq_crc, end)
          && pull16(ppReadPackedMsg, &value->harq.harq_bit_len, end))) {
      return 0;
    }
    if (!aerial_pull_optional_payload(ppReadPackedMsg, end, value->harq.harq_bit_len, &value->harq.harq_payload, config)) {
      return 0;
    }
  }

  if ((value->pduBitmap >> 2) & 0x01) {
    if (!(pull8(ppReadPackedMsg, &value->csi_part1.csi_part1_crc, end)
          && pull16(ppReadPackedMsg, &value->csi_part1.csi_part1_bit_len, end))) {
      return 0;
    }
    if (!aerial_pull_optional_payload(ppReadPackedMsg,
                                      end,
                                      value->csi_part1.csi_part1_bit_len,
                                      &value->csi_part1.csi_part1_payload,
                                      config)) {
      return 0;
    }
  }

  if ((value->pduBitmap >> 3) & 0x01) {
    if (!(pull8(ppReadPackedMsg, &value->csi_part2.csi_part2_crc, end)
          && pull16(ppReadPackedMsg, &value->csi_part2.csi_part2_bit_len, end))) {
      return 0;
    }
    if (!aerial_pull_optional_payload(ppReadPackedMsg,
                                      end,
                                      value->csi_part2.csi_part2_bit_len,
                                      &value->csi_part2.csi_part2_payload,
                                      config)) {
      return 0;
    }
  }

  return 1;
}

static uint8_t aerial_unpack_nr_uci_indication_body(nfapi_nr_uci_t *value,
                                                    uint8_t **ppReadPackedMsg,
                                                    uint8_t *end,
                                                    nfapi_p7_codec_config_t *config)
{
  uint8_t *pdu_start = *ppReadPackedMsg;
  if (!(pull16(ppReadPackedMsg, &value->pdu_type, end) && pull16(ppReadPackedMsg, &value->pdu_size, end))) {
    return 0;
  }

  if (value->pdu_size < sizeof(value->pdu_type) + sizeof(value->pdu_size)) {
    LOG_E(NFAPI_VNF, "%s: invalid UCI pdu_size=%u pdu_type=%u\n", __FUNCTION__, value->pdu_size, value->pdu_type);
    return 0;
  }

  const size_t body_len = value->pdu_size - sizeof(value->pdu_type) - sizeof(value->pdu_size);
  if ((size_t)(end - *ppReadPackedMsg) < body_len) {
    LOG_E(NFAPI_VNF,
          "%s: UCI PDU overruns message pdu_type=%u pdu_size=%u remaining=%zu body_len=%zu\n",
          __FUNCTION__,
          value->pdu_type,
          value->pdu_size,
          (size_t)(end - *ppReadPackedMsg),
          body_len);
    aerial_log_hex_prefix("UCI PDU", pdu_start, end - pdu_start);
    return 0;
  }

  uint8_t *pdu_end = *ppReadPackedMsg + body_len;

  switch (value->pdu_type) {
    case NFAPI_NR_UCI_PUSCH_PDU_TYPE:
      if (!aerial_unpack_nr_uci_pusch(&value->pusch_pdu, ppReadPackedMsg, pdu_end, config)) {
        return 0;
      }
      break;
    case NFAPI_NR_UCI_FORMAT_0_1_PDU_TYPE:
      if (!aerial_unpack_nr_uci_pucch_0_1(&value->pucch_pdu_format_0_1, ppReadPackedMsg, pdu_end, config)) {
        return 0;
      }
      break;
    case NFAPI_NR_UCI_FORMAT_2_3_4_PDU_TYPE:
      if (!aerial_unpack_nr_uci_pucch_2_3_4(&value->pucch_pdu_format_2_3_4, ppReadPackedMsg, pdu_end, config)) {
        return 0;
      }
      break;
    default:
      NFAPI_TRACE(NFAPI_TRACE_WARN, "Unexpected Aerial UCI.indication PDU type %d\n", value->pdu_type);
      return 0;
  }

  if (*ppReadPackedMsg != pdu_end) {
    LOG_D(NFAPI_VNF,
          "%s: skipping %zu trailing bytes for UCI pdu_type=%u pdu_size=%u\n",
          __FUNCTION__,
          (size_t)(pdu_end - *ppReadPackedMsg),
          value->pdu_type,
          value->pdu_size);
    *ppReadPackedMsg = pdu_end;
  }
  return 1;
}

uint8_t aerial_unpack_nr_uci_indication(uint8_t **ppReadPackedMsg, uint8_t *end, void *msg, nfapi_p7_codec_config_t *config)
{
  nfapi_nr_uci_indication_t *pNfapiMsg = (nfapi_nr_uci_indication_t *)msg;
  pNfapiMsg->uci_list = NULL;

  if (!(pull16(ppReadPackedMsg, &pNfapiMsg->sfn, end) && pull16(ppReadPackedMsg, &pNfapiMsg->slot, end)
        && pull16(ppReadPackedMsg, &pNfapiMsg->num_ucis, end))) {
    return 0;
  }

  if (pNfapiMsg->num_ucis > 0) {
    pNfapiMsg->uci_list = calloc(pNfapiMsg->num_ucis, sizeof(*pNfapiMsg->uci_list));
    if (pNfapiMsg->uci_list == NULL) {
      NFAPI_TRACE(NFAPI_TRACE_ERROR, "%s failed to allocate uci_list\n", __FUNCTION__);
      return 0;
    }
  }

  for (int i = 0; i < pNfapiMsg->num_ucis; i++) {
    uint8_t *pdu_start = *ppReadPackedMsg;
    if (!aerial_unpack_nr_uci_indication_body(&pNfapiMsg->uci_list[i], ppReadPackedMsg, end, config)) {
      LOG_E(NFAPI_VNF,
            "%s: failed UCI PDU idx=%d type=%u size=%u remaining=%zu\n",
            __FUNCTION__,
            i,
            pNfapiMsg->uci_list[i].pdu_type,
            pNfapiMsg->uci_list[i].pdu_size,
            (size_t)(end - pdu_start));
      aerial_log_hex_prefix("failed UCI PDU", pdu_start, end - pdu_start);
      return 0;
    }
  }

  return 1;
}

static int32_t aerial_pack_tx_data_request(void *pMessageBuf,
                                           void *pPackedBuf,
                                           void *pDataBuf,
                                           uint32_t packedBufLen,
                                           int32_t dataBufLen,
                                           nfapi_p7_codec_config_t *config,
                                           nfapi_vnf_p7_config_t *p7_config,
                                           int32_t *data_len)
{
  if (pMessageBuf == NULL || pPackedBuf == NULL) {
    NFAPI_TRACE(NFAPI_TRACE_ERROR, "P7 Pack supplied pointers are null\n");
    return -1;
  }

  nfapi_nr_p7_message_header_t *pMessageHeader = pMessageBuf;
  uint8_t *data_end = pDataBuf + dataBufLen;
  uint8_t *pDataPackedMessage = pDataBuf;
  uint8_t *pPackedDataField = &pDataPackedMessage[0];
  uint8_t *pPackedDataFieldStart = &pDataPackedMessage[0];
  uint8_t **ppWriteData = &pPackedDataField;
  const int32_t dataBufLen32 = (dataBufLen + 3) / 4;
  nfapi_nr_tx_data_request_t *pNfapiMsg = (nfapi_nr_tx_data_request_t *)pMessageHeader;
  // Actual payloads are packed in a separate buffer
  for (int i = 0; i < pNfapiMsg->Number_of_PDUs; i++) {
    nfapi_nr_pdu_t *value = (nfapi_nr_pdu_t *)&pNfapiMsg->pdu_list[i];
    // recalculate PDU_Length for Aerial (leave only the size occupied in the payload buffer afterward)
    // assuming there is only 1 TLV present
    value->PDU_length = value->TLVs[0].length;
    for (uint32_t k = 0; k < value->num_TLV; ++k) {
      // Ensure tag is 2
      value->TLVs[k].tag = 2;
      uint32_t num_values_to_push = ((value->TLVs[k].length + 3) / 4);
      if (value->TLVs[k].length > 0) {
        if (value->TLVs[k].length % 4 != 0) {
          if (!pusharray32(value->TLVs[k].value.direct, dataBufLen32, num_values_to_push - 1, ppWriteData, data_end)) {
            return 0;
          }
          int bytesToAdd = 4 - (4 - (value->TLVs[k].length % 4)) % 4;
          if (bytesToAdd != 4) {
            for (int j = 0; j < bytesToAdd; j++) {
              uint8_t toPush = (uint8_t)(value->TLVs[k].value.direct[num_values_to_push - 1] >> (j * 8));
              if (!push8(toPush, ppWriteData, data_end)) {
                return 0;
              }
            }
          }
        } else {
          // no padding needed
          if (!pusharray32(value->TLVs[k].value.direct, dataBufLen32, num_values_to_push, ppWriteData, data_end)) {
            return 0;
          }
        }
      } else {
        LOG_E(NR_MAC, "value->TLVs[i].length was 0! (%d.%d) \n", pNfapiMsg->SFN, pNfapiMsg->Slot);
      }
    }
  }

  // calculate data_len
  uintptr_t dataHead = (uintptr_t)pPackedDataFieldStart;
  uintptr_t dataEnd = (uintptr_t)pPackedDataField;
  data_len[0] = dataEnd - dataHead;

  if (!p7_config->pack_func(pMessageBuf, pPackedBuf, packedBufLen, config)) {
    return -1;
  }

  return (int32_t)(pMessageHeader->message_length);
}

static bool aerial_insert_dl_tti_test_mode(uint8_t *packed_buf, uint32_t packed_buf_len, int *len_fapi)
{
  const uint32_t fapi_header_len = 8;
  const uint32_t dl_tti_test_mode_offset = fapi_header_len + sizeof(uint16_t) + sizeof(uint16_t);

  if (packed_buf == NULL || len_fapi == NULL || *len_fapi < 6) {
    return false;
  }

  const uint32_t total_len = fapi_header_len + (uint32_t)*len_fapi;
  if (total_len + 1 > packed_buf_len) {
    LOG_E(NFAPI_VNF,
          "DL_TTI.request Aerial testMode insert would exceed buffer: total=%u buffer=%u\n",
          total_len + 1,
          packed_buf_len);
    return false;
  }

  memmove(packed_buf + dl_tti_test_mode_offset + 1,
          packed_buf + dl_tti_test_mode_offset,
          total_len - dl_tti_test_mode_offset);
  packed_buf[dl_tti_test_mode_offset] = 0; // Aerial test mode disabled.
  *len_fapi += 1;

  uint8_t *length_field = packed_buf + 4;
  return push32((uint32_t)*len_fapi, &length_field, packed_buf + packed_buf_len) > 0;
}

bool aerial_nr_send_p7_message(vnf_p7_t *vnf_p7, nfapi_nr_p7_message_header_t *header)
{
  // Common to both cases, we can set it now
  // In most cases we don't need the data pool, only the CPU_MSG
  nv_ipc_msg_t send_msg = {.msg_id = header->message_id, .data_pool = NV_IPC_MEMPOOL_CPU_MSG, .cell_id = 0};
  // Check if TX_DATA request, if true, need to pack to data_buf
  if (header->message_id == NFAPI_NR_PHY_MSG_TYPE_TX_DATA_REQUEST) {
    // for this we need the secondary CPU_DATA pool
    send_msg.data_pool = NV_IPC_MEMPOOL_CPU_DATA;
    // Allocate the message after setting the data pool
    if (!allocate_msg(&send_msg)) {
      LOG_E(NFAPI_VNF, "Error in allocating nvipc message\n");
      return false;
    }

    nfapi_nr_tx_data_request_t *pNfapiMsg = (nfapi_nr_tx_data_request_t *)header;
    uint64_t size = 0;
    for (int i = 0; i < pNfapiMsg->Number_of_PDUs; ++i) {
      size += pNfapiMsg->pdu_list[i].PDU_length;
    }
    AssertFatal(size <= get_cpu_data_buf_size(), "Message data larger than available buffer, tried to pack %" PRId64, size);
    int32_t data_len = 0;
    int32_t len_FAPI = aerial_pack_tx_data_request(header,
                                                   send_msg.msg_buf,
                                                   send_msg.data_buf,
                                                   get_cpu_msg_buf_size(),
                                                   get_cpu_data_buf_size(),
                                                   &vnf_p7->_public.codec_config,
                                                   ((nfapi_vnf_p7_config_t *)vnf_p7),
                                                   &data_len);

    // Set both lengths
    send_msg.msg_len = len_FAPI + 8; // adding 8 to account for the size of the FAPI header
    send_msg.data_len = data_len;

    if (len_FAPI <= 0) {
      LOG_E(NFAPI_VNF, "Problem packing TX_DATA_request\n");
      release_msg(&send_msg);
      return false;
    }
    // Send
    return send_nvipc_msg(&send_msg);
  } else {
    send_msg.data_len = 0;
    send_msg.data_buf = NULL;
    // Allocate the message
    if (!allocate_msg(&send_msg)) {
      LOG_E(NFAPI_VNF, "Error in allocating nvipc message\n");
      return false;
    }
    // Pack directly into it
    nfapi_vnf_p7_config_t* p7_config = (nfapi_vnf_p7_config_t *)vnf_p7;
    int len_FAPI = p7_config->pack_func(header, send_msg.msg_buf, get_cpu_msg_buf_size(), &vnf_p7->_public.codec_config);
    if (len_FAPI <= 0) {
      LOG_E(NFAPI_VNF, "Problem packing message 0x%02x\n", header->message_id);
      release_msg(&send_msg);
      return false;
    }
    if (header->message_id == NFAPI_NR_PHY_MSG_TYPE_DL_TTI_REQUEST
        && !aerial_insert_dl_tti_test_mode(send_msg.msg_buf, get_cpu_msg_buf_size(), &len_FAPI)) {
      LOG_E(NFAPI_VNF, "Problem adapting DL_TTI.request for Aerial testMode field\n");
      release_msg(&send_msg);
      return false;
    }
    // Set the length
    send_msg.msg_len = len_FAPI + 8; // adding 8 to account for the size of the FAPI header
    // Send
    return send_nvipc_msg(&send_msg);
  }
}
