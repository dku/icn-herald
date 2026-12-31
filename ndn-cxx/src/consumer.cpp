/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * This file is part of the HERALD library (MIT License, see LICENSE).
 */

#include "herald/consumer.hpp"

#include <ndn-cxx/encoding/block-helpers.hpp>
#include <ndn-cxx/util/time.hpp>

namespace herald {

using namespace ndn::time_literals;

Consumer::Consumer(ndn::Face& face, const ndn::Name& prefix,
                   const ndn::Name& path, ndn::security::Validator& validator)
  : m_face(face)
  , m_prefix(prefix)
  , m_path(path)
  , m_validator(validator)
{
}

void
Consumer::start()
{
  m_face.setInterestFilter(makeSyncPrefix(m_prefix, m_path),
                           [this](const auto& filter, const auto& interest) {
                             onNotification(filter, interest);
                           });
  // ndn-cxx 0.9's setInterestFilter does not auto-register the prefix in
  // this configuration; register the route explicitly.
  m_face.registerPrefix(makeSyncPrefix(m_prefix, m_path), nullptr, nullptr);
}

void
Consumer::setUpdateCallback(std::function<void(const StateRecord&)> callback)
{
  m_onUpdate = std::move(callback);
}

void
Consumer::setErrorCallback(std::function<void(const std::string&)> callback)
{
  m_onError = std::move(callback);
}

void
Consumer::setDecryptHook(DecryptHook hook)
{
  m_decryptHook = std::move(hook);
}

const HeldState&
Consumer::held() const
{
  static const HeldState EMPTY;
  return m_held ? *m_held : EMPTY;
}

void
Consumer::fail(const std::string& what)
{
  if (m_onError) {
    m_onError(what);
  }
}

void
Consumer::discover()
{
  ndn::Interest interest(makeDiscoveryName(m_prefix, m_path), 4_s);
  interest.setMustBeFresh(true);
  m_face.expressInterest(
    interest,
    [this](const auto&, const auto& data) {
      auto content = data.getContent();
      try {
        ndn::Name stateName(ndn::Block(
          ndn::span<const uint8_t>(content.value(), content.value_size())));
        fetchState(stateName);
      }
      catch (const std::exception& e) {
        fail(std::string("invalid discovery answer: ") + e.what());
      }
    },
    [this](const auto&, const auto& nack) { fail("discovery nack"); },
    [this](const auto&) { fail("discovery timeout"); });
}

void
Consumer::onNotification(const ndn::InterestFilter&, const ndn::Interest& interest)
{
  if (!interest.hasApplicationParameters()) return;
  auto appParam = interest.getApplicationParameters();
  try {
    ndn::Name stateName(ndn::Block(
      ndn::span<const uint8_t>(appParam.value(), appParam.value_size())));
    fetchState(stateName);
  }
  catch (const std::exception&) {
    // not a state name; ignore
  }
}

void
Consumer::fetchState(const ndn::Name& stateName)
{
  if (!parseStateSeq(stateName)) {
    fail("not a state name: " + stateName.toUri());
    return;
  }
  ndn::Interest interest(stateName, 4_s);
  interest.setCanBePrefix(false);
  m_face.expressInterest(
    interest,
    [this, stateName](const auto&, const auto& data) { onStateData(stateName, data); },
    [this](const auto&, const auto& nack) { fail("state fetch nack"); },
    [this](const auto&) { fail("state fetch timeout"); });
}

void
Consumer::onStateData(const ndn::Name& stateName, const ndn::Data& data)
{
  m_validator.validate(
    data,
    [this, stateName](const ndn::Data& validData) {
      auto content = validData.getContent();
      std::vector<uint8_t> payload(content.value(), content.value() + content.value_size());
      std::vector<uint8_t> recordWire = payload;
      if (payload.size() >= 2 && (payload[1] & FLAG_CONFIDENTIAL)) {
        if (!m_decryptHook) {
          fail("confidential state without decrypt hook");
          return;
        }
        recordWire = m_decryptHook(payload, stateName);
      }
      StateRecord record;
      try {
        record = decodeStateRecord(recordWire);
      }
      catch (const std::exception& e) {
        fail(std::string("state parse failed: ") + e.what());
        return;
      }
      applyOrWalk(stateName, record, payload);
    },
    [this](const auto&, const auto& reason) {
      fail("state signature invalid: " + reason.getInfo());
    });
}

void
Consumer::applyOrWalk(const ndn::Name& stateName, const StateRecord& record,
                      const std::vector<uint8_t>& payload)
{
  if (!m_held) {
    apply(record, payload);
    return;
  }
  if (record.seq <= m_held->seq) {
    return;   // anti-rollback: stale state
  }
  ndn::Name prevName = makeStateName(makeBaseName(m_prefix, m_path), {}, m_held->seq);
  if (record.seq == m_held->seq + 1) {
    if (record.predName != prevName || record.predDigest != m_held->digest) {
      fail("history chain mismatch");
      return;
    }
    apply(record, payload);
    return;
  }
  walkChain(m_held->seq + 1, record, payload, prevName, m_held->digest);
}

void
Consumer::walkChain(uint64_t nextSeq, const StateRecord& targetRecord,
                    const std::vector<uint8_t>& targetPayload, ndn::Name prevName,
                    std::array<uint8_t, DIGEST_LENGTH> prevDigest)
{
  ndn::Name kName = makeStateName(makeBaseName(m_prefix, m_path), {}, nextSeq);
  ndn::Interest interest(kName, 4_s);
  m_face.expressInterest(
    interest,
    [this, nextSeq, targetRecord, targetPayload, prevName, prevDigest, kName](
      const auto&, const auto& data) mutable {
      m_validator.validate(
        data,
        [this, nextSeq, targetRecord, targetPayload, prevName, prevDigest, kName](
          const ndn::Data& validData) mutable {
          auto content = validData.getContent();
          std::vector<uint8_t> payload(content.value(),
                                       content.value() + content.value_size());
          std::vector<uint8_t> recordWire = payload;
          if (payload.size() >= 2 && (payload[1] & FLAG_CONFIDENTIAL)) {
            if (!m_decryptHook) {
              fail("confidential state without decrypt hook");
              return;
            }
            recordWire = m_decryptHook(payload, kName);
          }
          StateRecord kRecord;
          try {
            kRecord = decodeStateRecord(recordWire);
          }
          catch (const std::exception& e) {
            fail(std::string("chain state parse failed: ") + e.what());
            return;
          }
          if (kRecord.predName != prevName || kRecord.predDigest != prevDigest) {
            fail("history chain mismatch at seq " + std::to_string(nextSeq));
            return;
          }
          auto kDigest = payloadDigest(payload);
          if (nextSeq + 1 == targetRecord.seq) {
            if (targetRecord.predName != kName || targetRecord.predDigest != kDigest) {
              fail("history chain mismatch");
              return;
            }
            apply(targetRecord, targetPayload);
          }
          else {
            walkChain(nextSeq + 1, targetRecord, targetPayload, kName, kDigest);
          }
        },
        [this](const auto&, const auto& reason) {
          fail("chain state signature invalid: " + reason.getInfo());
        });
    },
    [this](const auto&, const auto&) { fail("chain state fetch nack"); },
    [this](const auto&) { fail("chain state fetch timeout"); });
}

void
Consumer::apply(const StateRecord& record, const std::vector<uint8_t>& storedPayload)
{
  m_held = HeldState{record.seq, payloadDigest(storedPayload),
                     record.manifestName};
  if (m_onUpdate) {
    m_onUpdate(record);
  }
}

} // namespace herald
