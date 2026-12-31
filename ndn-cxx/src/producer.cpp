/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * This file is part of the HERALD library (MIT License, see LICENSE).
 */

#include "herald/producer.hpp"

#include <ndn-cxx/util/time.hpp>

namespace herald {

using namespace ndn::time_literals;

Producer::Producer(ndn::Face& face, const ndn::Name& prefix,
                   const ndn::Name& path, ndn::KeyChain& keyChain,
                   const ndn::security::SigningInfo& signingInfo,
                   std::string group, uint64_t epoch)
  : m_face(face)
  , m_prefix(prefix)
  , m_path(path)
  , m_keyChain(keyChain)
  , m_signingInfo(signingInfo)
  , m_group(std::move(group))
  , m_epoch(epoch)
{
}

void
Producer::start()
{
  m_face.setInterestFilter(makeSyncPrefix(m_prefix, m_path),
                           [this](const auto& filter, const auto& interest) {
                             onInterest(filter, interest);
                           });
  // ndn-cxx 0.9's setInterestFilter does not auto-register the prefix in
  // this configuration; register the route explicitly.
  m_face.registerPrefix(makeSyncPrefix(m_prefix, m_path), nullptr, nullptr);
}

ndn::Name
Producer::lastStateName() const
{
  return m_lastStateName;
}

void
Producer::setConfidential(EncryptHook hook)
{
  m_confidential = true;
  m_encryptHook = std::move(hook);
}

void
Producer::setSignNotifications(bool enable)
{
  m_signNotifications = enable;
}

ndn::Name
Producer::publishRelease(const ndn::Name& manifestName)
{
  ++m_seq;
  ndn::Name stateName = makeStateName(m_prefix, m_path, m_seq);

  StateRecord record;
  record.flags = m_confidential ? FLAG_CONFIDENTIAL : 0;
  record.seq = m_seq;
  record.manifestName = manifestName;
  if (m_seq > 1) {
    record.predName = m_lastStateName;
  }
  record.predDigest = m_lastDigest;
  record.group = m_group;
  record.epoch = m_epoch;

  std::vector<uint8_t> stored = encodeStateRecord(record);
  if (m_confidential && m_encryptHook) {
    stored = m_encryptHook(stored, stateName);
  }

  ndn::Data data(stateName);
  data.setContentType(ndn::tlv::ContentType_Blob);
  data.setContent(ndn::span<const uint8_t>(stored.data(), stored.size()));
  m_keyChain.sign(data, m_signingInfo);

  m_stored[stateName.toUri()] = data;
  m_lastStateName = stateName;
  m_lastDigest = payloadDigest(stored);

  // One-way notification: an Interest carrying the state name; it is
  // never answered with Data. Signed unless disabled for ndnd interop.
  ndn::Interest notification(makeSyncPrefix(m_prefix, m_path), 2_s);
  notification.setApplicationParameters(stateName.wireEncode());
  if (m_signNotifications) {
    m_keyChain.sign(notification, m_signingInfo);
  }
  m_face.expressInterest(notification,
                         [](const auto&, const auto&) {},
                         [](const auto&, const auto&) {},
                         [](const auto&) {});

  return stateName;
}

void
Producer::onInterest(const ndn::InterestFilter&, const ndn::Interest& interest)
{
  if (interest.getName() == makeDiscoveryName(m_prefix, m_path)) {
    if (m_lastStateName.empty()) return;   // no release yet
    ndn::Data data(interest.getName());
    data.setContentType(ndn::tlv::ContentType_Blob);
    data.setFreshnessPeriod(0_ms);
    auto stateWire = m_lastStateName.wireEncode();
    data.setContent(ndn::span<const uint8_t>(stateWire.data(), stateWire.size()));
    m_keyChain.sign(data, m_signingInfo);
    m_face.put(data);
    return;
  }
  auto it = m_stored.find(interest.getName().toUri());
  if (it != m_stored.end()) {
    m_face.put(it->second);
  }
}

} // namespace herald
