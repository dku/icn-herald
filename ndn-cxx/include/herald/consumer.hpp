/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * This file is part of the HERALD library (MIT License, see LICENSE).
 */

#ifndef HERALD_CONSUMER_HPP
#define HERALD_CONSUMER_HPP

#include "herald/herald.hpp"

#include <ndn-cxx/face.hpp>
#include <ndn-cxx/interest-filter.hpp>
#include <ndn-cxx/security/validator.hpp>

#include <optional>

namespace herald {

/**
 * @brief The subscriber end of HERALD: bootstraps through the discovery
 * alias, follows one-way notifications, and verifies every state's
 * signature, anti-rollback, and history chain before applying it.
 */
class Consumer : boost::noncopyable
{
public:
  using DecryptHook = std::function<std::vector<uint8_t>(
    const std::vector<uint8_t>& payload, const ndn::Name& stateName)>;

  Consumer(ndn::Face& face, const ndn::Name& prefix, const ndn::Name& path,
           ndn::security::Validator& validator);

  /** @brief Register the notification handler on the sync prefix. */
  void
  start();

  /** @brief Bootstrap via the discovery alias and fetch the current state. */
  void
  discover();

  /** @brief Fetch, validate, and apply a state object. */
  void
  fetchState(const ndn::Name& stateName);

  void
  setUpdateCallback(std::function<void(const StateRecord&)> callback);

  void
  setErrorCallback(std::function<void(const std::string&)> callback);

  /** @brief Confidential-state decryption hook (ICW). */
  void
  setDecryptHook(DecryptHook hook);

  const HeldState&
  held() const;

private:
  void
  onNotification(const ndn::InterestFilter& filter, const ndn::Interest& interest);

  void
  onStateData(const ndn::Name& stateName, const ndn::Data& data);

  void
  applyOrWalk(const ndn::Name& stateName, const StateRecord& record,
              const std::vector<uint8_t>& payload);

  void
  walkChain(uint64_t nextSeq, const StateRecord& targetRecord,
            const std::vector<uint8_t>& targetPayload, ndn::Name prevName,
            std::array<uint8_t, DIGEST_LENGTH> prevDigest);

  void
  apply(const StateRecord& record, const std::vector<uint8_t>& storedPayload);

  void
  fail(const std::string& what);

private:
  ndn::Face& m_face;
  ndn::Name m_prefix;
  ndn::Name m_path;
  ndn::security::Validator& m_validator;
  DecryptHook m_decryptHook;
  std::function<void(const StateRecord&)> m_onUpdate;
  std::function<void(const std::string&)> m_onError;

  std::optional<HeldState> m_held;
};

} // namespace herald

#endif // HERALD_CONSUMER_HPP
