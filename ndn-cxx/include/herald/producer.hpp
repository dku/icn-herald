/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * This file is part of the HERALD library (MIT License, see LICENSE).
 */

#ifndef HERALD_PRODUCER_HPP
#define HERALD_PRODUCER_HPP

#include "herald/herald.hpp"

#include <ndn-cxx/face.hpp>
#include <ndn-cxx/interest-filter.hpp>
#include <ndn-cxx/security/key-chain.hpp>
#include <ndn-cxx/security/signing-helpers.hpp>

#include <map>

namespace herald {

/**
 * @brief The publisher-authoritative end of HERALD: signs one state record
 * per release, serves state objects and the bootstrap alias, and sends
 * one-way notifications to the dataset's sync prefix.
 */
class Producer : boost::noncopyable
{
public:
  using EncryptHook = std::function<std::vector<uint8_t>(
    const std::vector<uint8_t>& record, const ndn::Name& stateName)>;

  Producer(ndn::Face& face, const ndn::Name& prefix, const ndn::Name& path,
           ndn::KeyChain& keyChain,
           const ndn::security::SigningInfo& signingInfo,
           std::string group, uint64_t epoch);

  /** @brief Register the interest filter for state objects and discovery. */
  void
  start();

  /**
   * @brief Sign and store the next state record and send the one-way
   * notification. Returns the new state object name.
   */
  ndn::Name
  publishRelease(const ndn::Name& manifestName);

  /** @brief The current state object name (empty before the first release). */
  ndn::Name
  lastStateName() const;

  /** @brief Enable confidential state: encrypt the record via the hook. */
  void
  setConfidential(EncryptHook hook);

  /**
   * @brief Sign notification Interests (default true).
   *
   * ndn-cxx 0.9 encodes a signed Interest's SignatureInfo/SignatureValue
   * as trailing name components, which ndnd's parser rejects. State
   * signatures are the mandatory security anchor; receivers verify them.
   * Set to false when interworking with ndnd-based consumers.
   */
  void
  setSignNotifications(bool enable);

private:
  void
  onInterest(const ndn::InterestFilter& filter, const ndn::Interest& interest);

private:
  ndn::Face& m_face;
  ndn::Name m_prefix;
  ndn::Name m_path;
  ndn::KeyChain& m_keyChain;
  ndn::security::SigningInfo m_signingInfo;
  std::string m_group;
  uint64_t m_epoch;
  bool m_confidential = false;
  EncryptHook m_encryptHook;
  bool m_signNotifications = true;

  uint64_t m_seq = 0;
  ndn::Name m_lastStateName;
  std::array<uint8_t, DIGEST_LENGTH> m_lastDigest{};
  std::map<std::string, ndn::Data> m_stored;   // state name -> signed Data
};

} // namespace herald

#endif // HERALD_PRODUCER_HPP
