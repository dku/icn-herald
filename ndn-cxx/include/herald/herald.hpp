/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * This file is part of the HERALD (History-chained Efficient Release
 * Announcement and Ledger Delivery) library.
 *
 * HERALD is free software: you can redistribute it and/or modify it under the
 * terms of the MIT License, as found in LICENSE.
 */

#ifndef HERALD_HERALD_HPP
#define HERALD_HERALD_HPP

#include <ndn-cxx/name.hpp>

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

/**
 * @brief HERALD/1 wire profile: dataset synchronization at release
 * granularity for NDN.
 *
 * A producer signs one state record per release
 * (/<prefix>/<path>/_sync/v=<seq>), announces it with a one-way signed
 * Interest to the dataset's sync prefix, and consumers verify signature,
 * anti-rollback, and the predecessor-digest history chain before acting.
 * No forwarder changes are required; state objects are ordinary cacheable
 * Data, and signatures and chain digests cover the stored payload, so
 * replicas can verify chains without keys.
 *
 * All name components are raw generic components; use appendText() rather
 * than Name::append(string), whose URI parser treats "x=y" as a typed
 * component.
 */
namespace herald {

constexpr uint8_t PROFILE_VERSION = 1;
constexpr uint8_t FLAG_CONFIDENTIAL = 0x01;
constexpr size_t DIGEST_LENGTH = 32;

const std::string SYNC_COMPONENT = "_sync";
const std::string LATEST_COMPONENT = "latest";

/** @brief Append raw bytes as a generic component (no URI parsing). */
void
appendText(ndn::Name& name, const std::string& text);

/** @brief The dataset base name (publisher prefix + path). */
ndn::Name
makeBaseName(const ndn::Name& prefix, const ndn::Name& path);

/** @brief State object name for a seq#. */
ndn::Name
makeStateName(const ndn::Name& prefix, const ndn::Name& path, uint64_t seq);

/** @brief Bootstrap alias name. */
ndn::Name
makeDiscoveryName(const ndn::Name& prefix, const ndn::Name& path);

/** @brief Sync prefix (notification Interest target). */
ndn::Name
makeSyncPrefix(const ndn::Name& prefix, const ndn::Name& path);

/** @brief Extract the seq# from a state name, if it has the right shape. */
std::optional<uint64_t>
parseStateSeq(const ndn::Name& name);

/**
 * @brief The content of a dataset state object (plaintext).
 */
struct StateRecord
{
  uint8_t flags = 0;
  uint64_t seq = 0;
  ndn::Name manifestName;
  ndn::Name predName;                       // empty for seq 1
  std::array<uint8_t, DIGEST_LENGTH> predDigest{};

  std::string group;
  uint64_t epoch = 0;
};

/**
 * @brief Encode a state record: [ver | flags | seq | manifestNameLen |
 * manifestName | predNameLen | predName | predDigest | groupLen | group |
 * epoch].
 */
std::vector<uint8_t>
encodeStateRecord(const StateRecord& record);

/** @brief Decode a state record; throws std::runtime_error on failure. */
StateRecord
decodeStateRecord(const std::vector<uint8_t>& wire);

/** @brief SHA-256 over the stored payload (the chain digest). */
std::array<uint8_t, DIGEST_LENGTH>
payloadDigest(const std::vector<uint8_t>& payload);

/** @brief A consumer's held dataset state. */
struct HeldState
{
  uint64_t seq = 0;
  std::array<uint8_t, DIGEST_LENGTH> digest{};
  ndn::Name manifestName;
};

enum class ChainResult
{
  Apply,   ///< the state advances the held state
  Ignore   ///< the state is stale (anti-rollback)
};

/**
 * @brief Verify anti-rollback and the history chain for a record whose
 * signature has already been verified.
 *
 * fetch is called only for gaps; it must return the parsed record and the
 * stored payload of an intermediate state, or false on failure. Returns
 * ChainResult::Ignore for stale states, ChainResult::Apply with the new
 * held state on success; throws std::runtime_error on chain mismatch.
 */
ChainResult
checkAndAdvance(const HeldState* held, const ndn::Name& base,
                const StateRecord& record, const std::vector<uint8_t>& payload,
                const std::function<bool(const ndn::Name&, StateRecord&,
                                         std::vector<uint8_t>&)>& fetch,
                HeldState& next);

} // namespace herald

#endif // HERALD_HERALD_HPP
