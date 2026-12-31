/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * This file is part of the HERALD library (MIT License, see LICENSE).
 */

#include "herald/herald.hpp"

#include <ndn-cxx/encoding/block-helpers.hpp>
#include <ndn-cxx/encoding/buffer-stream.hpp>

#include <openssl/evp.h>

#include <stdexcept>

namespace herald {

void
appendText(ndn::Name& name, const std::string& text)
{
  name.append(ndn::span<const uint8_t>(
    reinterpret_cast<const uint8_t*>(text.data()), text.size()));
}

ndn::Name
makeBaseName(const ndn::Name& prefix, const ndn::Name& path)
{
  ndn::Name name(prefix);
  name.append(path);
  return name;
}

ndn::Name
makeStateName(const ndn::Name& prefix, const ndn::Name& path, uint64_t seq)
{
  ndn::Name name = makeBaseName(prefix, path);
  appendText(name, SYNC_COMPONENT);
  appendText(name, "v=" + std::to_string(seq));
  return name;
}

ndn::Name
makeDiscoveryName(const ndn::Name& prefix, const ndn::Name& path)
{
  ndn::Name name = makeBaseName(prefix, path);
  appendText(name, SYNC_COMPONENT);
  appendText(name, LATEST_COMPONENT);
  return name;
}

ndn::Name
makeSyncPrefix(const ndn::Name& prefix, const ndn::Name& path)
{
  ndn::Name name = makeBaseName(prefix, path);
  appendText(name, SYNC_COMPONENT);
  return name;
}

std::optional<uint64_t>
parseStateSeq(const ndn::Name& name)
{
  if (name.size() < 2) return std::nullopt;
  const auto& last = name[-1];
  if (last.isGeneric() && last.value_size() > 2) {
    std::string text(reinterpret_cast<const char*>(last.value()),
                     last.value_size());
    if (text.compare(0, 2, "v=") == 0) {
      try {
        return std::stoull(text.substr(2));
      }
      catch (...) {
        return std::nullopt;
      }
    }
  }
  return std::nullopt;
}

std::vector<uint8_t>
encodeStateRecord(const StateRecord& record)
{
  std::vector<uint8_t> out;
  out.reserve(64);
  out.push_back(PROFILE_VERSION);
  out.push_back(record.flags);
  auto putU32 = [&out](uint32_t v) {
    for (int i = 3; i >= 0; --i) out.push_back(static_cast<uint8_t>(v >> (8 * i)));
  };
  auto putU16 = [&out](uint16_t v) {
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v));
  };
  putU32(static_cast<uint32_t>(record.seq));
  ndn::Block manifestWire = record.manifestName.wireEncode();
  putU16(static_cast<uint16_t>(manifestWire.size()));
  out.insert(out.end(), manifestWire.begin(), manifestWire.end());
  ndn::Block predWire = record.predName.wireEncode();
  putU16(static_cast<uint16_t>(predWire.size()));
  out.insert(out.end(), predWire.begin(), predWire.end());
  out.insert(out.end(), record.predDigest.begin(), record.predDigest.end());
  out.push_back(static_cast<uint8_t>(record.group.size()));
  out.insert(out.end(), record.group.begin(), record.group.end());
  putU32(static_cast<uint32_t>(record.epoch));
  return out;
}

StateRecord
decodeStateRecord(const std::vector<uint8_t>& wire)
{
  StateRecord record;
  auto fail = [](const char* what) {
    throw std::runtime_error(std::string("HERALD state record: ") + what);
  };
  auto getU32 = [&wire](size_t& pos) {
    if (pos + 4 > wire.size()) throw std::runtime_error("truncated state record");
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v = (v << 8) | wire[pos++];
    return v;
  };
  auto getU16 = [&wire](size_t& pos) {
    if (pos + 2 > wire.size()) throw std::runtime_error("truncated state record");
    uint16_t v = static_cast<uint16_t>((wire[pos] << 8) | wire[pos + 1]);
    pos += 2;
    return v;
  };

  if (wire.size() < 2 || wire[0] != PROFILE_VERSION) fail("bad profile version");
  record.flags = wire[1];
  if (record.flags & ~uint8_t(FLAG_CONFIDENTIAL)) fail("reserved state flag set");
  size_t pos = 2;
  record.seq = getU32(pos);
  uint16_t manifestLen = getU16(pos);
  if (pos + manifestLen > wire.size()) fail("truncated manifest name");
  try {
    record.manifestName = ndn::Name(ndn::Block(
      ndn::span<const uint8_t>(wire.data() + pos, manifestLen)));
  }
  catch (...) {
    fail("invalid manifest name");
  }
  pos += manifestLen;
  uint16_t predLen = getU16(pos);
  if (pos + predLen > wire.size()) fail("truncated predecessor name");
  if (predLen > 0) {
    try {
      record.predName = ndn::Name(ndn::Block(
        ndn::span<const uint8_t>(wire.data() + pos, predLen)));
    }
    catch (...) {
      fail("invalid predecessor name");
    }
  }
  pos += predLen;
  if (pos + DIGEST_LENGTH > wire.size()) fail("truncated predecessor digest");
  std::copy(wire.begin() + pos, wire.begin() + pos + DIGEST_LENGTH,
            record.predDigest.begin());
  pos += DIGEST_LENGTH;
  if (pos >= wire.size()) fail("truncated group");
  uint8_t groupLen = wire[pos++];
  if (pos + groupLen + 4 > wire.size()) fail("truncated group/epoch");
  record.group.assign(wire.begin() + pos, wire.begin() + pos + groupLen);
  pos += groupLen;
  record.epoch = getU32(pos);
  return record;
}

std::array<uint8_t, DIGEST_LENGTH>
payloadDigest(const std::vector<uint8_t>& payload)
{
  std::array<uint8_t, DIGEST_LENGTH> digest{};
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  unsigned int digestLen = 0;
  EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
  EVP_DigestUpdate(ctx, payload.data(), payload.size());
  EVP_DigestFinal_ex(ctx, digest.data(), &digestLen);
  EVP_MD_CTX_free(ctx);
  return digest;
}

ChainResult
checkAndAdvance(const HeldState* held, const ndn::Name& base,
                const StateRecord& record, const std::vector<uint8_t>& payload,
                const std::function<bool(const ndn::Name&, StateRecord&,
                                         std::vector<uint8_t>&)>& fetch,
                HeldState& next)
{
  auto digest = payloadDigest(payload);

  if (held != nullptr && record.seq <= held->seq) {
    next = *held;
    return ChainResult::Ignore;
  }

  if (held != nullptr) {
    ndn::Name prevName = makeStateName(base, {}, held->seq);
    auto prevDigest = held->digest;
    for (uint64_t k = held->seq + 1; k < record.seq; ++k) {
      ndn::Name kName = makeStateName(base, {}, k);
      StateRecord kRecord;
      std::vector<uint8_t> kPayload;
      if (!fetch(kName, kRecord, kPayload)) {
        throw std::runtime_error("chain fetch failed at seq " + std::to_string(k));
      }
      if (kRecord.predName != prevName || kRecord.predDigest != prevDigest) {
        throw std::runtime_error("history chain mismatch at seq " + std::to_string(k));
      }
      prevName = kName;
      prevDigest = payloadDigest(kPayload);
    }
    if (record.predName != prevName || record.predDigest != prevDigest) {
      throw std::runtime_error("history chain mismatch");
    }
  }

  next.seq = record.seq;
  next.digest = digest;
  next.manifestName = record.manifestName;
  return ChainResult::Apply;
}

} // namespace herald
