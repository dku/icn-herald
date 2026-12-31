/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * HERALD unit tests: record codec, names, and the chain logic
 * (anti-rollback, gap catch-up, chain mismatch) over an in-memory fetch.
 */

#include <herald/herald.hpp>

#include <iostream>
#include <map>
#include <string>

static int failures = 0;

#define CHECK(cond, what)                                                      \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::cerr << "FAIL: " << what << std::endl;                              \
      ++failures;                                                              \
    }                                                                          \
  } while (false)

static ndn::Name
mkName(const std::string& str)
{
  return ndn::Name(str);
}

static ndn::Name
mkManifest(const ndn::Name& base, int seq)
{
  ndn::Name name(base);
  herald::appendText(name, "v=rel" + std::to_string(seq));
  herald::appendText(name, "manifest");
  return name;
}

static void
testNames()
{
  ndn::Name prefix("/dku");
  ndn::Name path("/blog/post");
  // toUri() percent-escapes the '=' of the raw generic component
  CHECK(herald::makeStateName(prefix, path, 47).toUri() ==
          "/dku/blog/post/_sync/v%3D47",
        "state name");
  CHECK(herald::makeDiscoveryName(prefix, path).toUri() ==
          "/dku/blog/post/_sync/latest",
        "discovery name");
  CHECK(herald::makeSyncPrefix(prefix, path).toUri() ==
          "/dku/blog/post/_sync",
        "sync prefix");
  auto seq = herald::parseStateSeq(herald::makeStateName(prefix, path, 47));
  CHECK(seq && *seq == 47, "parse state seq");
  CHECK(!herald::parseStateSeq(ndn::Name("/dku/blog/post/_sync/latest")),
        "discovery name must not parse as state");
}

static void
testCodec()
{
  ndn::Name base("/dku/blog/post");
  herald::StateRecord record;
  record.flags = herald::FLAG_CONFIDENTIAL;
  record.seq = 5;
  record.manifestName = mkManifest(base, 5);
  record.predName = herald::makeStateName(ndn::Name("/dku"),
                                          ndn::Name("/blog/post"), 4);
  record.group = "course";
  record.epoch = 7;
  auto wire = herald::encodeStateRecord(record);
  auto decoded = herald::decodeStateRecord(wire);
  CHECK(decoded.flags == record.flags && decoded.seq == record.seq,
        "codec flags/seq");
  CHECK(decoded.manifestName == record.manifestName, "codec manifest");
  CHECK(decoded.predName == record.predName, "codec predecessor");
  CHECK(decoded.predDigest == record.predDigest, "codec digest");
  CHECK(decoded.group == "course" && decoded.epoch == 7, "codec group/epoch");

  bool threw = false;
  try {
    herald::decodeStateRecord({2, 0});
  }
  catch (const std::exception&) {
    threw = true;
  }
  CHECK(threw, "bad version fails closed");

  threw = false;
  herald::StateRecord badFlags;
  badFlags.flags = 0x80;
  badFlags.seq = 1;
  auto badWire = herald::encodeStateRecord(badFlags);
  try {
    herald::decodeStateRecord(badWire);
  }
  catch (const std::exception&) {
    threw = true;
  }
  CHECK(threw, "reserved flags fail closed");
}

struct ChainWorld
{
  ndn::Name base{"/dku/blog/post"};
  std::map<std::string, herald::StateRecord> records;
  std::map<std::string, std::vector<uint8_t>> payloads;

  ChainWorld()
  {
    ndn::Name prevName;
    std::array<uint8_t, herald::DIGEST_LENGTH> prevDigest{};
    for (uint64_t seq = 1; seq <= 4; ++seq) {
      auto stateName = herald::makeStateName(base, {}, seq);
      herald::StateRecord record;
      record.seq = seq;
      record.manifestName = mkManifest(base, static_cast<int>(seq));
      record.predName = prevName;
      record.predDigest = prevDigest;
      record.group = "g";
      record.epoch = 3;
      auto wire = herald::encodeStateRecord(record);
      payloads[stateName.toUri()] = wire;
      prevName = stateName;
      prevDigest = herald::payloadDigest(wire);
      records[stateName.toUri()] = record;
    }
  }

  bool
  fetch(const ndn::Name& name, herald::StateRecord& record,
        std::vector<uint8_t>& payload)
  {
    auto it = payloads.find(name.toUri());
    if (it == payloads.end()) return false;
    record = records.at(name.toUri());
    payload = it->second;
    return true;
  }
};

static void
testChain()
{
  ChainWorld world;
  auto fetchFn = [&world](const ndn::Name& name, herald::StateRecord& record,
                          std::vector<uint8_t>& payload) {
    return world.fetch(name, record, payload);
  };

  // apply seq 4 across a gap from seq 1
  herald::HeldState held;
  held.seq = 1;
  held.digest = herald::payloadDigest(
    world.payloads.at(herald::makeStateName(world.base, {}, 1).toUri()));
  herald::HeldState next;
  auto result = herald::checkAndAdvance(
    &held, world.base,
    world.records.at(herald::makeStateName(world.base, {}, 4).toUri()),
    world.payloads.at(herald::makeStateName(world.base, {}, 4).toUri()),
    fetchFn, next);
  CHECK(result == herald::ChainResult::Apply && next.seq == 4, "gap apply");

  // stale states are ignored
  held.seq = 3;
  held.digest = herald::payloadDigest(
    world.payloads.at(herald::makeStateName(world.base, {}, 3).toUri()));
  result = herald::checkAndAdvance(
    &held, world.base,
    world.records.at(herald::makeStateName(world.base, {}, 2).toUri()),
    world.payloads.at(herald::makeStateName(world.base, {}, 2).toUri()),
    fetchFn, next);
  CHECK(result == herald::ChainResult::Ignore, "stale state ignored");

  // chain mismatch is rejected
  held.seq = 1;
  held.digest = herald::payloadDigest(
    world.payloads.at(herald::makeStateName(world.base, {}, 1).toUri()));
  auto bad = world.records.at(herald::makeStateName(world.base, {}, 2).toUri());
  bad.predDigest[0] ^= 0x01;
  world.payloads[herald::makeStateName(world.base, {}, 2).toUri()] =
    herald::encodeStateRecord(bad);
  bool threw = false;
  try {
    herald::checkAndAdvance(
      &held, world.base,
      world.records.at(herald::makeStateName(world.base, {}, 4).toUri()),
      world.payloads.at(herald::makeStateName(world.base, {}, 4).toUri()),
      fetchFn, next);
  }
  catch (const std::exception&) {
    threw = true;
  }
  CHECK(threw, "chain mismatch rejected");

  // first contact accepts the current state on signature alone
  result = herald::checkAndAdvance(
    nullptr, world.base,
    world.records.at(herald::makeStateName(world.base, {}, 4).toUri()),
    world.payloads.at(herald::makeStateName(world.base, {}, 4).toUri()),
    fetchFn, next);
  CHECK(result == herald::ChainResult::Apply && next.seq == 4,
        "first contact accepts");
}

int
main()
{
  testNames();
  testCodec();
  testChain();
  if (failures == 0) {
    std::cout << "HERALD-TEST: PASS" << std::endl;
    return 0;
  }
  std::cout << "HERALD-TEST: FAIL (" << failures << ")" << std::endl;
  return 1;
}
