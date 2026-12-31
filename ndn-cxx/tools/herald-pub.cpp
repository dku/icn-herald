/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * HERALD demo publisher: signs one state record per release, serves the
 * discovery alias and state objects, and announces each release with a
 * one-way notification.
 */

#include <herald/herald.hpp>
#include <herald/producer.hpp>

#include <ndn-cxx/face.hpp>
#include <ndn-cxx/security/key-chain.hpp>
#include <ndn-cxx/security/pib/pib.hpp>
#include <ndn-cxx/security/pib/identity.hpp>
#include <ndn-cxx/security/signing-helpers.hpp>
#include <ndn-cxx/transport/unix-transport.hpp>
#include <ndn-cxx/util/io.hpp>

#include <chrono>
#include <iostream>
#include <thread>

int
main(int argc, char** argv)
{
  std::string faceUri = "unix:///tmp/ndn-herald/nfd.sock";
  std::string baseStr = "/dku/blog/post";
  std::string group = "demo";
  uint64_t epoch = 1;
  int count = 8;
  int intervalMs = 250;
  std::string certFile = "/tmp/ndn-herald/herald-pub.cert";
  std::string spkiFile = "";
  if (argc > 1) faceUri = argv[1];
  if (argc > 2) baseStr = argv[2];
  if (argc > 3) group = argv[3];
  if (argc > 4) epoch = std::stoull(argv[4]);
  if (argc > 5) count = std::stoi(argv[5]);
  if (argc > 6) intervalMs = std::stoi(argv[6]);
  if (argc > 7) certFile = argv[7];
  if (argc > 8) spkiFile = argv[8];

  bool signNotifications = true;
  if (argc > 9 && std::string(argv[9]) == "unsigned") {
    signNotifications = false;
  }

  try {
    auto transport = ndn::UnixTransport::create(faceUri);
    ndn::Face face(transport);
    ndn::KeyChain keyChain;

    ndn::Name base(baseStr);
    if (base.size() < 2) {
      std::cerr << "ERROR: dataset base needs publisher prefix and path" << std::endl;
      return 1;
    }
    ndn::Name prefix;
    prefix.append(base[0]); // Name(Component) parses the wire as a Name TLV: append instead
    ndn::Name path;
    for (size_t i = 1; i < base.size(); ++i) {
      path.append(base[i]);
    }

    // Unique identity per run: ndn-cxx 0.9's createIdentity throws a TLV
    // parse error (rather than a clean error) when the identity exists.
    auto timestamp = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
    auto identityName = ndn::Name("/dku/herald-demo-" + std::to_string(timestamp));

    auto identity = keyChain.createIdentity(identityName);
    auto cert = identity.getDefaultKey().getDefaultCertificate();
    ndn::io::save(cert, certFile);
    if (!spkiFile.empty()) {
      // the certificate content IS the SPKI DER of the public key;
      // write it raw for cross-stack consumers (Go interop)
      auto spki = cert.getContent();
      std::ofstream spkiOut(spkiFile, std::ios::binary);
      spkiOut.write(reinterpret_cast<const char*>(spki.value()), spki.value_size());
    }

    herald::Producer producer(face, prefix, path, keyChain,
                              ndn::signingByIdentity(identity), group, epoch);
    producer.setSignNotifications(signNotifications);
    producer.start();

    std::cout << "HERALD-PUB-READY" << std::endl;
    for (int seq = 1; seq <= count; ++seq) {
      ndn::Name manifest(path);
      herald::appendText(manifest, "v=rel" + std::to_string(seq));
      herald::appendText(manifest, "manifest");
      ndn::Name stateName = producer.publishRelease(
        ndn::Name(prefix).append(manifest));
      std::cout << "HERALD-PUB: released seq= " << seq
                << " state= " << stateName << std::endl;
      if (intervalMs > 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(intervalMs));
      }
    }

    face.processEvents();
  }
  catch (const std::exception& e) {
    std::cerr << "ERROR: " << e.what() << std::endl;
    return 1;
  }
  return 0;
}
