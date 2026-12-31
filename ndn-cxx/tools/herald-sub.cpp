/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * HERALD demo subscriber: bootstraps via the discovery alias, then follows
 * notifications; validates every state signature and the history chain.
 */

#include <herald/herald.hpp>
#include <herald/consumer.hpp>

#include <ndn-cxx/face.hpp>
#include <ndn-cxx/security/certificate-fetcher-offline.hpp>
#include <ndn-cxx/security/validation-policy.hpp>
#include <ndn-cxx/security/validator-config.hpp>
#include <ndn-cxx/security/validator.hpp>
#include <ndn-cxx/transport/unix-transport.hpp>

#include <openssl/evp.h>

#include <fstream>
#include <iostream>
#include <memory>

namespace {

std::string
writeValidatorConfig(const std::string& certFile, const std::string& workDir)
{
  std::string configFile = workDir + "/herald-validator.conf";
  std::ofstream out(configFile);
  out << "herald\n{\n  trust-anchor\n  {\n    type any\n    file \""
      << certFile << "\"\n  }\n}\n";
  return configFile;
}

/**
 * @brief Interop validator: verifies raw Ed25519 signatures against a
 * fixed public key (the Go producer's key), with no certificate chain.
 */
class RawEd25519Policy : public ndn::security::ValidationPolicy
{
public:
  explicit RawEd25519Policy(std::vector<uint8_t> pubKey)
    : m_pubKey(std::move(pubKey))
  {
  }

  void
  checkPolicy(const ndn::Data& data,
              const std::shared_ptr<ndn::security::ValidationState>& state,
              const ndn::security::ValidationPolicy::ValidationContinuation& continueValidation) final
  {
    if (data.getSignatureInfo().getSignatureType() != ndn::tlv::SignatureEd25519) {
      state->fail(ndn::security::ValidationError(
        ndn::security::ValidationError::INVALID_SIGNATURE,
        "not an Ed25519 signature"));
      return;
    }
    auto wire = data.wireEncode();
    // covered part per the NDN spec: the Name..SignatureInfo elements,
    // WITHOUT the outer Data TLV header. Walk the elements so all
    // pointers stay in wire's buffer.
    size_t coveredStart = 0;
    size_t coveredLen = 0;
    bool found = false;
    for (auto it = wire.elements_begin(); it != wire.elements_end(); ++it) {
      if (it == wire.elements_begin()) {
        coveredStart = static_cast<size_t>(it->begin() - wire.begin());
      }
      if (it->type() == ndn::tlv::SignatureValue) {
        coveredLen = static_cast<size_t>(it->begin() - wire.begin()) - coveredStart;
        found = true;
        break;
      }
    }
    if (!found) {
      state->fail(ndn::security::ValidationError(
        ndn::security::ValidationError::INVALID_SIGNATURE,
        "no SignatureValue element"));
      return;
    }
    bool ok = verifyEd25519(wire.data() + coveredStart, coveredLen,
                            data.getSignatureValue());
    if (ok) {
      continueValidation(nullptr, state);
    }
    else {
      state->fail(ndn::security::ValidationError(
        ndn::security::ValidationError::INVALID_SIGNATURE,
        "Ed25519 signature invalid"));
    }
  }

  void
  checkPolicy(const ndn::Interest&,
              const std::shared_ptr<ndn::security::ValidationState>&,
              const ndn::security::ValidationPolicy::ValidationContinuation&) final
  {
  }

private:
  bool
  verifyEd25519(const uint8_t* msg, size_t msgLen,
                const ndn::Block& signatureValue)
  {
    EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(
      EVP_PKEY_ED25519, nullptr, m_pubKey.data(), m_pubKey.size());
    if (!pkey) return false;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    bool ok = EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, pkey) == 1 &&
              EVP_DigestVerify(ctx, signatureValue.value(), signatureValue.value_size(),
                               msg, msgLen) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
  }

  std::vector<uint8_t> m_pubKey;
};

} // anonymous namespace

void
run(ndn::Face& face, herald::Consumer& consumer, uint64_t targetSeq)
{
  consumer.setUpdateCallback([&face, targetSeq](const herald::StateRecord& record) {
    std::cout << "HERALD-UPDATE: seq= " << record.seq
              << " manifest= " << record.manifestName << std::endl;
    if (targetSeq > 0 && record.seq >= targetSeq) {
      std::cout << "HERALD-DONE: seq= " << record.seq << std::endl;
      face.shutdown();   // graceful exit (avoids SIGTERM teardown crash)
    }
  });
  consumer.setErrorCallback([](const std::string& what) {
    std::cout << "HERALD-ERROR: " << what << std::endl;
  });
  consumer.start();
  std::cout << "HERALD-SUB-READY" << std::endl;
  consumer.discover();
  face.processEvents();
}

int
main(int argc, char** argv)
{
  std::string faceUri = "unix:///tmp/ndn-herald/nfd.sock";
  std::string baseStr = "/dku/blog/post";
  std::string certFile = "/tmp/ndn-herald/herald-pub.cert";
  std::string pubKeyHex = "";
  std::string workDir = "/tmp/ndn-herald";
  uint64_t targetSeq = 0;
  if (argc > 1) faceUri = argv[1];
  if (argc > 2) baseStr = argv[2];
  if (argc > 3) certFile = argv[3];
  if (argc > 4) pubKeyHex = argv[4];
  if (argc > 5) workDir = argv[5];
  if (argc > 6) targetSeq = std::stoull(argv[6]);

  try {
    auto transport = ndn::UnixTransport::create(faceUri);
    ndn::Face face(transport);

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

    std::unique_ptr<ndn::security::ValidationPolicy> policy;
    if (!pubKeyHex.empty()) {
      // interop mode: verify raw Ed25519 against the Go producer's key
      std::vector<uint8_t> pubKey;
      for (size_t i = 0; i + 1 < pubKeyHex.size(); i += 2) {
        pubKey.push_back(static_cast<uint8_t>(
          std::stoul(pubKeyHex.substr(i, 2), nullptr, 16)));
      }
      policy = std::make_unique<RawEd25519Policy>(std::move(pubKey));
    }
    ndn::security::Validator validator(
      std::move(policy), std::make_unique<ndn::security::CertificateFetcherOffline>());
    if (pubKeyHex.empty()) {
      ndn::ValidatorConfig validatorConfig(face);
      validatorConfig.load(writeValidatorConfig(certFile, workDir), "herald");
      herald::Consumer consumer(face, prefix, path, validatorConfig);
      run(face, consumer, targetSeq);
    }
    else {
      herald::Consumer consumer(face, prefix, path, validator);
      run(face, consumer, targetSeq);
    }
  }
  catch (const std::exception& e) {
    std::cerr << "ERROR: " << e.what() << std::endl;
    return 1;
  }
  return 0;
}
