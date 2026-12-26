#include <boost/test/unit_test.hpp>
#include <eosio/chain/finalizer_keys.hpp>
#include <fc/crypto/base64.hpp>
#include <fc/crypto/hex.hpp>
#include <fc/crypto/ripemd160.hpp>

#include "eosio.system_tester.hpp"

using namespace eosio_system;

BOOST_AUTO_TEST_SUITE(eosio_system_pq_finalizer_tests)

const name alice = "alice1111111"_n;
const name bob   = "bob111111111"_n;

struct pq_finalizer_tester : eosio_system_tester {
   struct registration {
      std::string          key;
      std::string          proof;
      std::vector<uint8_t> raw_key;
   };

   static std::string encode( const std::vector<uint8_t>& raw, const std::string& suffix ) {
      std::string data( reinterpret_cast<const char*>(raw.data()), raw.size() );
      const auto checksum = fc::ripemd160::hash( data + suffix );
      data.append( checksum.data(), sizeof(uint32_t) );
      return fc::base64url_encode(data);
   }

   registration make_registration( name account, finalizer_algorithm algorithm ) {
      const auto key = finalizer_private_key::generate(algorithm);
      const auto public_key = key.get_public_key();
      const auto& raw = public_key.raw_data();
      fc::sha256::encoder encoder;
      fc::raw::pack( encoder, control->get_chain_id() );
      fc::raw::pack( encoder, account.to_uint64_t() );
      encoder.write( reinterpret_cast<const char*>(raw.data()), raw.size() );
      const auto proof = key.sign_proof( encoder.result().to_uint8_span() );

      static const std::string types[] = { "BLS", "MLDSA87", "FALCON1024", "MLDSA65", "FALCON512" };
      const auto& type = types[static_cast<uint32_t>(algorithm)];
      return { "PUB_" + type + "_B64_" + encode(raw, type),
               "POP_" + type + "_B64_" + encode(proof, type + "_POP"), raw };
   }

   action_result register_key( name account, const registration& reg ) {
      return push_action( account, "regfinkey"_n, mvo()("finalizer_name", account)
                          ("finalizer_key", reg.key)("proof_of_possession", reg.proof) );
   }

   action_result key_action( name account, name action, const registration& reg ) {
      return push_action( account, action, mvo()("finalizer_name", account)("finalizer_key", reg.key) );
   }

   fc::variant finalizer( name account, uint64_t format ) {
      const auto data = get_row_by_account( "eosio"_n, name(format), "finalizers"_n, account );
      return data.empty() ? fc::variant() : abi_ser.binary_to_variant(
         "finalizer_info", data, abi_serializer::create_yield_function(abi_serializer_max_time) );
   }

   fc::variant finalizer_key( uint64_t id, uint64_t format ) {
      const auto data = get_row_by_id( "eosio"_n, name(format), "finkeys"_n, id );
      return data.empty() ? fc::variant() : abi_ser.binary_to_variant(
         "finalizer_key_info", data, abi_serializer::create_yield_function(abi_serializer_max_time) );
   }
};

BOOST_FIXTURE_TEST_CASE( separate_block_and_finalizer_keys, pq_finalizer_tester ) try {
   auto register_producer = [&]( const public_key_type& key ) {
      return push_action( alice, "regproducer"_n, mvo()("producer", alice)("producer_key", key)
                          ("url", "")("location", 0) );
   };
   const auto falcon = private_key_type::generate_falcon512().get_public_key();
   const auto mldsa = private_key_type::generate_mldsa87().get_public_key();
   const auto unsupported = wasm_assert_msg("unsupported block signing key");
   BOOST_REQUIRE_EQUAL( unsupported, register_producer(falcon) );
   BOOST_REQUIRE_EQUAL( unsupported, register_producer(mldsa.to_key_id()) );
   BOOST_REQUIRE_EQUAL( unsupported, register_producer(mldsa) );
   BOOST_REQUIRE_EQUAL( success(), regproducer(alice) );
} FC_LOG_AND_RETHROW()

BOOST_FIXTURE_TEST_CASE( register_all_formats, pq_finalizer_tester ) try {
   BOOST_REQUIRE_EQUAL( success(), regproducer(alice) );
   BOOST_REQUIRE_EQUAL( success(), buyrambytes("eosio"_n, alice, 32768) );

   // Each format selects its first key independently. Key IDs are global.
   for( uint32_t format = 1; format <= 4; ++format ) {
      const auto reg = make_registration( alice, pq_algorithm(format) );
      BOOST_REQUIRE_EQUAL( success(), register_key(alice, reg) );
      const auto info = finalizer( alice, format );
      const auto row = finalizer_key( format - 1, format );
      BOOST_REQUIRE_EQUAL( format - 1, info["active_key_id"].as_uint64() );
      BOOST_REQUIRE_EQUAL( 1u, info["finalizer_key_count"].as_uint64() );
      BOOST_REQUIRE_EQUAL( alice.to_string(), row["finalizer_name"].as_string() );
      BOOST_REQUIRE( row["finalizer_key"].as_string().empty() );
      const auto raw = fc::to_hex( reinterpret_cast<const char*>(reg.raw_key.data()), reg.raw_key.size() );
      BOOST_REQUIRE_EQUAL( raw, info["active_key_binary"].as_string() );
      BOOST_REQUIRE_EQUAL( raw, row["finalizer_key_binary"].as_string() );
   }
   BOOST_REQUIRE( get_row_by_account("eosio"_n, "eosio"_n, "finalizers"_n, alice).empty() );
   BOOST_REQUIRE( get_row_by_id("eosio"_n, "eosio"_n, "lastpropfins"_n, 0).empty() );
} FC_LOG_AND_RETHROW()

BOOST_FIXTURE_TEST_CASE( check_proof_and_encoding, pq_finalizer_tester ) try {
   const auto reg = make_registration( alice, finalizer_algorithm::mldsa87 );
   BOOST_REQUIRE_EQUAL( wasm_assert_msg("finalizer alice1111111 is not a registered producer"), register_key(alice, reg) );
   BOOST_REQUIRE_EQUAL( success(), regproducer(alice) );
   BOOST_REQUIRE_EQUAL( success(), regproducer(bob) );
   BOOST_REQUIRE_EQUAL( error("missing authority of alice1111111"), push_action(bob, "regfinkey"_n,
                        mvo()("finalizer_name", alice)("finalizer_key", reg.key)("proof_of_possession", reg.proof)) );
   BOOST_REQUIRE_EQUAL( wasm_assert_msg("proof of possession check failed"), register_key(bob, reg) );

   auto invalid = reg;
   invalid.key = "PUB_UNKNOWN_B64_";
   BOOST_REQUIRE_EQUAL( wasm_assert_msg("unsupported PQ finalizer algorithm"), register_key(alice, invalid) );
   invalid = reg;
   invalid.proof = make_registration( alice, finalizer_algorithm::falcon512 ).proof;
   BOOST_REQUIRE_EQUAL( wasm_assert_msg("PQ finalizer proof does not match key algorithm"), register_key(alice, invalid) );
   invalid = reg;
   auto& checksum = invalid.proof[invalid.proof.size() - 3];
   checksum = checksum == 'A' ? 'B' : 'A';
   BOOST_REQUIRE_EQUAL( wasm_assert_msg("invalid PQ finalizer checksum"), register_key(alice, invalid) );

   // The last base64url character of this key has four unused bits.
   invalid = reg;
   ++invalid.key.back();
   BOOST_REQUIRE_EQUAL( wasm_assert_msg("non-canonical PQ finalizer encoding"), register_key(alice, invalid) );
   BOOST_REQUIRE( finalizer(alice, 1).is_null() );
   BOOST_REQUIRE_EQUAL( success(), register_key(alice, reg) );
   BOOST_REQUIRE( register_key(alice, reg).starts_with(wasm_assert_msg("duplicate finalizer key")) );
   BOOST_REQUIRE_EQUAL( 1u, finalizer(alice, 1)["finalizer_key_count"].as_uint64() );
} FC_LOG_AND_RETHROW()

BOOST_FIXTURE_TEST_CASE( select_and_remove_keys, pq_finalizer_tester ) try {
   BOOST_REQUIRE_EQUAL( success(), regproducer(alice) );
   BOOST_REQUIRE_EQUAL( success(), regproducer(bob) );
   const auto first = make_registration( alice, finalizer_algorithm::falcon512 );
   const auto next = make_registration( alice, finalizer_algorithm::falcon512 );
   const auto other = make_registration( bob, finalizer_algorithm::falcon512 );
   BOOST_REQUIRE_EQUAL( success(), register_key(alice, first) );
   BOOST_REQUIRE_EQUAL( success(), register_key(alice, next) );
   BOOST_REQUIRE_EQUAL( success(), register_key(bob, other) );
   BOOST_REQUIRE_EQUAL( 0u, finalizer(alice, 4)["active_key_id"].as_uint64() );
   BOOST_REQUIRE( key_action(alice, "actfinkey"_n, other).starts_with(
      wasm_assert_msg("finalizer key was not registered by the finalizer")) );
   BOOST_REQUIRE_EQUAL( wasm_assert_msg("cannot delete an active key unless it is the last registered finalizer key, has 2 keys"),
                        key_action(alice, "delfinkey"_n, first) );
   BOOST_REQUIRE_EQUAL( success(), key_action(alice, "actfinkey"_n, next) );
   BOOST_REQUIRE_EQUAL( 1u, finalizer(alice, 4)["active_key_id"].as_uint64() );
   BOOST_REQUIRE_EQUAL( success(), key_action(alice, "delfinkey"_n, first) );
   BOOST_REQUIRE( finalizer_key(0, 4).is_null() );
   BOOST_REQUIRE_EQUAL( success(), key_action(alice, "delfinkey"_n, next) );
   BOOST_REQUIRE( finalizer(alice, 4).is_null() );
   BOOST_REQUIRE_EQUAL( 2u, finalizer(bob, 4)["active_key_id"].as_uint64() );
} FC_LOG_AND_RETHROW()

BOOST_FIXTURE_TEST_CASE( approve_elected_policy, pq_finalizer_tester ) try {
   auto select = [&]( name signer, uint64_t algorithm, const fc::sha256& digest = {} ) {
      return push_action( signer, "setfinalgo"_n, mvo()("algorithm", algorithm)("policy_digest", digest.str()) );
   };
   BOOST_REQUIRE_EQUAL( error("missing authority of eosio"), select(alice, 4) );
   BOOST_REQUIRE_EQUAL( wasm_assert_msg("expected a PQ finalizer algorithm"), select("eosio"_n, 0) );
   BOOST_REQUIRE_EQUAL( wasm_assert_msg("expected a PQ finalizer algorithm"), select("eosio"_n, 5) );
   BOOST_REQUIRE_EQUAL( wasm_assert_msg("waiting for a stable elected committee"), select("eosio"_n, 4) );

   const auto producer = active_and_vote_producers(1).front();
   BOOST_REQUIRE_EQUAL( success(), stake(alice, producer, core_sym::from_string("1000.0000"), core_sym::from_string("1000.0000")) );
   const auto [priv, pub, pop] = get_bls_key(producer);
   BOOST_REQUIRE_EQUAL( success(), register_key(producer, {pub.to_string(), pop.to_string(), {}}) );
   BOOST_REQUIRE_EQUAL( success(), push_action("eosio"_n, "switchtosvnn"_n, mvo()) );
   BOOST_REQUIRE_EQUAL( wasm_assert_msg("missing target key for an elected producer"), select("eosio"_n, 4) );

   // Pack the source and target formats, threshold and one unit-weight authority.
   auto approval = [&]( const registration& reg ) {
      fc::sha256::encoder encoder;
      fc::raw::pack( encoder, std::make_tuple(uint64_t{0}, uint64_t{4}, uint64_t{1}, fc::unsigned_int(1),
                                              producer.to_string(), uint64_t{1}, reg.raw_key) );
      return encoder.result();
   };
   const auto first = make_registration( producer, finalizer_algorithm::falcon512 );
   const auto next = make_registration( producer, finalizer_algorithm::falcon512 );
   BOOST_REQUIRE_EQUAL( success(), register_key(producer, first) );
   BOOST_REQUIRE_EQUAL( success(), register_key(producer, next) );
   BOOST_REQUIRE_EQUAL( success(), key_action(producer, "actfinkey"_n, next) );
   BOOST_REQUIRE_EQUAL( wasm_assert_msg("finalizer policy changed since approval"), select("eosio"_n, 4, approval(first)) );

   // A producer cannot replace the approved key in the same block as the algorithm change.
   signed_transaction trx;
   trx.actions.emplace_back( get_action( "eosio"_n, "setfinalgo"_n, {{"eosio"_n, config::active_name}},
                                         mvo()("algorithm", 4)("policy_digest", approval(next).str()) ) );
   trx.actions.emplace_back( get_action( "eosio"_n, "actfinkey"_n, {{producer, config::active_name}},
                                         mvo()("finalizer_name", producer)("finalizer_key", first.key) ) );
   set_transaction_headers(trx);
   trx.sign( get_private_key("eosio"_n, "active"), control->get_chain_id() );
   trx.sign( get_private_key(producer, "active"), control->get_chain_id() );
   BOOST_REQUIRE_EXCEPTION( push_transaction(trx), eosio_assert_message_exception,
                            eosio_assert_message_is("finalizer algorithm already changed in this block") );

   BOOST_REQUIRE_EQUAL( success(), select("eosio"_n, 4, approval(next)) );
   const auto state = control->get_finalizer_state();
   BOOST_REQUIRE( state && !state->proposed_policies.empty() );
   const auto& policy = *state->proposed_policies.back().second;
   BOOST_REQUIRE( policy.algorithm() == finalizer_algorithm::falcon512 );
   BOOST_REQUIRE_EQUAL( 1u, policy.finalizers.size() );
   BOOST_REQUIRE( policy.finalizers.front().public_key.raw_data() == next.raw_key );
   BOOST_REQUIRE_EQUAL( wasm_assert_msg("finalizer algorithm already selected"), select("eosio"_n, 4) );
   BOOST_REQUIRE_EQUAL( success(), key_action(producer, "delfinkey"_n, first) );
   BOOST_REQUIRE_EQUAL( wasm_assert_msg("cannot delete a key in the last proposed finalizer policy"),
                        key_action(producer, "delfinkey"_n, next) );
} FC_LOG_AND_RETHROW()

BOOST_FIXTURE_TEST_CASE( full_mldsa87_committee, pq_finalizer_tester ) try {
   auto producers = active_and_vote_producers();
   for( const auto& bp : producers ) {
      const auto [priv, pub, pop] = get_bls_key(bp);
      BOOST_REQUIRE_EQUAL( success(), register_key(bp, {pub.to_string(), pop.to_string(), {}}) );
   }
   BOOST_REQUIRE_EQUAL( success(), push_action("eosio"_n, "switchtosvnn"_n, mvo()) );
   produce_blocks(504);

   // Register the largest keys in reverse producer order. The policy follows registration IDs.
   std::reverse( producers.begin(), producers.end() );
   fc::sha256::encoder encoder;
   fc::raw::pack( encoder, std::make_tuple(uint64_t{0}, uint64_t{1}, uint64_t{15}, fc::unsigned_int(21)) );
   for( const auto& bp : producers ) {
      BOOST_REQUIRE_EQUAL( success(), buyrambytes("eosio"_n, bp, 16384) );
      BOOST_REQUIRE_EQUAL( success(), stake(alice, bp, core_sym::from_string("1000.0000"), core_sym::from_string("1000.0000")) );
      const auto reg = make_registration( bp, finalizer_algorithm::mldsa87 );
      BOOST_REQUIRE_EQUAL( success(), register_key(bp, reg) );
      fc::raw::pack( encoder, std::make_tuple(bp.to_string(), uint64_t{1}, reg.raw_key) );
   }

   BOOST_REQUIRE_EQUAL( success(), push_action("eosio"_n, "setfinalgo"_n,
                        mvo()("algorithm", 1)("policy_digest", encoder.result().str())) );
   const auto state = control->get_finalizer_state();
   BOOST_REQUIRE( state && !state->proposed_policies.empty() );
   const auto& policy = *state->proposed_policies.back().second;
   BOOST_REQUIRE( policy.algorithm() == finalizer_algorithm::mldsa87 );
   BOOST_REQUIRE_EQUAL( 15u, policy.threshold );
   BOOST_REQUIRE_EQUAL( producers.size(), policy.finalizers.size() );
   for( size_t i = 0; i < producers.size(); ++i ) {
      BOOST_REQUIRE_EQUAL( producers[i].to_string(), policy.finalizers[i].description );
      BOOST_REQUIRE_EQUAL( 2592u, policy.finalizers[i].public_key.raw_data().size() );
   }
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_SUITE_END()
