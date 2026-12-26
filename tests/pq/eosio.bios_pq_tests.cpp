#include <boost/test/unit_test.hpp>
#include <eosio/chain/finalizer_keys.hpp>

#include "contracts.hpp"

using namespace eosio::chain;
using namespace eosio::chain::literals;
using namespace eosio::testing;

BOOST_AUTO_TEST_SUITE(eosio_bios_pq_tests)

struct pq_bios_tester : tester {
   pq_bios_tester() {
      create_accounts( {"alice"_n, "bob"_n} );
      set_code( config::system_account_name, contracts::pq_bios_wasm() );
      set_abi( config::system_account_name, contracts::pq_bios_abi().data() );
      produce_block();
   }

   fc::mutable_variant_object registration( name account, finalizer_algorithm algorithm ) {
      const auto key = finalizer_private_key::generate(algorithm);
      const auto public_key = key.get_public_key();
      const auto& raw_key = public_key.raw_data();
      fc::sha256::encoder encoder;
      fc::raw::pack( encoder, control->get_chain_id() );
      fc::raw::pack( encoder, account.to_uint64_t() );
      encoder.write( reinterpret_cast<const char*>(raw_key.data()), raw_key.size() );
      const auto proof = key.sign_proof( encoder.result().to_uint8_span() );

      return fc::mutable_variant_object()
         ("account", account)("key_id", 1)
         ("public_key", fc::to_hex(reinterpret_cast<const char*>(raw_key.data()), raw_key.size()))
         ("proof", fc::to_hex(reinterpret_cast<const char*>(proof.data()), proof.size()));
   }

   fc::mutable_variant_object member( name account ) {
      return fc::mutable_variant_object()("account", account)("key_id", 1)("weight", 1);
   }
};

BOOST_FIXTURE_TEST_CASE( register_and_propose, pq_bios_tester ) try {
   const auto alice = registration( "alice"_n, finalizer_algorithm::mldsa87 );
   const auto bob = registration( "bob"_n, finalizer_algorithm::falcon1024 );
   auto wrong_account = alice;
   wrong_account["account"] = "bob"_n;
   BOOST_REQUIRE_THROW( push_action( "eosio"_n, "regpqkey"_n, "bob"_n, alice ), missing_auth_exception );
   BOOST_REQUIRE_EXCEPTION( push_action( "eosio"_n, "regpqkey"_n, "bob"_n, wrong_account ),
                            eosio_assert_message_exception, eosio_assert_message_is( "proof of possession failed" ) );
   BOOST_REQUIRE( push_action( "eosio"_n, "regpqkey"_n, "alice"_n, alice ) );
   BOOST_REQUIRE( push_action( "eosio"_n, "regpqkey"_n, "bob"_n, bob ) );
   produce_block();
   BOOST_REQUIRE_EXCEPTION( push_action( "eosio"_n, "regpqkey"_n, "alice"_n, alice ),
                            eosio_assert_message_exception, eosio_assert_message_is( "key ID already registered" ) );

   auto policy = fc::mutable_variant_object()("threshold", 2)("finalizers", fc::variants{member("alice"_n), member("bob"_n)});
   BOOST_REQUIRE_THROW( push_action( "eosio"_n, "setpqfin"_n, "alice"_n, policy ), missing_auth_exception );
   BOOST_REQUIRE_EXCEPTION( push_action( "eosio"_n, "setpqfin"_n, "eosio"_n, policy ),
                            eosio_assert_message_exception, eosio_assert_message_is( "Mixed finalizer algorithms are not supported" ) );
   policy["finalizers"] = fc::variants{member("alice"_n)};
   BOOST_REQUIRE_EXCEPTION( push_action( "eosio"_n, "setpqfin"_n, "eosio"_n, policy ),
                            eosio_assert_message_exception, eosio_assert_message_is( "invalid finalizer policy threshold" ) );
   policy["threshold"] = 1;
   BOOST_REQUIRE( push_action( "eosio"_n, "setpqfin"_n, "eosio"_n, policy ) );

   // Removing a registration does not revoke a policy that has already been proposed.
   const auto remove = fc::mutable_variant_object()("account", "alice"_n)("key_id", 1);
   BOOST_REQUIRE_THROW( push_action( "eosio"_n, "delpqkey"_n, "bob"_n, remove ), missing_auth_exception );
   BOOST_REQUIRE( push_action( "eosio"_n, "delpqkey"_n, "alice"_n, remove ) );
   produce_block();
   const auto state = control->get_finalizer_state();
   BOOST_REQUIRE( state && !state->proposed_policies.empty() );
   BOOST_REQUIRE( state->proposed_policies.back().second->algorithm() == finalizer_algorithm::mldsa87 );
   BOOST_REQUIRE_EXCEPTION( push_action( "eosio"_n, "setpqfin"_n, "eosio"_n, policy ),
                            eosio_assert_message_exception, eosio_assert_message_is( "key is not registered" ) );
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_SUITE_END()
