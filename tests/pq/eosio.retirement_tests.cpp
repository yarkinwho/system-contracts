#include <boost/test/unit_test.hpp>
#include <eosio/chain/authorization_manager.hpp>

#include "eosio.system_tester.hpp"

using namespace eosio_system;

BOOST_AUTO_TEST_SUITE(eosio_retirement_tests)

struct retirement_tester : eosio_system_tester {
   void check_retirement( builtin_protocol_feature_t feature ) {
      const auto alice = "alice1111111"_n;
      const auto k1 = get_private_key( alice, "active" );
      const auto pq = private_key_type::generate_mldsa87();
      const bool retire_k1 = feature == builtin_protocol_feature_t::disable_k1_transaction_signatures;
      const auto& retired = retire_k1 ? k1 : pq;
      const auto& allowed = retire_k1 ? pq : k1;
      set_authority( alice, config::active_name, authority( 1, {{k1.get_public_key(), 1}, {pq.get_public_key(), 1}} ) );
      produce_block();

      auto make_update = [&]( name permission, const private_key_type& signer ) {
         signed_transaction trx;
         trx.actions.emplace_back( vector<permission_level>{{alice, config::active_name}},
                                   updateauth{alice, permission, config::active_name, authority(pq.get_public_key())} );
         set_transaction_headers(trx);
         trx.sign( signer, control->get_chain_id() );
         return trx;
      };

      const auto digest = control->get_protocol_feature_manager().get_builtin_digest(feature);
      BOOST_REQUIRE(digest);
      const auto data = mvo()("feature_digest", *digest);
      BOOST_REQUIRE_THROW( base_tester::push_action( config::system_account_name, "activate"_n, alice, data ),
                           missing_auth_exception );
      base_tester::push_action( config::system_account_name, "activate"_n, config::system_account_name, data );

      // Both signatures remain valid in the block containing eosio::activate.
      BOOST_REQUIRE( !control->is_builtin_activated(feature) );
      auto before_k1 = make_update( "beforek"_n, k1 );
      auto before_pq = make_update( "beforepq"_n, pq );
      BOOST_REQUIRE( push_transaction(before_k1) );
      BOOST_REQUIRE( push_transaction(before_pq) );
      auto after = make_update( "after"_n, retired );
      produce_block();

      // A transaction signed before activation is subject to the new rule at execution.
      BOOST_REQUIRE( control->is_builtin_activated(feature) );
      BOOST_REQUIRE_THROW( push_transaction(after), disabled_signature_type );
      after.sign( allowed, control->get_chain_id() );
      BOOST_REQUIRE_THROW( push_transaction(after), disabled_signature_type );
      const auto& auth = control->get_authorization_manager();
      BOOST_REQUIRE( !auth.find_permission({alice, "after"_n}) );

      after.signatures.erase( after.signatures.begin() );
      BOOST_REQUIRE( push_transaction(after) );
      const auto block = produce_block();
      BOOST_REQUIRE( chain_has_transaction(after.id()) );
      BOOST_REQUIRE( auth.get_permission({alice, "after"_n}).auth.to_authority() == authority(pq.get_public_key().to_key_id()) );
      BOOST_REQUIRE_EQUAL( block->producer_signature.which(), 0u );
   }
};

BOOST_FIXTURE_TEST_CASE( retire_k1, retirement_tester ) try {
   check_retirement( builtin_protocol_feature_t::disable_k1_transaction_signatures );
} FC_LOG_AND_RETHROW()

BOOST_FIXTURE_TEST_CASE( retire_mldsa87, retirement_tester ) try {
   check_retirement( builtin_protocol_feature_t::disable_mldsa87_transaction_signatures );
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_SUITE_END()
