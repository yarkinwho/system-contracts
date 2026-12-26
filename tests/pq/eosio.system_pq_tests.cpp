#include <boost/test/unit_test.hpp>
#include <eosio/chain/authorization_manager.hpp>

#include "eosio.system_tester.hpp"

using namespace eosio_system;

BOOST_AUTO_TEST_SUITE(eosio_system_pq_tests)

BOOST_FIXTURE_TEST_CASE( updateauth_with_pq_keys, eosio_system_tester ) try {
   const auto alice = "alice1111111"_n;
   const permission_level active{alice, config::active_name};
   const permission_level owner{alice, config::owner_name};
   const auto& auth = control->get_authorization_manager();

   base_tester::push_action( config::system_account_name, "limitauthchg"_n, alice, mvo()
      ("account", alice)
      ("allow_perms", vector<name>{owner.permission, active.permission})
      ("disallow_perms", vector<name>{}) );

   auto update = [&]( const authority& new_auth, name authorized_by ) {
      return mvo()("account", alice)("permission", active.permission)("parent", owner.permission)
                  ("auth", new_auth)("authorized_by", authorized_by);
   };

   auto check_key = [&]( const private_key_type& signer ) {
      const auto key = signer.get_public_key();
      const auto id = key.to_key_id();

      // The optional authorized_by field follows the variable-size authority.
      BOOST_REQUIRE_EXCEPTION( set_authority( alice, active.permission, authority(key) ),
                               eosio_assert_message_exception,
                               eosio_assert_message_is( "authorized_by is required for this account" ) );
      base_tester::push_action( config::system_account_name, "updateauth"_n, vector<permission_level>{owner},
                                update( authority(key), owner.permission ) );
      BOOST_REQUIRE( auth.get_permission(active).auth.to_authority() == authority(id) );

      // Retain the ID and change its weight using only the new active key.
      const authority weighted( 2, {{id, 2}} );
      auto change_weight = [&]( name authorized_by ) {
         signed_transaction trx;
         trx.actions.emplace_back( get_action( config::system_account_name, "updateauth"_n, {active},
                                               update( weighted, authorized_by ) ) );
         set_transaction_headers(trx);
         trx.sign( signer, control->get_chain_id() );
         return push_transaction(trx);
      };

      BOOST_REQUIRE_THROW( change_weight(owner.permission), missing_auth_exception );
      BOOST_REQUIRE( auth.get_permission(active).auth.to_authority() == authority(id) );
      BOOST_REQUIRE( change_weight(active.permission) );
      produce_block();
      BOOST_REQUIRE( auth.get_permission(active).auth.to_authority() == weighted );
   };

   check_key( private_key_type::generate_mldsa87() );
   check_key( private_key_type::generate_falcon1024() );
   check_key( private_key_type::generate_mldsa65() );
   check_key( private_key_type::generate_falcon512() );
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_SUITE_END()
