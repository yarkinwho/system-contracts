#include <eosio.system/native.hpp>

#include <eosio/check.hpp>

namespace eosiosystem {

#ifdef SYSTEM_ENABLE_PQ
   // updateauth decodes the CDT public_key variant before reading authorized_by.
   // The release and PQ builds of CDT can have the same version number.
   static_assert( std::is_same_v<std::variant_alternative_t<3, public_key>, eosio::mldsa87_public_key> &&
                  std::is_same_v<std::variant_alternative_t<4, public_key>, eosio::falcon1024_public_key> &&
                  std::is_same_v<std::variant_alternative_t<5, public_key>, eosio::mldsa65_public_key> &&
                  std::is_same_v<std::variant_alternative_t<6, public_key>, eosio::falcon512_public_key> &&
                  std::is_same_v<std::variant_alternative_t<7, public_key>, eosio::pq_key_id> &&
                  std::is_same_v<std::variant_alternative_t<8, public_key>, eosio::pq_key_id> &&
                  std::is_same_v<std::variant_alternative_t<9, public_key>, eosio::pq_key_id> &&
                  std::is_same_v<std::variant_alternative_t<10, public_key>, eosio::pq_key_id>,
                  "PQ permissions require the four public key types and matching key IDs" );
#endif

   void native::onerror( ignore<uint128_t>, ignore<std::vector<char>> ) {
      eosio::check( false, "the onerror action cannot be called directly" );
   }

}
