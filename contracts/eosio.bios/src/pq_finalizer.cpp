#include <eosio.bios/eosio.bios.hpp>

#include <unordered_set>

namespace eosiobios {

struct pq_finalizer_format {
   size_t proof_size;
   const char* proof_size_error;
   bool (*verify)(uint64_t, const std::vector<char>&, const std::vector<char>&);
   void (*set_policy)(const eosio::finalizer_policy&);
};

// Each supported raw finalizer key has a distinct size.
static pq_finalizer_format get_pq_format(size_t public_key_size) {
   switch (public_key_size) {
      case 2592:
         return {4627, "invalid ML-DSA-87 proof length", eosio::verify_mldsa87_finalizer_key,
                 eosio::set_finalizers_mldsa87};
      case 1793:
         return {1280, "invalid Falcon-1024 proof length", eosio::verify_falcon1024_finalizer_key,
                 eosio::set_finalizers_falcon1024};
      case 1952:
         return {3309, "invalid ML-DSA-65 proof length", eosio::verify_mldsa65_finalizer_key,
                 eosio::set_finalizers_mldsa65};
      case 897:
         return {666, "invalid Falcon-512 proof length", eosio::verify_falcon512_finalizer_key,
                 eosio::set_finalizers_falcon512};
      default:
         check(false, "invalid finalizer public key length");
         return {};
   }
}

void bios::regpqkey( name account, uint64_t key_id, const std::vector<char>& public_key,
                     const std::vector<char>& proof ) {
   require_auth( account );
   const auto format = get_pq_format(public_key.size());
   check(proof.size() == format.proof_size, format.proof_size_error);

   pq_keys_table keys(get_self(), get_self().value);
   auto by_account = keys.get_index<"byaccount"_n>();
   check(by_account.find((uint128_t(account.value) << 64) | key_id) == by_account.end(), "key ID already registered");

   auto by_key = keys.get_index<"bykey"_n>();
   const auto key_hash = eosio::sha256(public_key.data(), public_key.size());
   for (auto itr = by_key.lower_bound(key_hash); itr != by_key.end() && itr->by_public_key() == key_hash; ++itr)
      check(itr->public_key != public_key, "public key already registered");

   check(format.verify(account.value, public_key, proof), "proof of possession failed");

   keys.emplace(account, [&]( auto& row ) {
      row.id = keys.available_primary_key();
      row.account = account;
      row.key_id = key_id;
      row.public_key = public_key;
   });
}

void bios::delpqkey( name account, uint64_t key_id ) {
   require_auth( account );

   pq_keys_table keys(get_self(), get_self().value);
   auto by_account = keys.get_index<"byaccount"_n>();
   auto itr = by_account.require_find((uint128_t(account.value) << 64) | key_id, "key is not registered");
   by_account.erase(itr);
}

void bios::setpqfin( uint64_t threshold, const std::vector<registered_finalizer>& finalizers ) {
   require_auth( get_self() );
   check(!finalizers.empty(), "require at least one finalizer");
   check(finalizers.size() <= 128, "number of PQ finalizers exceeds the maximum allowed");

   pq_keys_table keys(get_self(), get_self().value);
   auto by_account = keys.get_index<"byaccount"_n>();
   std::unordered_set<uint64_t> unique_accounts;
   uint64_t weight_sum = 0;

   eosio::finalizer_policy policy;
   policy.threshold = threshold;
   policy.finalizers.reserve(finalizers.size());
   for (const auto& f : finalizers) {
      check(unique_accounts.insert(f.account.value).second, "duplicate finalizer account");
      check(f.weight > 0, "finalizer weight must be positive");
      check(std::numeric_limits<uint64_t>::max() - weight_sum >= f.weight, "sum of weights causes uint64_t overflow");
      weight_sum += f.weight;
      auto itr = by_account.require_find((uint128_t(f.account.value) << 64) | f.key_id, "key is not registered");
      check(policy.finalizers.empty() || policy.finalizers.front().public_key.size() == itr->public_key.size(),
            "Mixed finalizer algorithms are not supported");
      policy.finalizers.emplace_back(eosio::finalizer_authority{f.account.to_string(), f.weight, itr->public_key});
   }
   check(threshold > weight_sum / 2 && threshold <= weight_sum, "invalid finalizer policy threshold");

   const auto format = get_pq_format(policy.finalizers.front().public_key.size());
   format.set_policy(policy);
}

}
