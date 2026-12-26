#include <eosio.system/eosio.system.hpp>

#include <eosio/eosio.hpp>
#ifdef SYSTEM_ENABLE_PQ_FINALITY
#include <eosio/crypto_pq_ext.hpp>
#endif

namespace eosiosystem {
   finalizer_auth_info::finalizer_auth_info(const finalizer_info& finalizer)
      : key_id(finalizer.active_key_id)
      , fin_authority( eosio::finalizer_authority{
         .description = finalizer.finalizer_name.to_string(),
         .weight      = 1,
         .public_key  = finalizer.active_key_binary })
   {
   }

   // Returns true if nodeos has transitioned to Savanna (having last proposed finalizers)
   bool system_contract::is_savanna_consensus() {
      return !get_last_proposed_finalizers().empty();
   }

   uint64_t system_contract::get_finalizer_algorithm() const {
      return finalizer_config_singleton( get_self(), get_self().value ).get_or_default().algorithm;
   }

   // Preserve the original BLS tables. Each PQ format has an independent set of keys.
   uint64_t system_contract::finalizer_scope( uint64_t algorithm ) const {
      return algorithm == 0 ? get_self().value : algorithm;
   }

   struct decoded_finalizer_key {
      uint64_t          algorithm;
      std::vector<char> data;
   };

   static decoded_finalizer_key decode_finalizer_key( const std::string& key ) {
#ifdef SYSTEM_ENABLE_PQ_FINALITY
      if( key.compare(0, 4, "PUB_") == 0 && key.compare(0, 7, "PUB_BLS") != 0 ) {
         auto pq = eosio::decode_pq_finalizer_key( key );
         return { pq.format, std::move(pq.data) };
      }
#endif
      check( key.compare(0, 7, "PUB_BLS") == 0, "finalizer key does not start with PUB_BLS: " + key );
      const auto g1 = eosio::decode_bls_public_key_to_g1( key );
      return { 0, {g1.begin(), g1.end()} };
   }

   static bool verify_finalizer_proof( name account, const decoded_finalizer_key& key, const std::string& proof ) {
#ifdef SYSTEM_ENABLE_PQ_FINALITY
      if( key.algorithm != 0 ) {
         const auto signature = eosio::decode_pq_finalizer_proof( key.algorithm, proof );
         switch( key.algorithm ) {
            case 1: return eosio::verify_mldsa87_finalizer_key( account.value, key.data, signature );
            case 2: return eosio::verify_falcon1024_finalizer_key( account.value, key.data, signature );
            case 3: return eosio::verify_mldsa65_finalizer_key( account.value, key.data, signature );
            case 4: return eosio::verify_falcon512_finalizer_key( account.value, key.data, signature );
            default: return false;
         }
      }
#endif
      check( proof.compare(0, 7, "SIG_BLS") == 0, "proof of possession signature does not start with SIG_BLS: " + proof );
      eosio::bls_g1 g1;
      std::copy( key.data.begin(), key.data.end(), g1.begin() );
      return eosio::bls_pop_verify( g1, eosio::decode_bls_signature_to_g2(proof) );
   }

   // Validates finalizer and returns the iterator to finalizers table
   finalizers_table::const_iterator system_contract::get_finalizer_itr( const finalizers_table& finalizers, const name& finalizer_name ) const {
      // Check finalizer has registered keys
      auto finalizer_itr = finalizers.find(finalizer_name.value);
      check( finalizer_itr != finalizers.end(), "finalizer " + finalizer_name.to_string() + " has not registered any finalizer keys" );
      check( finalizer_itr->finalizer_key_count > 0, "finalizer " + finalizer_name.to_string() + "  must have at least one registered finalizer keys, has " + std::to_string(finalizer_itr->finalizer_key_count) );

      return finalizer_itr;
   }

   // If finalizers have changed since last round, establishes finalizer policy
   // from `proposed_finalizers` and calls eosio::set_finalizers host function
   // Note: this function may never fail, as it can be called by update_elected_producers,
   // and in turn by onblock.
   void system_contract::set_proposed_finalizers( std::vector<finalizer_auth_info> proposed_finalizers, uint64_t algorithm,
                                                   const checksum256* policy_digest ) {
      // Sort proposed_finalizers by finalizer key ID
      std::sort( proposed_finalizers.begin(), proposed_finalizers.end(), []( const finalizer_auth_info& lhs, const finalizer_auth_info& rhs ) {
         return lhs.key_id < rhs.key_id;
      } );

      // Compare with last_proposed_finalizers to see if finalizers have changed.
      const auto& last_proposed_finalizers = get_last_proposed_finalizers();
      if( !policy_digest && proposed_finalizers == last_proposed_finalizers ) {
         // Finalizer policy has not changed. Do not proceed.
         return;
      }

      // Construct finalizer authorities
      std::vector<eosio::finalizer_authority> finalizer_authorities;
      finalizer_authorities.reserve(proposed_finalizers.size());
      for( const auto& k: proposed_finalizers ) {
         finalizer_authorities.emplace_back(k.fin_authority);
      }

      // Establish new finalizer policy
      eosio::finalizer_policy fin_policy {
         .threshold  = ( finalizer_authorities.size() * 2 ) / 3 + 1,
         .finalizers = std::move(finalizer_authorities)
      };

#ifdef SYSTEM_ENABLE_PQ_FINALITY
      if( policy_digest ) {
         const auto data = eosio::pack( std::make_tuple(get_finalizer_algorithm(), algorithm, fin_policy) );
         check( eosio::sha256(data.data(), data.size()) == *policy_digest, "finalizer policy changed since approval" );
      }

      switch( algorithm ) {
         case 0: eosio::set_finalizers( fin_policy ); break;
         case 1: eosio::set_finalizers_mldsa87( fin_policy ); break;
         case 2: eosio::set_finalizers_falcon1024( fin_policy ); break;
         case 3: eosio::set_finalizers_mldsa65( fin_policy ); break;
         case 4: eosio::set_finalizers_falcon512( fin_policy ); break;
         default: check( false, "unknown finalizer algorithm" );
      }
#else
      eosio::set_finalizers( fin_policy );
#endif

      // Store last proposed policy in both cache and DB table
      auto itr = _last_prop_finalizers.begin();
      if( itr == _last_prop_finalizers.end() ) {
         _last_prop_finalizers.emplace( get_self(), [&]( auto& f ) {
            f.last_proposed_finalizers = proposed_finalizers;
         });
      } else {
         _last_prop_finalizers.modify(itr, same_payer, [&]( auto& f ) {
            f.last_proposed_finalizers = proposed_finalizers;
         });
      }
      // Ensure not invalidate anyone holding the references to the vector
      // that was returned earlier by get_last_proposed_finalizer
      if (_last_prop_finalizers_cached.has_value()) {
         std::swap(*_last_prop_finalizers_cached, proposed_finalizers);
      } else {
         _last_prop_finalizers_cached.emplace(std::move(proposed_finalizers));
      }
   }

   // Returns last proposed finalizers
   const std::vector<finalizer_auth_info>& system_contract::get_last_proposed_finalizers() {
      if( !_last_prop_finalizers_cached.has_value() ) {
         const auto finalizers_itr = _last_prop_finalizers.begin();
         if( finalizers_itr == _last_prop_finalizers.end() ) {
            _last_prop_finalizers_cached.emplace();
         } else {
            _last_prop_finalizers_cached = finalizers_itr->last_proposed_finalizers;
         }
      }

      return *_last_prop_finalizers_cached;
   }

   // Generates an ID for a new finalizer key to be used in finalizer_keys table.
   // It may never be reused.
   uint64_t system_contract::get_next_finalizer_key_id() {
      uint64_t next_id = 0;
      auto itr = _fin_key_id_generator.begin();

      if( itr == _fin_key_id_generator.end() ) {
         _fin_key_id_generator.emplace( get_self(), [&]( auto& f ) {
            f.next_finalizer_key_id = next_id;
         });
      } else {
         next_id = itr->next_finalizer_key_id  + 1;
         _fin_key_id_generator.modify(itr, same_payer, [&]( auto& f ) {
            f.next_finalizer_key_id = next_id;
         });
      }

      return next_id;
   }

   /**
   * Action to switch to Savanna
   *
   * @pre  Require the authority of the contract itself
   * @pre  A sufficient numner of the top 21 block producers have registered a finalizer key
   * @post is_savanna_consensus returns true
   */
   void system_contract::switchtosvnn() {
      require_auth(get_self());

      check(!is_savanna_consensus(), "switchtosvnn can be run only once");

      std::vector< finalizer_auth_info > proposed_finalizers;
      proposed_finalizers.reserve(_gstate.last_producer_schedule_size);

      // Find a set of producers that meet all the normal requirements for
      // being a proposer and also have an active finalizer key.
      // The number of the producers must be equal to the number of producers
      // in the last_producer_schedule.
      finalizers_table finalizers( get_self(), get_self().value );
      auto idx = _producers.get_index<"prototalvote"_n>();
      for( auto it = idx.cbegin(); it != idx.cend() && proposed_finalizers.size() < _gstate.last_producer_schedule_size && 0 < it->total_votes && it->active(); ++it ) {
         auto finalizer = finalizers.find( it->owner.value );
         if( finalizer == finalizers.end() ) {
            // The producer is not in finalizers table, indicating it does not have an
            // active registered finalizer key. Try next one.
            continue;
         }

         // This should never happen. Double check the finalizer has an active key just in case
         if( finalizer->active_key_binary.empty() ) {
            continue;
         }

         proposed_finalizers.emplace_back(*finalizer);
      }

      check( proposed_finalizers.size() == _gstate.last_producer_schedule_size,
            "not enough top producers have registered finalizer keys, has " + std::to_string(proposed_finalizers.size()) + ", require " + std::to_string(_gstate.last_producer_schedule_size) );

      set_proposed_finalizers( std::move(proposed_finalizers), 0 );
      check( is_savanna_consensus(), "switching to Savanna failed" );
   }

#ifdef SYSTEM_ENABLE_PQ_FINALITY
   void system_contract::setfinalgo( uint64_t algorithm, const checksum256& policy_digest ) {
      require_auth( get_self() );
      check( algorithm >= 1 && algorithm <= 4, "expected a PQ finalizer algorithm" );
      finalizer_config_singleton config( get_self(), get_self().value );
      const auto current = config.get_or_default();
      check( algorithm != current.algorithm, "finalizer algorithm already selected" );
      const auto slot = eosio::current_block_time().slot;
      check( slot != current.switch_slot, "finalizer algorithm already changed in this block" );

      // Change keys only. Membership changes belong to the regular election.
      const auto& last = get_last_proposed_finalizers();
      const auto producers = eosio::get_active_producers();
      check( !last.empty() && producers.size() == last.size() && producers.size() == _gstate.last_producer_schedule_size,
             "waiting for a stable elected committee" );

      finalizers_table finalizers( get_self(), finalizer_scope(algorithm) );
      std::vector<finalizer_auth_info> proposed;
      proposed.reserve( producers.size() );
      for( const auto& producer : producers ) {
         const auto bp = _producers.find( producer.value );
         check( bp != _producers.end() && bp->active() && bp->total_votes > 0, "producer is no longer eligible" );
         const auto description = producer.to_string();
         check( std::any_of( last.begin(), last.end(), [&]( const auto& entry ) {
            return entry.fin_authority.description == description;
         }), "waiting for a stable elected committee" );
         const auto& key = finalizers.get( producer.value, "missing target key for an elected producer" );
         proposed.emplace_back( key );
      }

      set_proposed_finalizers( std::move(proposed), algorithm, &policy_digest );
      config.set( {algorithm, slot}, get_self() );
   }
#endif

   /*
    * Action to register a finalizer key
    *
    * @pre `finalizer_name` must be a registered producer
    * @pre `finalizer_key` must be in base64url format
    * @pre `proof_of_possession` must be a valid of proof of possession signature
    * @pre Authority of `finalizer_name` to register. `linkauth` may be used to allow a lower authrity to exectute this action.
    */
   void system_contract::regfinkey( const name& finalizer_name, const std::string& finalizer_key, const std::string& proof_of_possession) {
      require_auth( finalizer_name );

      auto producer = _producers.find( finalizer_name.value );
      check( producer != _producers.end(), "finalizer " + finalizer_name.to_string() + " is not a registered producer");

      const auto key = decode_finalizer_key( finalizer_key );
      const auto scope = finalizer_scope( key.algorithm );
      finalizer_keys_table keys( get_self(), scope );
      finalizers_table finalizers( get_self(), scope );
      const auto idx = keys.get_index<"byfinkey"_n>();
      const auto hash = eosio::sha256( key.data.data(), key.data.size() );
      check( idx.find(hash) == idx.end(), "duplicate finalizer key: " + finalizer_key );
      check( verify_finalizer_proof(finalizer_name, key, proof_of_possession), "proof of possession check failed" );

      // Insert the finalizer key into the registration table
      const auto finalizer_key_itr = keys.emplace( finalizer_name, [&]( auto& k ) {
         k.id                   = get_next_finalizer_key_id();
         k.finalizer_name       = finalizer_name;
         // Preserve the original text for BLS. PQ lookups use the binary key.
         if( key.algorithm == 0 )
            k.finalizer_key = finalizer_key;
         k.finalizer_key_binary = key.data;
      });

      // Update finalizers table
      auto finalizer = finalizers.find(finalizer_name.value);
      if( finalizer == finalizers.end() ) {
         // This is the first time the finalizer registering a finalizer key,
         // mark the key active
         finalizers.emplace( finalizer_name, [&]( auto& f ) {
            f.finalizer_name       = finalizer_name;
            f.active_key_id        = finalizer_key_itr->id;
            f.active_key_binary    = finalizer_key_itr->finalizer_key_binary;
            f.finalizer_key_count  = 1;
         });
      } else {
         // Update finalizer_key_count
         finalizers.modify( finalizer, same_payer, [&]( auto& f ) {
            ++f.finalizer_key_count;
         });
      }
   }

   /*
    * Action to activate a finalizer key
    *
    * @pre `finalizer_key` must be a registered finalizer key in base64url format
    * @pre Authority of `finalizer_name`
    */
   void system_contract::actfinkey( const name& finalizer_name, const std::string& finalizer_key ) {
      require_auth( finalizer_name );

      const auto key = decode_finalizer_key( finalizer_key );
      const auto scope = finalizer_scope( key.algorithm );
      finalizer_keys_table keys( get_self(), scope );
      finalizers_table finalizers( get_self(), scope );
      const auto finalizer = get_finalizer_itr( finalizers, finalizer_name );

      // Check the key is registered
      const auto idx = keys.get_index<"byfinkey"_n>();
      const auto hash = eosio::sha256( key.data.data(), key.data.size() );
      const auto finalizer_key_itr = idx.find(hash);
      check(finalizer_key_itr != idx.end(), "finalizer key was not registered: " + finalizer_key);

      // Check the key belongs to finalizer
      check(finalizer_key_itr->finalizer_name == name(finalizer_name), "finalizer key was not registered by the finalizer: " + finalizer_key);

      // Check if the finalizer key is not already active
      check( !finalizer_key_itr->is_active(finalizer->active_key_id), "finalizer key was already active: " + finalizer_key );

      const auto active_key_id = finalizer->active_key_id;

      // Mark the finalizer key as active by updating finalizer's information in finalizers table
      finalizers.modify( finalizer, same_payer, [&]( auto& f ) {
         f.active_key_id      = finalizer_key_itr->id;
         f.active_key_binary  = finalizer_key_itr->finalizer_key_binary;
      });

      if( key.algorithm != get_finalizer_algorithm() )
         return;

      const auto& last_proposed_finalizers = get_last_proposed_finalizers();
      if( last_proposed_finalizers.empty() ) {
         // prior to switching to Savanna
         return;
      }

      // Search last_proposed_finalizers for active_key_id
      auto itr = std::lower_bound(last_proposed_finalizers.begin(), last_proposed_finalizers.end(), active_key_id, [](const finalizer_auth_info& key, uint64_t id) {
         return key.key_id < id;
      });

      // If active_key_id is in last_proposed_finalizers, it means the finalizer is
      // active. Replace the existing entry in last_proposed_finalizers with
      // the information of finalizer_key just activated and call set_proposed_finalizers immediately
      if( itr != last_proposed_finalizers.end() && itr->key_id == active_key_id ) {
         // A block records only the last proposal. Preserve the policy approved by setfinalgo.
         const auto config = finalizer_config_singleton( get_self(), get_self().value ).get_or_default();
         check( config.switch_slot != eosio::current_block_time().slot, "finalizer algorithm already changed in this block" );

         auto proposed_finalizers = last_proposed_finalizers;
         auto& matching_entry = proposed_finalizers[itr - last_proposed_finalizers.begin()];

         matching_entry.key_id = finalizer_key_itr->id;
         matching_entry.fin_authority.public_key = finalizer_key_itr->finalizer_key_binary;

         set_proposed_finalizers( std::move(proposed_finalizers), key.algorithm );
      }
   }

   /*
    * Action to delete a registered finalizer key
    *
    * @pre `finalizer_key` must be a registered finalizer key in base64url format
    * @pre `finalizer_key` must not be active, unless it is the last registered finalizer key
    * @pre Authority of `finalizer_name`
    * */
   void system_contract::delfinkey( const name& finalizer_name, const std::string& finalizer_key ) {
      require_auth( finalizer_name );

      const auto key = decode_finalizer_key( finalizer_key );
      const auto scope = finalizer_scope( key.algorithm );
      finalizer_keys_table keys( get_self(), scope );
      finalizers_table finalizers( get_self(), scope );
      const auto finalizer = get_finalizer_itr( finalizers, finalizer_name );

      // Check the key is registered
      auto idx = keys.get_index<"byfinkey"_n>();
      auto hash = eosio::sha256( key.data.data(), key.data.size() );
      auto fin_key_itr = idx.find(hash);
      check(fin_key_itr != idx.end(), "finalizer key was not registered: " + finalizer_key);

      // Check the key belongs to the finalizer
      check(fin_key_itr->finalizer_name == name(finalizer_name), "finalizer key " + finalizer_key + " was not registered by the finalizer " + finalizer_name.to_string() );
      
      if( fin_key_itr->is_active(finalizer->active_key_id) ) {
         check( finalizer->finalizer_key_count == 1, "cannot delete an active key unless it is the last registered finalizer key, has " + std::to_string(finalizer->finalizer_key_count) + " keys");
      }

      // A registration can outlive its selection, but must not disappear from the latest PQ proposal.
      if( key.algorithm != 0 && key.algorithm == get_finalizer_algorithm() ) {
         const auto& last = get_last_proposed_finalizers();
         check( std::none_of( last.begin(), last.end(), [&]( const auto& entry ) {
            return entry.key_id == fin_key_itr->id;
         }), "cannot delete a key in the last proposed finalizer policy" );
      }

      // Update finalizers table
      if( finalizer->finalizer_key_count == 1 ) {
         // The finalizer does not have any registered keys. Remove it from finalizers table.
         finalizers.erase( finalizer );
      } else {
         // Decrement finalizer_key_count finalizers table
         finalizers.modify( finalizer, same_payer, [&]( auto& f ) {
            --f.finalizer_key_count;
         });
      }

      // Remove the key from finalizer_keys table
      idx.erase( fin_key_itr );
   }
} /// namespace eosiosystem
