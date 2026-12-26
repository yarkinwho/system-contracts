configure_file( ${CMAKE_CURRENT_SOURCE_DIR}/ricardian/eosio.bios.contracts.md.in ${CMAKE_CURRENT_BINARY_DIR}/ricardian/eosio.bios.contracts.md @ONLY )

function(add_bios target)
   add_contract(eosio.bios ${target} ${CMAKE_CURRENT_SOURCE_DIR}/src/eosio.bios.cpp ${ARGN})

   target_include_directories(${target} PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
   set_target_properties(${target} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
   target_compile_options(${target} PUBLIC -R${CMAKE_CURRENT_SOURCE_DIR}/ricardian -R${CMAKE_CURRENT_BINARY_DIR}/ricardian)
endfunction()

add_bios(eosio.bios)

# Keep the bootstrap contract deployable before the PQ finality intrinsics are activated.
if(SYSTEM_ENABLE_PQ)
   add_bios(eosio.bios.pq ${CMAKE_CURRENT_SOURCE_DIR}/src/pq_finalizer.cpp)
   target_compile_definitions(eosio.bios.pq PRIVATE SYSTEM_ENABLE_PQ)
endif()
