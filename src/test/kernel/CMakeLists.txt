add_executable(test_kernel
    test_kernel.cpp
)

target_link_libraries(test_kernel
  PRIVATE
    core_interface
    bitcoinkernel
    Boost::headers
)

add_windows_application_manifest(test_kernel)

# MNH-11.2: the first chain a process selects fixes its AuxPoW version bit (MAINNET: 8, the others: 0), so the cases that
# select MAINNET run in a process of their own, and the others in another.
# MNH-11.2 r3: the switch test runs alone, so that its process selects MAINNET first (the other groups select other chains).
add_test(NAME test_kernel_auxpow_switch COMMAND test_kernel --run_test=btck_auxpow_switch_mainnet_roundtrip)
add_test(NAME test_kernel_mainnet COMMAND test_kernel --run_test=btck_chainman_tests,btck_context_tests,btck_chainman_mainnet_tests,btck_chain_parameters_bit_refusal)
add_test(NAME test_kernel COMMAND test_kernel --run_test=btck_transaction_tests,btck_script_pubkey,btck_transaction_output,btck_transaction_input,btck_precomputed_txdata,btck_script_verify_tests,logging_tests,btck_chainparams_tests,btck_block_header_tests,btck_block,btck_check_block_context_free,btck_block_hash_tests,btck_block_tree_entry_tests,btck_chainman_in_memory_tests,btck_chainman_regtest_tests,btck_transaction_check_tests,btck_set_mock_time_tests)
