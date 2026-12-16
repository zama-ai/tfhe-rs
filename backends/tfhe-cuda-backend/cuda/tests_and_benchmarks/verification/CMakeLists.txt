# Verification trace tools, built with VERIFICATION_TRACE (which compiles the
# hooks and the entry points into the backend):
# - verification_trace records the traces of the integer ops (needs a GPU);
# - verification_replay replays them on plaintexts. It is plain C++ with no
#   CUDA dependency, so it also builds standalone:
#     g++ -std=c++17 -O3 -fopenmp -I<cuda>/include replay_main.cpp
# - test_interpreter_findings checks that the interpreter reports every kind
#   of finding, on hand-written traces (plain C++ too, no GPU needed);
# - test_scalar_program checks the scalar program printer (replay --scalar)
#   on a hand-written trace (plain C++, no GPU needed).
add_executable(verification_trace trace_main.cpp)
target_link_libraries(verification_trace PRIVATE tfhe_cuda_backend)
target_include_directories(verification_trace PRIVATE ${CMAKE_SOURCE_DIR}/include)

add_executable(verification_replay replay_main.cpp)
target_include_directories(verification_replay PRIVATE ${CMAKE_SOURCE_DIR}/include)
# Replays the inputs on all cores (serial when built without OpenMP).
target_link_libraries(verification_replay PRIVATE OpenMP::OpenMP_CXX)

add_executable(test_interpreter_findings test_interpreter_findings.cpp)
target_include_directories(test_interpreter_findings PRIVATE ${CMAKE_SOURCE_DIR}/include)
add_test(NAME verification_interpreter_findings COMMAND test_interpreter_findings)

add_executable(test_scalar_program test_scalar_program.cpp)
target_include_directories(test_scalar_program PRIVATE ${CMAKE_SOURCE_DIR}/include)
add_test(NAME verification_scalar_program COMMAND test_scalar_program)
