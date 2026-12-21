cmake_minimum_required(VERSION 3.24 FATAL_ERROR)
project(tfhe_cuda_backend LANGUAGES CXX)

# find_package(OpenMP) runs a try_compile that links a test program. Must happen before the AFL sanitize-coverage flag
# is added below, otherwise the test link pulls __sanitizer_cov_trace_pc_guard_* symbols without the AFL runtime and
# FindOpenMP reports "Could NOT find OpenMP_CXX".
find_package(OpenMP REQUIRED COMPONENTS CXX)

# AFL coverage flags for C++ files are added after project() so the CXX compiler test (which runs inside project())
# doesn't require the AFL runtime at link time.
if(AFL_CUDA_INSTRUMENT)
  set(CMAKE_CXX_FLAGS
      "${CMAKE_CXX_FLAGS} -fsanitize-coverage=trace-pc-guard -D__AFL_COMPILER=1 -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION=1"
  )
endif()

# See if the minimum CUDA version is available. If not, only enable documentation building.
set(MINIMUM_SUPPORTED_CUDA_VERSION 10.0)
include(CheckLanguage)
# See if CUDA is available
check_language(CUDA)
# If so, enable CUDA to check the version.
if(CMAKE_CUDA_COMPILER)
  enable_language(CUDA)
  # AFL coverage flags are added after enable_language so the cmake CUDA compiler test (which runs inside
  # enable_language) doesn't require the AFL runtime at link time.
  if(AFL_CUDA_INSTRUMENT)
    set(CMAKE_CUDA_FLAGS
        "${CMAKE_CUDA_FLAGS} \
      -Xcompiler -fsanitize-coverage=trace-pc-guard \
      -Xcompiler -D__AFL_COMPILER=1 \
      -Xcompiler -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION=1")
  endif()
  if(TFHE_CUDA_FUZZING)
    add_compile_definitions(TFHE_CUDA_FUZZING=1)
    message(STATUS "TFHE_CUDA_FUZZING enabled: polynomial_size=32 supported in dispatch")
  endif()
endif()
# If CUDA is not available, or the minimum version is too low do not build
if(NOT CMAKE_CUDA_COMPILER)
  message(FATAL_ERROR "Cuda compiler not found.")
endif()

if(CMAKE_CUDA_COMPILER_VERSION VERSION_LESS ${MINIMUM_SUPPORTED_CUDA_VERSION})
  message(FATAL_ERROR "CUDA ${MINIMUM_SUPPORTED_CUDA_VERSION} or greater is required for compilation.")
endif()
# Get CUDA compute capability (check_cuda.cu lives in tfhe-cuda-common)
set(OUTPUTFILE ${CMAKE_CURRENT_SOURCE_DIR}/cuda_script) # No suffix required
if(NOT TFHE_CUDA_COMMON_CHECK_CUDA_DIR)
  set(TFHE_CUDA_COMMON_CHECK_CUDA_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../../tfhe-cuda-common/cuda)
endif()
set(CUDAFILE ${TFHE_CUDA_COMMON_CHECK_CUDA_DIR}/check_cuda.cu)
execute_process(COMMAND ${CMAKE_CUDA_COMPILER} -lcuda ${CUDAFILE} -o ${OUTPUTFILE})
execute_process(
  COMMAND ${OUTPUTFILE}
  RESULT_VARIABLE CUDA_RETURN_CODE
  OUTPUT_VARIABLE ARCH)
file(REMOVE ${OUTPUTFILE})

if(${CUDA_RETURN_CODE} EQUAL 0)
  set(CUDA_SUCCESS "TRUE")
else()
  set(CUDA_SUCCESS "FALSE")
endif()

if(${MULTI_ARCH})
  message(STATUS "Multi-architecture GPU build enabled, 75, 80, 86, 89")
  message(STATUS "CUDA Version: ${CUDA_VERSION_STRING}")
  message(STATUS "CUDA Path: ${CUDA_TOOLKIT_ROOT_DIR}")
  message(STATUS "CUDA Libraries: ${CUDA_LIBRARIES}")
  message(STATUS "CUDA Performance Primitives: ${CUDA_npp_LIBRARY}")
elseif(${CUDA_SUCCESS})
  message(STATUS "CUDA Architecture: ${ARCH}")
  message(STATUS "CUDA Version: ${CUDA_VERSION_STRING}")
  message(STATUS "CUDA Path: ${CUDA_TOOLKIT_ROOT_DIR}")
  message(STATUS "CUDA Libraries: ${CUDA_LIBRARIES}")
  message(STATUS "CUDA Performance Primitives: ${CUDA_npp_LIBRARY}")
else()
  message(WARNING ${ARCH})
endif()

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
else()
  message("Building CUDA backend in ${CMAKE_BUILD_TYPE}")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}  -g")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} ${OpenMP_CXX_FLAGS}")
set(CMAKE_CUDA_FLAGS "${CMAKE_CUDA_FLAGS} -Xcompiler ${OpenMP_CXX_FLAGS}")
if(${MULTI_ARCH})
  set(CUDA_ARCH "750")
  set(CMAKE_CUDA_ARCHITECTURES 75 80 86 89)
elseif(${CUDA_SUCCESS})
  set(CMAKE_CUDA_ARCHITECTURES native)
  string(REPLACE "-arch=sm_" "" CUDA_ARCH "${ARCH}")
  set(CUDA_ARCH "${CUDA_ARCH}0")
else()
  set(CMAKE_CUDA_ARCHITECTURES 70)
  set(CUDA_ARCH "700")
endif()

add_compile_definitions(CUDA_ARCH=${CUDA_ARCH})

string(TOLOWER "${CMAKE_BUILD_TYPE}" CMAKE_BUILD_TYPE_LOWERCASE)

# Check if the DEBUG flag is defined
if(CMAKE_BUILD_TYPE_LOWERCASE STREQUAL "debug")
  # Debug mode
  message("Compiling in Debug mode")
  add_definitions(-DDEBUG)
  set(OPTIMIZATION_FLAGS "${OPTIMIZATION_FLAGS} -O0 -G -g")
  set(USE_NVTOOLS 1)
elseif(CMAKE_BUILD_TYPE_LOWERCASE STREQUAL "debugonlycpu")
  message("Compiling GPU kernels in Release and CPU code in Debug")
  set(OPTIMIZATION_FLAGS "${OPTIMIZATION_FLAGS} -O0 -g")
else()
  # Release mode
  message("Compiling in Release mode")
  set(OPTIMIZATION_FLAGS "${OPTIMIZATION_FLAGS} -O3")
endif()

# Check if the USE_NVTOOLS environment variable is set
if(${USE_NVTOOLS})
  message(STATUS "USE_NVTOOLS is enabled")
  add_definitions(-DUSE_NVTOOLS)
endif()

if(${FAKE_MULTI_GPU})
  message(STATUS "Fake multi-gpu debugging is enabled")
  add_definitions(-DDEBUG_FAKE_MULTI_GPU)
endif()

if(GOLDSCHMIDT_TRACE)
  message(STATUS "Goldschmidt division trace is enabled")
  add_definitions(-DGOLDSCHMIDT_TRACE)
endif()

if(TFHE_CUDA_EXPERIMENTAL_PBS)
  message(STATUS "Experimental PBS variants are enabled")
  add_definitions(-DTFHE_CUDA_EXPERIMENTAL_PBS)
endif()

if(VERIFICATION_TRACE)
  message(STATUS "Integer verification trace is enabled")
  add_definitions(-DVERIFICATION_TRACE)
endif()

# in production, should use -arch=sm_70 --ptxas-options=-v to see register spills -lineinfo for better debugging to use
# nvtx when profiling -lnvToolsExt
string(FIND "${CMAKE_CUDA_FLAGS}" "-ccbin" _cuda_has_ccbin)
if(_cuda_has_ccbin EQUAL -1)
  set(CMAKE_CUDA_FLAGS "${CMAKE_CUDA_FLAGS} -ccbin ${CMAKE_CXX_COMPILER}")
endif()
set(CMAKE_CUDA_FLAGS
    "${CMAKE_CUDA_FLAGS} ${OPTIMIZATION_FLAGS}\
  -std=c++17 --no-exceptions  --expt-relaxed-constexpr -rdc=true \
  --use_fast_math -Xcompiler -fPIC ")

set(INCLUDE_DIR include)

if(NOT TFHE_CUDA_COMMON_INCLUDE_DIR)
  set(TFHE_CUDA_COMMON_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../tfhe-cuda-common/cuda/include")
endif()

add_library(tfhe_cuda_common STATIC ${TFHE_CUDA_COMMON_CHECK_CUDA_DIR}/src/device.cu
                                    ${TFHE_CUDA_COMMON_CHECK_CUDA_DIR}/src/helper_profile.cu)
set_target_properties(
  tfhe_cuda_common
  PROPERTIES CUDA_SEPARABLE_COMPILATION ON
             POSITION_INDEPENDENT_CODE ON
             CUDA_RESOLVE_DEVICE_SYMBOLS ON)
target_include_directories(tfhe_cuda_common PUBLIC ${TFHE_CUDA_COMMON_INCLUDE_DIR})
target_link_libraries(tfhe_cuda_common PUBLIC cudart)

add_subdirectory(src)
enable_testing()
add_subdirectory(tests_and_benchmarks)
target_include_directories(tfhe_cuda_backend PRIVATE ${INCLUDE_DIR})
target_include_directories(tfhe_cuda_backend PRIVATE ${TFHE_CUDA_COMMON_INCLUDE_DIR})

# This is required for rust cargo build
install(TARGETS tfhe_cuda_backend DESTINATION .)

install(TARGETS tfhe_cuda_backend DESTINATION lib)

# Define a function to add a lint target.
find_file(CPPLINT NAMES cpplint cpplint.exe)
if(CPPLINT)
  # Add a custom target to lint all child projects. Dependencies are specified in child projects.
  add_custom_target(all_lint)
  # Don't trigger this target on ALL_BUILD or Visual Studio 'Rebuild Solution'
  set_target_properties(all_lint PROPERTIES EXCLUDE_FROM_ALL TRUE)
  # set_target_properties(all_lint PROPERTIES EXCLUDE_FROM_DEFAULT_BUILD TRUE)
endif()
