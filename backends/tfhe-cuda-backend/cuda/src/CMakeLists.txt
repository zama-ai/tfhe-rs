file(GLOB_RECURSE SOURCES "*.cu")
file(GLOB_RECURSE HEADERS "*.cuh" "../include/*.h" "../include/*.cuh")

if(TFHE_CUDA_EXPERIMENTAL_PBS)
  file(GLOB_RECURSE EXPERIMENTAL_PBS_SOURCES "../src_experimental/pbs/*.cu")
  file(GLOB_RECURSE EXT_PBS_HEADERS "../src_experimental/pbs/*.cuh" "../src_experimental/include/pbs/*.h")
  list(APPEND SOURCES ${EXPERIMENTAL_PBS_SOURCES})
  list(APPEND HEADERS ${EXT_PBS_HEADERS})
endif()

if(TFHE_CUDA_EXPERIMENTAL_TRANSCIPHERING)
  file(GLOB_RECURSE EXPERIMENTAL_TRANSCIPHERING_SOURCES "../src_experimental/aes/*.cu"
       "../src_experimental/prince/*.cu" "../src_experimental/trivium/*.cu" "../src_experimental/kreyvium/*.cu")
  file(
    GLOB_RECURSE
    EXT_TRANSCIPHERING_HEADERS
    "../src_experimental/aes/*.cuh"
    "../src_experimental/prince/*.cuh"
    "../src_experimental/trivium/*.cuh"
    "../src_experimental/kreyvium/*.cuh"
    "../src_experimental/include/aes/*.h"
    "../src_experimental/include/prince/*.h"
    "../src_experimental/include/trivium/*.h"
    "../src_experimental/include/kreyvium/*.h")
  list(APPEND SOURCES ${EXPERIMENTAL_TRANSCIPHERING_SOURCES})
  list(APPEND HEADERS ${EXT_TRANSCIPHERING_HEADERS})
endif()

if(TFHE_CUDA_EXPERIMENTAL_OPS)
  file(GLOB_RECURSE EXPERIMENTAL_OPS_SOURCES "../src_experimental/ops/*.cu")
  file(
    GLOB_RECURSE
    EXT_OPS_HEADERS
    "../src_experimental/ops/*.cuh"
    "../src_experimental/include/ops/*.h")
  list(APPEND SOURCES ${EXPERIMENTAL_OPS_SOURCES})
  list(APPEND HEADERS ${EXT_OPS_HEADERS})
endif()

add_library(tfhe_cuda_backend STATIC ${SOURCES} ${HEADERS})
set_target_properties(tfhe_cuda_backend PROPERTIES CUDA_SEPARABLE_COMPILATION ON CUDA_RESOLVE_DEVICE_SYMBOLS ON)
target_link_libraries(tfhe_cuda_backend PUBLIC cudart OpenMP::OpenMP_CXX tfhe_cuda_common)
target_include_directories(tfhe_cuda_backend PRIVATE .)
if(TFHE_CUDA_EXPERIMENTAL_PBS)
  target_include_directories(tfhe_cuda_backend PRIVATE pbs ../src_experimental ../src_experimental/pbs
                                                       ../src_experimental/include)
endif()
if(TFHE_CUDA_EXPERIMENTAL_TRANSCIPHERING)
  target_include_directories(tfhe_cuda_backend PRIVATE ../src_experimental ../src_experimental/include)
endif()
if(TFHE_CUDA_EXPERIMENTAL_OPS)
  target_include_directories(tfhe_cuda_backend PRIVATE ../src_experimental ../src_experimental/include)
endif()
